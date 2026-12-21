//! The mactime bodyfile a collector writes next to the Linux root (UAC's
//! `bodyfile/bodyfile.txt`), parsed by [`BodyfileParserFactory`] (`linux.bodyfile`).
//!
//! # Format
//!
//! mactime body format 3.x, one file per line:
//! `MD5|name|inode|mode_as_string|UID|GID|size|atime|mtime|ctime|crtime`. Times are decimal seconds with an
//! optional fraction of up to nine digits; `0`, `-1` and an empty field mean unknown and produce no field. The
//! name may itself contain `|`, so a line is split from both ends: the first field is the MD5, the last
//! nine are inode to crtime, and the name is everything between. A `name -> target` suffix of a symbolic
//! link stays in the name and is also exposed as `linux.bodyfile.link_target`. An MD5 of `0` is none.
//!
//! The record's time is the modification time, else the change time, else none: never the time of the
//! parse or of the collection. A field that does not parse is left out of the record and named in
//! `linux.bodyfile.bad_fields`; the line is still a record. That list is the only signal: a junk
//! mtime beside a valid ctime moves the record's time to the ctime. Negative times other than `-1`
//! are junk in this sense. A gzip-compressed bodyfile is not decompressed (UAC writes plain text).
//!
//! # Bounds
//!
//! The file is streamed line by line, never held: at most [`MAX_FILE_BYTES`] are read, a line is kept to
//! [`MAX_LINE_BYTES`] (a longer one is cut and its record has `linux.bodyfile.truncated` set), and after
//! [`MAX_RECORDS`] records or errors the rest is only counted, in one trailing error.

use std::io::{BufReader, Read};

use forensic_rs::prelude::*;

use crate::collector::{detect, Extra};
use crate::text::read_line_capped;

/// Registration id of [`BodyfileParserFactory`].
pub const PARSER_ID: &str = "linux.bodyfile";

/// Most bytes read from one bodyfile.
pub const MAX_FILE_BYTES: u64 = crate::log::text::MAX_DECOMPRESSED_BYTES;
/// Longest line kept; the rest of a longer line is dropped and the record flagged.
pub const MAX_LINE_BYTES: usize = 16 * 1024 * 1024;
/// Most records (and line errors) emitted from one bodyfile.
pub const MAX_RECORDS: u64 = 10_000_000;

/// Size of the read buffer; nothing reads more than this at once.
const READ_CHUNK: usize = 64 * 1024;
/// Lines between two looks at the cancellation token.
const CANCEL_EVERY: u64 = 4096; // a power of two: see scan

/// A bodyfile time; it keeps nanoseconds.
pub type Time = ForensicTimestamp;

/// Why a line is not a record.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BodyfileError {
    /// Fewer than the 11 columns of the format; the number found.
    TooFewColumns(usize),
    /// The name column is empty.
    EmptyName,
    /// The line was cut at the line cap and what was left is not a whole record; the bytes kept.
    LineTooLong { kept: usize },
}

impl std::fmt::Display for BodyfileError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            BodyfileError::TooFewColumns(n) => {
                write!(f, "{n} column(s) where a bodyfile line has at least 11")
            }
            BodyfileError::EmptyName => write!(f, "the file name column is empty"),
            BodyfileError::LineTooLong { kept } => write!(
                f,
                "the line is longer than the {kept}-byte cap and what was kept is not a whole record"
            ),
        }
    }
}

impl std::error::Error for BodyfileError {}

/// One bodyfile line.
///
/// A column that holds something but not a value of its type is left out and named in
/// [`Self::bad_fields`]: that list is the only signal of it (a junk mtime beside a valid ctime moves
/// [`Self::time`] to the ctime).
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Default)]
pub struct BodyRecord {
    pub md5: Option<String>,
    /// The name column, `name -> target` included; invalid UTF-8 is replaced with U+FFFD.
    pub path: String,
    pub inode: Option<String>,
    pub mode: Option<String>,
    pub uid: Option<u32>,
    pub gid: Option<u32>,
    pub size: Option<u64>,
    pub atime: Option<Time>,
    pub mtime: Option<Time>,
    pub ctime: Option<Time>,
    pub crtime: Option<Time>,
    /// Columns that held something but not a value of their type, in column order.
    pub bad_fields: Vec<&'static str>,
}

impl BodyRecord {
    /// The target of a symbolic link: what follows the last ` -> ` of the name, when the mode says
    /// link (or is unknown).
    pub fn link_target(&self) -> Option<&str> {
        if self.mode.as_deref().is_some_and(|m| !m.starts_with('l')) {
            return None;
        }
        self.path.rsplit_once(" -> ").map(|(_, target)| target)
    }

    /// The record's own time: modification, else change, else none.
    pub fn time(&self) -> Option<Time> {
        self.mtime.or(self.ctime)
    }
}

/// Parses one line.
pub fn parse_line(line: &str) -> Result<BodyRecord, BodyfileError> {
    parse_line_bytes(line.as_bytes())
}

/// Parses one line of raw bytes (a name need not be UTF-8).
pub fn parse_line_bytes(line: &[u8]) -> Result<BodyRecord, BodyfileError> {
    let Some(first) = line.iter().position(|b| *b == b'|') else {
        return Err(BodyfileError::TooFewColumns(1));
    };
    let rest = &line[first + 1..];
    // From the right: crtime, ctime, mtime, atime, size, gid, uid, mode, inode, then the name.
    let mut parts = rest.rsplitn(10, |b| *b == b'|');
    let mut cols: [&[u8]; 10] = [&[]; 10];
    let mut found = 0;
    for slot in cols.iter_mut() {
        match parts.next() {
            Some(part) => {
                *slot = part;
                found += 1;
            }
            None => break,
        }
    }
    if found < 10 {
        return Err(BodyfileError::TooFewColumns(found + 1));
    }
    let [crtime, ctime, mtime, atime, size, gid, uid, mode, inode, name] = cols;
    if name.is_empty() {
        return Err(BodyfileError::EmptyName);
    }
    let mut bad: Vec<&'static str> = Vec::new();
    let md5_col = &line[..first];
    let md5 = match md5_col {
        b"" | b"0" => None,
        m if m.len() == 32 && m.iter().all(u8::is_ascii_hexdigit) => {
            Some(String::from_utf8_lossy(m).to_ascii_lowercase())
        }
        _ => {
            bad.push("md5");
            None
        }
    };
    let text = |col: &[u8]| -> Option<String> {
        (!col.is_empty()).then(|| String::from_utf8_lossy(col).into_owned())
    };
    let uid = number(uid, "uid", &mut bad).and_then(|v| id(v, "uid", &mut bad));
    let gid = number(gid, "gid", &mut bad).and_then(|v| id(v, "gid", &mut bad));
    let size = number(size, "size", &mut bad);
    let atime = time(atime, "atime", &mut bad);
    let mtime = time(mtime, "mtime", &mut bad);
    let ctime = time(ctime, "ctime", &mut bad);
    let crtime = time(crtime, "crtime", &mut bad);
    Ok(BodyRecord {
        md5,
        path: String::from_utf8_lossy(name).into_owned(),
        inode: text(inode),
        mode: text(mode),
        uid,
        gid,
        size,
        atime,
        mtime,
        ctime,
        crtime,
        bad_fields: bad,
    })
}

fn number(col: &[u8], name: &'static str, bad: &mut Vec<&'static str>) -> Option<u64> {
    match parse_number(col) {
        Ok(v) => v,
        Err(()) => {
            bad.push(name);
            None
        }
    }
}

fn id(value: u64, name: &'static str, bad: &mut Vec<&'static str>) -> Option<u32> {
    match u32::try_from(value) {
        Ok(v) => Some(v),
        Err(_) => {
            bad.push(name);
            None
        }
    }
}

fn time(col: &[u8], name: &'static str, bad: &mut Vec<&'static str>) -> Option<Time> {
    match parse_time(col) {
        Ok(v) => v,
        Err(()) => {
            bad.push(name);
            None
        }
    }
}

/// An unsigned decimal; empty and `-1` are unknown, anything else is an error.
fn parse_number(col: &[u8]) -> Result<Option<u64>, ()> {
    if col.is_empty() || col == b"-1" {
        return Ok(None);
    }
    if col.len() > 20 || !col.iter().all(u8::is_ascii_digit) {
        return Err(());
    }
    std::str::from_utf8(col)
        .map_err(|_| ())?
        .parse::<u64>()
        .map(Some)
        .map_err(|_| ())
}

/// `seconds[.fraction]` (fraction of 1 to 9 digits) to a time. Empty, `0`, `-1` and an all-zero
/// value are unknown; a negative, malformed or out-of-range value is an error.
fn parse_time(col: &[u8]) -> Result<Option<Time>, ()> {
    if col.is_empty() || col == b"-1" {
        return Ok(None);
    }
    let (whole, frac) = match col.iter().position(|b| *b == b'.') {
        Some(at) => (&col[..at], &col[at + 1..]),
        None => (col, &col[..0]),
    };
    let has_dot = col.contains(&b'.');
    if whole.is_empty()
        || whole.len() > 18
        || !whole.iter().all(u8::is_ascii_digit)
        || (has_dot && (frac.is_empty() || frac.len() > 9))
        || !frac.iter().all(u8::is_ascii_digit)
    {
        return Err(());
    }
    let mut secs: i128 = 0;
    for d in whole {
        secs = secs * 10 + i128::from(d - b'0');
    }
    let mut nanos: i128 = 0;
    for i in 0..9 {
        nanos = nanos * 10 + frac.get(i).map_or(0, |d| i128::from(d - b'0'));
    }
    if secs == 0 && nanos == 0 {
        return Ok(None);
    }
    Time::try_from_unix_nanos(secs * 1_000_000_000 + nanos)
        .map(Some)
        .map_err(|_| ())
}

/// The sizes [`scan`] enforces; the production values are the public constants.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Limits {
    pub max_bytes: u64,
    pub max_line: usize,
    pub max_records: u64,
}

const LIMITS: Limits = Limits {
    max_bytes: MAX_FILE_BYTES,
    max_line: MAX_LINE_BYTES,
    max_records: MAX_RECORDS,
};

/// What [`scan`] found, in file order.
#[derive(Debug)]
pub(crate) enum Entry {
    Record {
        number: u64,
        record: Box<BodyRecord>,
        /// The line was cut at the line cap.
        cut: bool,
        /// The name had bytes that are not UTF-8.
        lossy: bool,
    },
    Bad {
        number: u64,
        error: BodyfileError,
    },
    /// After the record cap: lines left uncounted as records.
    Skipped(u64),
    /// The file is longer than the byte cap; nothing past it was read.
    TooLarge,
    /// The reader failed.
    Failed(std::io::Error),
}

/// Streams the lines of `reader` to `sink` (which returns false to stop), holding one line at a time.
/// `cancelled` is polled every [`CANCEL_EVERY`] lines.
pub(crate) fn scan<R: Read>(
    reader: R,
    limits: &Limits,
    cancelled: &dyn Fn() -> bool,
    sink: &mut dyn FnMut(Entry) -> bool,
) {
    let mut reader =
        BufReader::with_capacity(READ_CHUNK, reader.take(limits.max_bytes.saturating_add(1)));
    let mut buf: Vec<u8> = Vec::new();
    let mut number = 0u64;
    let mut consumed = 0u64;
    let mut emitted = 0u64;
    let mut skipped = 0u64;
    if cancelled() {
        return;
    }
    loop {
        let read = match read_line_capped(&mut reader, &mut buf, limits.max_line) {
            Ok(Some(read)) => read,
            Ok(None) => break,
            Err(e) => {
                sink(Entry::Failed(e));
                return;
            }
        };
        number += 1;
        consumed += read.consumed;
        if consumed > limits.max_bytes {
            if !sink(Entry::TooLarge) {
                return;
            }
            break;
        }
        if number & (CANCEL_EVERY - 1) == 0 && cancelled() {
            return;
        }
        // CRLF line ends (a collection that went through a Windows tool): the \r is not part of a field.
        if buf.last() == Some(&b'\r') {
            buf.pop();
        }
        if buf.is_empty() || buf.first() == Some(&b'#') {
            continue;
        }
        if emitted >= limits.max_records {
            skipped += 1;
            continue;
        }
        emitted += 1;
        let entry = match parse_line_bytes(&buf) {
            Ok(record) => Entry::Record {
                number,
                record: Box::new(record),
                cut: read.cut,
                lossy: std::str::from_utf8(&buf).is_err(),
            },
            Err(_) if read.cut => Entry::Bad {
                number,
                error: BodyfileError::LineTooLong { kept: buf.len() },
            },
            Err(error) => Entry::Bad { number, error },
        };
        if !sink(entry) {
            return;
        }
    }
    if skipped > 0 {
        sink(Entry::Skipped(skipped));
    }
}

/// Parses the bodyfile of a collection (`linux.bodyfile`); see the module docs.
pub struct BodyfileParserFactory {
    descriptor: ParserDescriptor,
    limits: Limits,
}

impl Default for BodyfileParserFactory {
    fn default() -> Self {
        Self {
            limits: LIMITS,
            descriptor: ParserDescriptor::new(
                PARSER_ID,
                "Collector bodyfile (mactime)",
                "Streams the mactime bodyfile a collection carries (UAC's bodyfile/bodyfile.txt): \
                 one record per file with its path, inode, mode, owner, size, MD5 and the four \
                 times; nothing for a collection that has none",
                env!("CARGO_PKG_VERSION"),
            )
            .with_artifacts(vec![Artifact::from(LinuxArtifacts::Other(
                "bodyfile".to_string(),
            ))]),
        }
    }
}

impl BodyfileParserFactory {
    pub fn new() -> Self {
        Self::default()
    }

    /// Lowers the record cap (default [`MAX_RECORDS`]); for tests and callers that want fewer.
    pub fn with_max_records(mut self, max: u64) -> Self {
        self.limits.max_records = max.min(MAX_RECORDS);
        self
    }
}

/// Where a record came from in its file.
struct Origin {
    number: u64,
    cut: bool,
    lossy: bool,
}

fn record_data(
    host: &str,
    path: &str,
    source: &SourceHandle,
    acquisition: Acquisition,
    origin: Origin,
    record: BodyRecord,
) -> ForensicData {
    let Origin { number, cut, lossy } = origin;
    let mut data = ForensicData::new(
        host,
        Artifact::from(LinuxArtifacts::Other("bodyfile".to_string())),
        source.mint(acquisition, Recovery::Allocated),
    );
    data.set(ARTIFACT_PATH, path.to_string());
    if let Some(ts) = record.time() {
        data.set(TIMESTAMP, ts);
    }
    data.set("linux.bodyfile.line_number", number);
    if let Some(target) = record.link_target() {
        data.set("linux.bodyfile.link_target", target.to_string());
    }
    if cut {
        data.set("linux.bodyfile.truncated", true);
    }
    if lossy {
        data.set("linux.bodyfile.path_lossy", true);
    }
    if !record.bad_fields.is_empty() {
        let names: Vec<Text> = record
            .bad_fields
            .iter()
            .map(|n| Text::from(n.to_string()))
            .collect();
        data.set("linux.bodyfile.bad_fields", names);
    }
    let BodyRecord {
        md5,
        path,
        inode,
        mode,
        uid,
        gid,
        size,
        atime,
        mtime,
        ctime,
        crtime,
        ..
    } = record;
    data.set(FILE_PATH, path);
    if let Some(v) = inode {
        data.set(FILE_INODE, v);
    }
    if let Some(v) = mode {
        data.set("file.mode", v);
    }
    if let Some(v) = uid {
        data.set(FILE_UID, v);
    }
    if let Some(v) = gid {
        data.set("file.gid", v);
    }
    if let Some(v) = size {
        data.set(FILE_SIZE, v);
    }
    if let Some(v) = atime {
        data.set(FILE_ACCESSED, v);
    }
    if let Some(v) = mtime {
        data.set(FILE_MODIFIED, v);
    }
    if let Some(v) = ctime {
        data.set(FILE_CHANGED, v);
    }
    if let Some(v) = crtime {
        data.set(FILE_CREATED, v);
    }
    if let Some(v) = md5 {
        data.set("file.hash.md5", v);
    }
    data
}

impl ArtifactParserFactory for BodyfileParserFactory {
    fn descriptor(&self) -> &ParserDescriptor {
        &self.descriptor
    }

    fn can_parse(&self, ctx: &ParseContext<'_>) -> bool {
        ctx.vfs().is_some()
    }

    fn open(&self, ctx: &ParseContext<'_>) -> ForensicResult<ParserRun> {
        let fs = ctx.vfs().cloned().ok_or_else(|| {
            ForensicError::missing_data(
                "FileSystem source required",
                CompactString::const_new(PARSER_ID),
            )
        })?;
        let host = ctx.host().to_string();
        let acquisition = ctx.acquisition();
        let cancellation = ctx.cancellation().clone();
        let limits = self.limits;
        let layout = match detect(fs.as_ref()) {
            Ok(Some(layout)) => layout,
            Ok(None) => return Ok(ParserRun::push(|_| Ok(()))),
            Err(e) => {
                return Ok(ParserRun::push(move |out| {
                    let _ = out.emit(Err(e));
                    Ok(())
                }))
            }
        };
        let targets: Vec<(FPathBuf, SourceHandle)> = layout
            .extras_of(Extra::Bodyfile)
            .map(|p| {
                (
                    p.to_owned(),
                    ctx.register_source(SourceKey::Path(p.as_str().to_string())),
                )
            })
            .collect();

        Ok(ParserRun::push(move |out| {
            for (path, source) in &targets {
                let file = match fs.open(path) {
                    Ok(file) => file,
                    Err(e) => {
                        let _ = out.emit(Err(e.with_path(path.clone())));
                        continue;
                    }
                };
                let mut stopped = false;
                scan(
                    file,
                    &limits,
                    &|| cancellation.is_cancelled(),
                    &mut |entry| {
                        let item = match entry {
                            Entry::Record {
                                number,
                                record,
                                cut,
                                lossy,
                            } => Ok(record_data(
                                &host,
                                path.as_str(),
                                source,
                                acquisition,
                                Origin { number, cut, lossy },
                                *record,
                            )),
                            Entry::Bad { number, error } => Err(ForensicError::invalid_format(
                                "bodyfile",
                                format!("{PARSER_ID}: line {number}: {error}"),
                            )
                            .with_path(path.clone())),
                            Entry::Skipped(n) => Err(ForensicError::other(
                                PARSER_ID,
                                format!(
                                    "{path}: {n} line(s) after the first {} records were skipped",
                                    limits.max_records
                                ),
                            )),
                            Entry::TooLarge => Err(ForensicError::limit_exceeded(
                                "reading a bodyfile: only the lines before the limit were read",
                                forensic_rs::core::limits::LimitExceeded::ExpandedBytes {
                                    would_total: MAX_FILE_BYTES + 1,
                                    max: MAX_FILE_BYTES,
                                },
                            )
                            .with_path(path.clone())),
                            Entry::Failed(e) => Err(ForensicError::io_error_with_source(
                                e,
                                format!("{PARSER_ID}: reading {path}"),
                            )),
                        };
                        if out.emit(item).is_stop() {
                            stopped = true;
                            return false;
                        }
                        true
                    },
                );
                if stopped {
                    break;
                }
            }
            Ok(())
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LINE: &str =
        "0|/etc/passwd|123|-rw-r--r--|0|0|2048|1700000003|1700000002|1700000001|1700000000";

    fn p(line: &str) -> BodyRecord {
        parse_line(line).unwrap()
    }

    #[test]
    fn a_plain_line_parses_every_column() {
        let r = p(LINE);
        assert_eq!(r.md5, None);
        assert_eq!(r.path, "/etc/passwd");
        assert_eq!(r.inode.as_deref(), Some("123"));
        assert_eq!(r.mode.as_deref(), Some("-rw-r--r--"));
        assert_eq!((r.uid, r.gid, r.size), (Some(0), Some(0), Some(2048)));
        assert_eq!(r.atime.unwrap().to_unix_secs(), 1_700_000_003);
        assert_eq!(r.mtime.unwrap().to_unix_secs(), 1_700_000_002);
        assert_eq!(r.ctime.unwrap().to_unix_secs(), 1_700_000_001);
        assert_eq!(r.crtime.unwrap().to_unix_secs(), 1_700_000_000);
        assert!(r.bad_fields.is_empty());
        assert_eq!(r.link_target(), None);
    }

    #[test]
    fn a_name_with_pipes_is_split_from_both_ends() {
        let r = p("5d41402abc4b2a76b9719d911017c592|/tmp/a|b|c|7|-rw|1000|1001|9|1|2|3|4");
        assert_eq!(r.md5.as_deref(), Some("5d41402abc4b2a76b9719d911017c592"));
        assert_eq!(r.path, "/tmp/a|b|c");
        assert_eq!(r.inode.as_deref(), Some("7"));
        assert_eq!((r.uid, r.gid, r.size), (Some(1000), Some(1001), Some(9)));
        assert_eq!(r.crtime.unwrap().to_unix_secs(), 4);
    }

    #[test]
    fn a_symlink_keeps_its_arrow_in_the_name_and_exposes_the_target() {
        let r = p("0|/bin -> usr/bin|12|lrwxrwxrwx|0|0|7|1|2|3|4");
        assert_eq!(r.path, "/bin -> usr/bin");
        assert_eq!(r.link_target(), Some("usr/bin"));
        // An arrow in the name of a regular file is just a name.
        let r = p("0|/x -> y|12|-rw-r--r--|0|0|7|1|2|3|4");
        assert_eq!(r.link_target(), None);
    }

    #[test]
    fn zero_minus_one_and_empty_times_are_unknown() {
        let r = p("0|/a|1|-rw|0|0|1|0|-1||0.000000000");
        assert!(r.atime.is_none() && r.mtime.is_none() && r.ctime.is_none() && r.crtime.is_none());
        assert!(r.bad_fields.is_empty());
    }

    #[test]
    fn fractional_times_keep_nanoseconds() {
        let r = p("0|/a|1|-rw|0|0|1|1700000000.123456789|1700000000.5|1.000000001|2");
        let a = r.atime.unwrap();
        assert_eq!(
            (a.to_unix_secs(), a.nanoseconds()),
            (1_700_000_000, 123_456_789)
        );
        assert_eq!(r.mtime.unwrap().nanoseconds(), 500_000_000);
        assert_eq!(r.ctime.unwrap().nanoseconds(), 1);
    }

    #[test]
    fn far_future_and_unparsable_times_never_invent_a_value() {
        let r = p("0|/a|1|-rw|0|0|1|99999999999|junk|1.1234567890|-5");
        assert_eq!(r.atime.unwrap().to_unix_secs(), 99_999_999_999);
        assert!(r.mtime.is_none() && r.ctime.is_none() && r.crtime.is_none());
        assert_eq!(r.bad_fields, ["mtime", "ctime", "crtime"]);
        let huge = p("0|/a|1|-rw|0|0|1|99999999999999999999999|2|3|4");
        assert!(huge.atime.is_none());
        assert_eq!(huge.bad_fields, ["atime"]);
    }

    #[test]
    fn bad_numbers_are_flagged_not_fatal() {
        let r = p("0|/a|1|-rw|x|-1|99999999999999999999999|1|2|3|4");
        assert_eq!((r.uid, r.gid, r.size), (None, None, None));
        assert_eq!(r.bad_fields, ["uid", "size"]);
    }

    #[test]
    fn too_few_columns_and_an_empty_name_are_errors() {
        assert_eq!(
            parse_line("0|/a|1|-rw|0|0|1|1|2|3").unwrap_err(),
            BodyfileError::TooFewColumns(10)
        );
        assert_eq!(parse_line("").unwrap_err(), BodyfileError::TooFewColumns(1));
        assert_eq!(
            parse_line("0||1|-rw|0|0|1|1|2|3|4").unwrap_err(),
            BodyfileError::EmptyName
        );
    }

    #[test]
    fn twelve_columns_are_a_name_with_a_pipe() {
        let r = p("0|/a|b|1|-rw|0|0|1|1|2|3|4");
        assert_eq!(r.path, "/a|b");
    }

    #[test]
    fn a_name_that_is_not_utf8_is_decoded_lossily() {
        let mut line = b"0|/tmp/\xff\xfe|1|-rw|0|0|1|1|2|3|4".to_vec();
        let r = parse_line_bytes(&line).unwrap();
        assert!(r.path.contains('\u{FFFD}'));
        assert_eq!(r.size, Some(1));
        line.clear();
        assert!(parse_line_bytes(&line).is_err());
    }

    #[test]
    fn a_real_md5_is_kept_and_a_malformed_one_is_flagged() {
        let r = p("zz|/a|1|-rw|0|0|1|1|2|3|4");
        assert_eq!(r.md5, None);
        assert_eq!(r.bad_fields, ["md5"]);
    }

    fn limits() -> Limits {
        Limits {
            max_bytes: 1 << 20,
            max_line: 1 << 10,
            max_records: 1_000,
        }
    }

    fn scan_all(input: &[u8], limits: &Limits) -> Vec<Entry> {
        let mut out = Vec::new();
        scan(input, limits, &|| false, &mut |e| {
            out.push(e);
            true
        });
        out
    }

    #[test]
    fn scan_skips_comments_and_blanks_and_numbers_physical_lines() {
        let text = format!("# header\n\n{LINE}\nbroken\n{LINE}\n");
        let entries = scan_all(text.as_bytes(), &limits());
        assert_eq!(entries.len(), 3);
        assert!(matches!(entries[0], Entry::Record { number: 3, .. }));
        assert!(matches!(
            entries[1],
            Entry::Bad {
                number: 4,
                error: BodyfileError::TooFewColumns(1)
            }
        ));
        assert!(matches!(entries[2], Entry::Record { number: 5, .. }));
    }

    #[test]
    fn scan_flags_a_line_cut_at_the_cap_and_reads_the_next_one() {
        let mut limits = limits();
        limits.max_line = 90;
        let text = format!("0|/{}|1|-rw|0|0|1|1|2|3|4\n{LINE}\n", "a".repeat(100));
        let entries = scan_all(text.as_bytes(), &limits);
        assert_eq!(entries.len(), 2);
        // The cut line lost its trailing columns: an error, and it says it was cut.
        assert!(matches!(
            entries[0],
            Entry::Bad {
                number: 1,
                error: BodyfileError::LineTooLong { .. }
            }
        ));
        assert!(matches!(
            entries[1],
            Entry::Record {
                number: 2,
                cut: false,
                ..
            }
        ));
    }

    #[test]
    fn scan_flags_a_record_whose_cut_line_still_parses() {
        let mut limits = limits();
        limits.max_line = LINE.len() - 3;
        // The first 11 columns survive a cap that only eats a few trailing digits of crtime.
        let entries = scan_all(format!("{LINE}999\n").as_bytes(), &limits);
        match &entries[0] {
            Entry::Record { cut, record, .. } => {
                assert!(*cut);
                assert_eq!(record.path, "/etc/passwd");
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn scan_stops_at_the_record_cap_and_counts_what_it_skipped() {
        let mut limits = limits();
        limits.max_records = 3;
        let text = format!("{LINE}\nbad\n{LINE}\n{LINE}\n# c\n\n{LINE}\nbad\n");
        let entries = scan_all(text.as_bytes(), &limits);
        // 3 items (record, bad, record), then one trailing Skipped for the 3 lines after.
        assert_eq!(entries.len(), 4);
        assert!(matches!(entries[3], Entry::Skipped(3)));
    }

    #[test]
    fn scan_stops_at_the_byte_cap() {
        let mut limits = limits();
        limits.max_bytes = (LINE.len() as u64 + 1) * 2 + 5;
        let text = format!("{LINE}\n{LINE}\n{LINE}\n{LINE}\n");
        let entries = scan_all(text.as_bytes(), &limits);
        assert_eq!(entries.len(), 3);
        assert!(matches!(entries[2], Entry::TooLarge));
    }

    #[test]
    fn scan_stops_when_the_sink_says_so_or_the_run_is_cancelled() {
        let text = format!("{LINE}\n").repeat(10);
        let mut n = 0;
        scan(text.as_bytes(), &limits(), &|| false, &mut |_| {
            n += 1;
            n < 4
        });
        assert_eq!(n, 4);
        let mut m = 0;
        scan(text.as_bytes(), &limits(), &|| true, &mut |_| {
            m += 1;
            true
        });
        assert_eq!(m, 0);
    }

    /// A reader that records the biggest slice it was asked to fill, to show nothing reads the
    /// file whole.
    struct Counting<'a> {
        data: &'a [u8],
        pos: usize,
        biggest: usize,
    }

    impl std::io::Read for Counting<'_> {
        fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
            self.biggest = self.biggest.max(out.len());
            let n = out.len().min(self.data.len() - self.pos);
            out[..n].copy_from_slice(&self.data[self.pos..self.pos + n]);
            self.pos += n;
            Ok(n)
        }
    }

    #[test]
    fn fifty_thousand_lines_stream_through_a_bounded_buffer() {
        let text = format!("{LINE}\n").repeat(50_000);
        assert!(text.len() > 4_000_000);
        let mut counting = Counting {
            data: text.as_bytes(),
            pos: 0,
            biggest: 0,
        };
        let mut count = 0usize;
        let mut buf_capacity = 0usize;
        {
            let mut limits = limits();
            limits.max_bytes = u64::MAX / 2;
            limits.max_records = 1_000_000;
            scan(&mut counting, &limits, &|| false, &mut |e| {
                if let Entry::Record { record, .. } = e {
                    buf_capacity = buf_capacity.max(record.path.capacity());
                    count += 1;
                }
                true
            });
        }
        assert_eq!(count, 50_000);
        assert!(buf_capacity < 1_024);
        // The reader was never asked for more than the BufReader's chunk.
        assert!(counting.biggest <= READ_CHUNK, "{}", counting.biggest);
    }
}
