//! The hash lists a collector writes (UAC's `hash_executables/hash_executables.{md5,sha1}` and
//! `live_response/process/hash_running_processes.{md5,sha1}`), parsed by [`HashesParserFactory`]
//! (`linux.hashes`).
//!
//! # Format
//!
//! `md5sum`/`sha1sum`/`sha256sum` output, one file per line: `<hex digest>  <path>` (text mode: two
//! spaces) or `<hex digest> *<path>` (binary mode). The algorithm is taken from the digest length (32
//! hex digits MD5, 40 SHA-1, 64 SHA-256), not from the file name; any other length, or a digit that
//! is not hex, is a bad line. Hex is lowercased. A path keeps its spaces; it ends at the end of the
//! line, so it cannot hold a newline. GNU's escaped form (a leading `\\`, then `\\\\`, `\\n` and `\\r` in the
//! name) is decoded; any other escape is a bad line. SHA-512 lists (128 hex digits) are not supported: such a
//! line is a bad line. `-` (a hash of standard input) is not a file and
//! is a bad line too.
//!
//! One record per line: nothing is merged across the MD5 and SHA-1 lists (a path seen in both is two
//! records, each with its own `file.hash.*` field, joined by `file.path`), so no memory is kept
//! across lines. A record has `file.path`, one of `file.hash.md5`/`file.hash.sha1`/
//! `file.hash.sha256` (the names `linux.bodyfile` uses for its MD5), `linux.hashes.source` (the
//! list's file name, which tells the executables list from the running-process one) and
//! `linux.hashes.line_number`. It has no time. `linux.hashes.path_lossy` marks a path that was not
//! UTF-8 (U+FFFD substituted).
//!
//! # Bounds
//!
//! The file is streamed line by line: at most [`MAX_FILE_BYTES`] are read, a line is kept to
//! [`MAX_LINE_BYTES`] (a longer one is cut and its record has `linux.hashes.truncated`; a cut that
//! loses part of the digest is an error instead), and after [`MAX_RECORDS`] records or errors the
//! rest is only counted, in one trailing error.

use forensic_rs::prelude::*;

use crate::collector::{detect, Extra};
use crate::processes::{drive, Item, Limits};

/// Registration id of [`HashesParserFactory`].
pub const PARSER_ID: &str = "linux.hashes";

/// Most bytes read from one hash list.
pub const MAX_FILE_BYTES: u64 = crate::log::text::MAX_DECOMPRESSED_BYTES;
/// Longest line kept; the rest of a longer line is dropped and the record flagged.
pub const MAX_LINE_BYTES: usize = 16 * 1024 * 1024;
/// Most records (and line errors) emitted from one hash list.
pub const MAX_RECORDS: u64 = 10_000_000;

const LIMITS: Limits = Limits {
    max_bytes: MAX_FILE_BYTES,
    max_line: MAX_LINE_BYTES,
    max_records: MAX_RECORDS,
    max_pids: 0,
    max_join_bytes: 0,
};

/// The algorithm of a digest.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HashAlgo {
    Md5,
    Sha1,
    Sha256,
}

impl HashAlgo {
    /// The record field that holds a digest of this algorithm.
    pub fn field(self) -> &'static str {
        match self {
            HashAlgo::Md5 => "file.hash.md5",
            HashAlgo::Sha1 => "file.hash.sha1",
            HashAlgo::Sha256 => "file.hash.sha256",
        }
    }

    fn from_len(len: usize) -> Option<HashAlgo> {
        match len {
            32 => Some(HashAlgo::Md5),
            40 => Some(HashAlgo::Sha1),
            64 => Some(HashAlgo::Sha256),
            _ => None,
        }
    }
}

/// Why a line is not a record.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HashLineError {
    /// The digest is not 32, 40 or 64 characters long; its length.
    BadDigest { len: usize },
    /// The digest has a character that is not a hex digit.
    NotHex,
    /// No space after the digest, or no second space or `*` marker.
    NoSeparator,
    /// The path is empty or `-` (standard input).
    NoPath,
    /// An escaped name (leading backslash) with an escape other than `\\\\`, `\\n` or `\\r`.
    BadEscape,
    /// The line was cut at the line cap and what was left is not a whole record; the bytes kept.
    LineTooLong { kept: usize },
}

impl std::fmt::Display for HashLineError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            HashLineError::BadDigest { len } => write!(
                f,
                "a {len}-character digest where an MD5, SHA-1 or SHA-256 has 32, 40 or 64"
            ),
            HashLineError::NotHex => write!(f, "the digest has a character that is not hex"),
            HashLineError::NoSeparator => write!(
                f,
                "the digest is not followed by two spaces or a space and `*`"
            ),
            HashLineError::NoPath => write!(f, "there is no file path (empty, or `-` for stdin)"),
            HashLineError::BadEscape => write!(f, "the escaped name has an unknown escape"),
            HashLineError::LineTooLong { kept } => write!(
                f,
                "the line is longer than the {kept}-byte cap and what was kept is not a whole record"
            ),
        }
    }
}

impl std::error::Error for HashLineError {}

/// Parses one line into the algorithm, the lowercased digest and the path.
pub fn parse_hash_line(line: &str) -> Result<(HashAlgo, String, String), HashLineError> {
    let (escaped, body) = match line.strip_prefix('\\') {
        Some(rest) => (true, rest),
        None => (false, line),
    };
    let Some(space) = body.find(' ') else {
        return Err(HashLineError::NoSeparator);
    };
    let digest = &body[..space];
    let algo =
        HashAlgo::from_len(digest.len()).ok_or(HashLineError::BadDigest { len: digest.len() })?;
    if !digest.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(HashLineError::NotHex);
    }
    // After the digest's space: another space (text mode) or `*` (binary mode), then the path.
    let rest = &body[space + 1..];
    let path = match rest.as_bytes().first() {
        Some(b' ') | Some(b'*') => &rest[1..],
        _ => return Err(HashLineError::NoSeparator),
    };
    if path.is_empty() || path == "-" {
        return Err(HashLineError::NoPath);
    }
    let path = if escaped {
        unescape(path)?
    } else {
        path.to_string()
    };
    Ok((algo, digest.to_ascii_lowercase(), path))
}

fn unescape(name: &str) -> Result<String, HashLineError> {
    let mut out = String::with_capacity(name.len());
    let mut chars = name.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match chars.next() {
            Some('\\') => out.push('\\'),
            Some('n') => out.push('\n'),
            // coreutils 9.x also escapes a carriage return.
            Some('r') => out.push('\r'),
            _ => return Err(HashLineError::BadEscape),
        }
    }
    Ok(out)
}

/// What [`scan`] found, in file order.
#[derive(Debug)]
pub(crate) enum Entry {
    Row {
        number: u64,
        algo: HashAlgo,
        digest: String,
        path: String,
        /// The line was cut at the line cap.
        cut: bool,
        /// The line had bytes that are not UTF-8.
        lossy: bool,
    },
    Bad {
        number: u64,
        error: HashLineError,
    },
    /// After the record cap: lines left uncounted as records.
    Skipped(u64),
    /// The file is longer than the byte cap; nothing past it was read.
    TooLarge,
    /// The reader failed.
    Failed(std::io::Error),
}

/// Streams the lines of `reader` to `sink` (which returns false to stop), holding one line at a time.
pub(crate) fn scan<R: std::io::Read>(
    reader: R,
    limits: &Limits,
    cancelled: &dyn Fn() -> bool,
    sink: &mut dyn FnMut(Entry) -> bool,
) {
    drive(reader, limits, cancelled, &mut |item| match item {
        Item::Line { number, bytes, cut } => {
            let text = String::from_utf8_lossy(bytes);
            let lossy = matches!(text, std::borrow::Cow::Owned(_));
            sink(match parse_hash_line(&text) {
                Ok((algo, digest, path)) => Entry::Row {
                    number,
                    algo,
                    digest,
                    path,
                    cut,
                    lossy,
                },
                // A cut that took the end of the digest or the separator is not a bad file.
                Err(_) if cut => Entry::Bad {
                    number,
                    error: HashLineError::LineTooLong { kept: bytes.len() },
                },
                Err(error) => Entry::Bad { number, error },
            })
        }
        Item::Skipped(n) => sink(Entry::Skipped(n)),
        Item::TooLarge => sink(Entry::TooLarge),
        Item::Failed(e) => sink(Entry::Failed(e)),
    });
}

/// Parses the hash lists of a collection (`linux.hashes`); see the module docs.
pub struct HashesParserFactory {
    descriptor: ParserDescriptor,
    limits: Limits,
}

impl Default for HashesParserFactory {
    fn default() -> Self {
        Self {
            limits: LIMITS,
            descriptor: ParserDescriptor::new(
                PARSER_ID,
                "Collector hash lists (md5sum/sha1sum)",
                "Streams the hash lists a collection carries (UAC's hash_executables and \
                 hash_running_processes lists): one record per line with the file path and its \
                 MD5, SHA-1 or SHA-256; nothing for a collection that has none",
                env!("CARGO_PKG_VERSION"),
            )
            .with_artifacts(vec![Artifact::from(LinuxArtifacts::Other(
                "hashes".to_string(),
            ))]),
        }
    }
}

impl HashesParserFactory {
    pub fn new() -> Self {
        Self::default()
    }

    /// Lowers the record cap (default [`MAX_RECORDS`]); for tests and callers that want fewer.
    pub fn with_max_records(mut self, max: u64) -> Self {
        self.limits.max_records = max.min(MAX_RECORDS);
        self
    }

    /// Lowers the line cap (default [`MAX_LINE_BYTES`]); for tests and callers that want less.
    pub fn with_max_line(mut self, max: usize) -> Self {
        self.limits.max_line = max.clamp(1, MAX_LINE_BYTES);
        self
    }
}

struct Origin<'a> {
    number: u64,
    cut: bool,
    lossy: bool,
    source: &'a str,
}

fn record_data(
    host: &str,
    path: &str,
    handle: &SourceHandle,
    acquisition: Acquisition,
    origin: Origin<'_>,
    row: (HashAlgo, String, String),
) -> ForensicData {
    let Origin {
        number,
        cut,
        lossy,
        source,
    } = origin;
    let (algo, digest, file) = row;
    let mut data = ForensicData::new(
        host,
        Artifact::from(LinuxArtifacts::Other("hashes".to_string())),
        handle.mint(acquisition, Recovery::Allocated),
    );
    data.set(ARTIFACT_PATH, path.to_string());
    data.set("linux.hashes.line_number", number);
    data.set("linux.hashes.source", source.to_string());
    if cut {
        data.set("linux.hashes.truncated", true);
    }
    if lossy {
        data.set("linux.hashes.path_lossy", true);
    }
    data.set(FILE_PATH, file);
    data.set(algo.field(), digest);
    data
}

impl ArtifactParserFactory for HashesParserFactory {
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
            .extras_of(Extra::Hashes)
            .map(|p| {
                (
                    p.to_owned(),
                    ctx.register_source(SourceKey::Path(p.as_str().to_string())),
                )
            })
            .collect();

        Ok(ParserRun::push(move |out| {
            for (path, handle) in &targets {
                let file = match fs.open(path) {
                    Ok(file) => file,
                    Err(e) => {
                        let _ = out.emit(Err(e.with_path(path.clone())));
                        continue;
                    }
                };
                let source = path.as_str().rsplit('/').next().unwrap_or("");
                let mut stopped = false;
                scan(
                    file,
                    &limits,
                    &|| cancellation.is_cancelled(),
                    &mut |entry| {
                        let item = match entry {
                            Entry::Row {
                                number,
                                algo,
                                digest,
                                path: file_path,
                                cut,
                                lossy,
                            } => Ok(record_data(
                                &host,
                                path.as_str(),
                                handle,
                                acquisition,
                                Origin {
                                    number,
                                    cut,
                                    lossy,
                                    source,
                                },
                                (algo, digest, file_path),
                            )),
                            Entry::Bad { number, error } => Err(ForensicError::invalid_format(
                                "hash list",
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
                                "reading a hash list: only the lines before the limit were read",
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

    const MD5: &str = "0123456789abcdef0123456789abcdef";
    const SHA1: &str = "0123456789abcdef0123456789abcdef01234567";
    const SHA256: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    fn ok(line: &str) -> (HashAlgo, String, String) {
        parse_hash_line(line).unwrap()
    }

    #[test]
    fn the_text_mode_line_has_two_spaces() {
        assert_eq!(
            ok(&format!("{MD5}  /bin/ls")),
            (HashAlgo::Md5, MD5.into(), "/bin/ls".into())
        );
    }

    #[test]
    fn the_binary_mode_marker_is_not_part_of_the_path() {
        assert_eq!(
            ok(&format!("{SHA1} */bin/ls")),
            (HashAlgo::Sha1, SHA1.into(), "/bin/ls".into())
        );
        // Two spaces then a star: the star belongs to the name.
        assert_eq!(ok(&format!("{MD5}  *odd")).2, "*odd");
    }

    #[test]
    fn the_algorithm_comes_from_the_digest_length() {
        assert_eq!(ok(&format!("{MD5}  /a")).0, HashAlgo::Md5);
        assert_eq!(ok(&format!("{SHA1}  /a")).0, HashAlgo::Sha1);
        assert_eq!(ok(&format!("{SHA256}  /a")).0, HashAlgo::Sha256);
        assert_eq!(HashAlgo::Sha256.field(), "file.hash.sha256");
        assert_eq!(HashAlgo::Md5.field(), "file.hash.md5");
        assert_eq!(HashAlgo::Sha1.field(), "file.hash.sha1");
    }

    #[test]
    fn uppercase_hex_is_lowercased() {
        assert_eq!(ok(&format!("{}  /a", MD5.to_uppercase())).1, MD5);
    }

    #[test]
    fn a_path_keeps_spaces_and_edges() {
        assert_eq!(ok(&format!("{MD5}  /a b  c ")).2, "/a b  c ");
        assert_eq!(ok(&format!("{MD5}  /x  -")).2, "/x  -");
    }

    #[test]
    fn the_stdin_marker_is_not_a_path() {
        assert_eq!(
            parse_hash_line(&format!("{MD5}  -")),
            Err(HashLineError::NoPath)
        );
    }

    #[test]
    fn odd_lengths_and_non_hex_digests_are_rejected() {
        assert_eq!(
            parse_hash_line(&format!("{}  /a", &MD5[..31])),
            Err(HashLineError::BadDigest { len: 31 })
        );
        assert_eq!(
            parse_hash_line(&format!("{MD5}0  /a")),
            Err(HashLineError::BadDigest { len: 33 })
        );
        let bad = format!("{}g  /a", &MD5[..31]);
        assert_eq!(parse_hash_line(&bad), Err(HashLineError::NotHex));
        assert_eq!(
            parse_hash_line("  /a"),
            Err(HashLineError::BadDigest { len: 0 })
        );
    }

    #[test]
    fn a_line_without_the_separator_or_the_path_is_rejected() {
        assert_eq!(parse_hash_line(MD5), Err(HashLineError::NoSeparator));
        assert_eq!(
            parse_hash_line(&format!("{MD5} /a")),
            Err(HashLineError::NoSeparator)
        );
        assert_eq!(
            parse_hash_line(&format!("{MD5}\t/a")),
            Err(HashLineError::NoSeparator)
        );
        assert_eq!(
            parse_hash_line(&format!("{MD5}  ")),
            Err(HashLineError::NoPath)
        );
        assert_eq!(
            parse_hash_line(&format!("{MD5} *")),
            Err(HashLineError::NoPath)
        );
        assert_eq!(parse_hash_line(""), Err(HashLineError::NoSeparator));
    }

    #[test]
    fn a_gnu_escaped_name_is_decoded() {
        assert_eq!(ok(&format!("\\{MD5}  /a\\nb\\\\c")).2, "/a\nb\\c");
        assert_eq!(
            parse_hash_line(&format!("\\{MD5}  /a\\qb")),
            Err(HashLineError::BadEscape)
        );
        assert_eq!(
            parse_hash_line(&format!("\\{MD5}  /a\\")),
            Err(HashLineError::BadEscape)
        );
        // coreutils 9.x escapes a carriage return too.
        assert_eq!(ok(&format!("\\{MD5}  /a\\rb")).2, "/a\rb");
        // Without the leading backslash a backslash is just a character.
        assert_eq!(ok(&format!("{MD5}  /a\\nb")).2, "/a\\nb");
    }

    fn limits() -> Limits {
        Limits {
            max_bytes: 1 << 20,
            max_line: 1 << 20,
            max_records: 1000,
            max_pids: 0,
            max_join_bytes: 0,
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
    fn scan_numbers_physical_lines_skips_blanks_and_reports_bad_ones() {
        let text = format!("{MD5}  /a\n\nnot a hash\r\n{SHA1}  /b\r\n");
        let entries = scan_all(text.as_bytes(), &limits());
        assert_eq!(entries.len(), 3);
        assert!(matches!(&entries[0], Entry::Row { number: 1, path, .. } if path == "/a"));
        assert!(matches!(entries[1], Entry::Bad { number: 3, .. }));
        assert!(matches!(&entries[2], Entry::Row { number: 4, path, .. } if path == "/b"));
    }

    #[test]
    fn scan_flags_invalid_utf8_in_a_path() {
        let mut text = format!("{MD5}  /a").into_bytes();
        text.extend_from_slice(b"\xff\n");
        let entries = scan_all(&text, &limits());
        assert!(
            matches!(&entries[0], Entry::Row { lossy: true, path, .. } if path.contains('\u{fffd}'))
        );
    }

    #[test]
    fn scan_flags_a_line_cut_at_the_cap_and_never_shortens_it_silently() {
        let mut l = limits();
        l.max_line = MD5.len() + 2 + 5;
        let text = format!("{MD5}  /abcdefghijklmnop\n{SHA1}  /b\n{MD5}  /ok\n");
        let entries = scan_all(text.as_bytes(), &l);
        assert!(
            matches!(&entries[0], Entry::Row { cut: true, path, .. } if path == "/abcd"),
            "{:?}",
            entries[0]
        );
        // The digest itself is cut: no digest, an error that says so.
        assert!(matches!(
            entries[1],
            Entry::Bad {
                number: 2,
                error: HashLineError::LineTooLong { .. }
            }
        ));
        assert!(matches!(&entries[2], Entry::Row { cut: false, .. }));
    }

    #[test]
    fn scan_counts_lines_after_the_record_cap_and_stops_at_the_byte_cap() {
        let mut l = limits();
        l.max_records = 2;
        let text = format!("{MD5}  /a\nbad\n{MD5}  /b\n\n{MD5}  /c\nbad\n");
        let entries = scan_all(text.as_bytes(), &l);
        assert_eq!(entries.len(), 3);
        assert!(matches!(entries[2], Entry::Skipped(3)));
        let mut l = limits();
        l.max_bytes = ((MD5.len() + 5) * 2) as u64;
        let text = format!("{MD5}  /a\n").repeat(5);
        let entries = scan_all(text.as_bytes(), &l);
        assert!(matches!(entries.last(), Some(Entry::TooLarge)));
        assert!(entries.len() < 5);
    }

    #[test]
    fn scan_stops_when_the_sink_says_so_or_the_run_is_cancelled() {
        let text = format!("{MD5}  /a\n").repeat(10);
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
}
