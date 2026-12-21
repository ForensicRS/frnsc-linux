//! Detecting a Linux collection and the extras a collector adds to it.
//!
//! [`detect`] probes a [`FileSystem`] (a folder, a zip, a chrooted view) and answers: is there a
//! Linux root, where, which collector made the collection, and which of its text outputs exist.
//! Every path in the resulting [`Layout`] is relative to the filesystem that was handed in.
//!
//! The search is bounded: the filesystem root and at most three levels below it, reading at most
//! [`MAX_DIR_ENTRIES`] directory entries in total. At each level a UAC collection (a `uac.log` file next to
//! a `[root]` directory) wins over a generic Linux root (a directory holding `etc/os-release`, or
//! both `etc/passwd` and `var`); the shallowest level with a match wins; among equals the first
//! path in sorted order wins. Names compare case-sensitively and symbolic links are never followed
//! (a link is neither a marker nor a root nor an extra). Nothing matching is `Ok(None)`; an unreadable
//! directory is skipped, not an error.
//!
//! [`CollectorParserFactory`] (`linux.collector`) emits the layout as one record per host. For UAC it
//! also reads the first [`MAX_LOG_LINES`] lines of `uac.log` (version, command line, host name, time
//! zone, architecture). The record's time is the first log line's time, the start of the collection; if
//! that line has no readable time the record has none. A tree that is not a Linux collection emits no
//! record.

use std::io::{BufRead, BufReader, Read};
use std::sync::Arc;

use forensic_rs::prelude::*;

/// Registration id of [`CollectorParserFactory`].
pub const PARSER_ID: &str = "linux.collector";

/// Directory entries [`detect`] reads in total before it stops looking.
pub const MAX_DIR_ENTRIES: usize = 2_000;
/// Levels below the filesystem root [`detect`] descends.
pub const MAX_DEPTH: usize = 3;
/// Lines of `uac.log` read for the collection's identity.
pub const MAX_LOG_LINES: usize = 4_000;
/// Longest line read from `uac.log`; the rest of a longer line is skipped.
pub const MAX_LINE_BYTES: usize = 16 * 1024 * 1024;
/// Most bytes read from `uac.log` in all.
const MAX_LOG_BYTES: u64 = 64 * 1024 * 1024;
/// Longest value kept from a log line (a command line can be long, a hostile one very long).
const MAX_VALUE_BYTES: usize = 64 * 1024;

const UAC_LOG: &str = "uac.log";
const UAC_ROOT: &str = "[root]";

/// Who made the collection.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Collector {
    /// Unix-like Artifacts Collector: `uac.log` beside a `[root]` directory.
    Uac,
    /// A Linux root with no collector signature (a copy or tarball of `/`).
    Generic,
}

impl Collector {
    /// The name recorded in `linux.collector.name`.
    pub fn name(&self) -> &'static str {
        match self {
            Collector::Uac => "uac",
            Collector::Generic => "generic",
        }
    }
}

/// A text output a collector adds next to the Linux root.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Extra {
    /// A mactime bodyfile.
    Bodyfile,
    /// A process list (`ps` and friends).
    Processes,
    /// Sockets (`ss`, `lsof -i`, `/proc/net/*` dumps).
    Sockets,
    /// Hash lists of executables and running processes.
    Hashes,
}

impl Extra {
    /// The name recorded in `linux.collector.extras`.
    pub fn name(&self) -> &'static str {
        match self {
            Extra::Bodyfile => "bodyfile",
            Extra::Processes => "processes",
            Extra::Sockets => "sockets",
            Extra::Hashes => "hashes",
        }
    }
}

/// Where the Linux root, the collector's extras and its marker are, relative to the filesystem
/// given to [`detect`].
#[non_exhaustive]
#[derive(Debug, Clone)]
pub struct Layout {
    pub collector: Collector,
    /// The Linux root: `/`, `/[root]`, or a folder holding one.
    pub root: FPathBuf,
    /// Extras that exist, by kind in the order [`Extra`] declares them and, within a kind, in
    /// the collector's order of preference.
    pub extras: Vec<(Extra, FPathBuf)>,
    /// The collector's log (`uac.log`), when it has one.
    pub marker: Option<FPathBuf>,
}

impl Layout {
    /// The paths of the extras of one kind, most preferred first.
    pub fn extras_of(&self, kind: Extra) -> impl Iterator<Item = &FPath> {
        self.extras
            .iter()
            .filter(move |(k, _)| *k == kind)
            .map(|(_, p)| p.as_path())
    }

    /// `fs` with [`Self::root`] as its root, for the parsers that read the Linux tree.
    pub fn chroot(&self, fs: Arc<dyn FileSystem>) -> Arc<dyn FileSystem> {
        if self.root.as_str().trim_matches('/').is_empty() {
            fs
        } else {
            Arc::new(ChRootFileSystem::new(self.root.clone(), fs))
        }
    }
}

/// Time zone names that mean UTC.
const UTC_NAMES: [&str; 6] = ["UTC", "Etc/UTC", "UCT", "Etc/UCT", "Zulu", "Etc/Zulu"];
/// Most bytes read from `date.txt`.
const DATE_TXT_BYTES: u64 = 4096;

/// The offset from UTC, in seconds, of the host that was collected: `Some(0)` only when the collection
/// says UTC (the `Time zone:` line of `uac.log` names a UTC zone, or, when it has no such line,
/// `live_response/system/date.txt` prints the word `UTC`; a numeric `+0000` is not enough, a GMT or BST host prints it too); `None` for any other zone and for a
/// collection that says nothing (a log time's own `+0000` is the time of the collector, not the host's zone).
pub fn utc_offset_seconds(fs: &dyn FileSystem, layout: &Layout) -> Option<i32> {
    let marker = layout.marker.as_ref()?;
    if let Some(zone) = read_uac_log(fs, marker).ok().and_then(|log| log.timezone) {
        let zone = zone.trim();
        return UTC_NAMES
            .iter()
            .any(|n| n.eq_ignore_ascii_case(zone))
            .then_some(0);
    }
    let dir = marker.as_str().rsplit_once('/').map_or("", |(d, _)| d);
    let path = child(
        if dir.is_empty() { "/" } else { dir },
        "live_response/system/date.txt",
    );
    if !is_plain_file(fs, &path) {
        return None;
    }
    let mut text = Vec::new();
    fs.open(FPath::new(&path))
        .ok()?
        .take(DATE_TXT_BYTES)
        .read_to_end(&mut text)
        .ok()?;
    String::from_utf8_lossy(&text)
        .split_ascii_whitespace()
        .any(|w| w == "UTC")
        .then_some(0)
}

/// UAC extras by exact path under the UAC folder; the order is the order of preference.
const UAC_EXTRAS: &[(Extra, &str)] = &[
    (Extra::Bodyfile, "bodyfile/bodyfile.txt"),
    (
        Extra::Processes,
        "live_response/process/ps_-axo_pid_user_lstart_args.txt",
    ),
    (
        Extra::Processes,
        "live_response/process/ps_-axo_pid_user_etime_args.txt",
    ),
    (Extra::Processes, "live_response/process/ps_auxwww.txt"),
    (Extra::Processes, "live_response/process/ps.txt"),
    (Extra::Processes, "live_response/process/ps_-ef.txt"),
    (Extra::Processes, "live_response/process/ps_-efl.txt"),
    (
        Extra::Processes,
        "live_response/process/running_processes_full_paths.txt",
    ),
    (Extra::Sockets, "live_response/network/ss_-anp.txt"),
    (Extra::Sockets, "live_response/network/ss_-tanp.txt"),
    (Extra::Sockets, "live_response/network/ss_-uanp.txt"),
    (Extra::Sockets, "live_response/network/lsof_-nPli.txt"),
    (Extra::Sockets, "live_response/network/proc_net_tcp.txt"),
    (Extra::Sockets, "live_response/network/proc_net_tcp6.txt"),
    (Extra::Sockets, "live_response/network/proc_net_udp.txt"),
    (Extra::Sockets, "live_response/network/proc_net_udp6.txt"),
    (Extra::Hashes, "hash_executables/hash_executables.md5"),
    (Extra::Hashes, "hash_executables/hash_executables.sha1"),
    (
        Extra::Hashes,
        "live_response/process/hash_running_processes.md5",
    ),
    (
        Extra::Hashes,
        "live_response/process/hash_running_processes.sha1",
    ),
];

fn child(dir: &str, name: &str) -> String {
    if dir == "/" {
        format!("/{name}")
    } else {
        format!("{dir}/{name}")
    }
}

/// A regular file at `path` (not a directory, not a symbolic link).
fn is_plain_file(fs: &dyn FileSystem, path: &str) -> bool {
    let p = FPath::new(path);
    matches!(fs.metadata(p), Ok(m) if m.file_type == VFileType::File) && fs.read_link(p).is_err()
}

struct Listing {
    files: Vec<String>,
    dirs: Vec<String>,
}

impl Listing {
    fn has_file(&self, name: &str) -> bool {
        self.files.iter().any(|n| n == name)
    }
    fn has_dir(&self, name: &str) -> bool {
        self.dirs.iter().any(|n| n == name)
    }
}

/// Finds the Linux collection in `fs`; see the module docs for the rules.
pub fn detect(fs: &dyn FileSystem) -> ForensicResult<Option<Layout>> {
    let mut budget = MAX_DIR_ENTRIES;
    let mut level: Vec<String> = vec!["/".to_string()];
    for depth in 0..=MAX_DEPTH {
        let mut uac: Option<String> = None;
        let mut generic: Option<String> = None;
        let mut next: Vec<String> = Vec::new();
        for dir in &level {
            if budget == 0 {
                break;
            }
            let Ok(iter) = fs.read_dir(FPath::new(dir)) else {
                continue;
            };
            let mut listing = Listing {
                files: Vec::new(),
                dirs: Vec::new(),
            };
            let mut iter = iter;
            while budget > 0 {
                let Some(item) = iter.next() else { break };
                budget -= 1;
                let Ok(entry) = item else { continue };
                let Some(name) = entry.file_name() else {
                    continue;
                };
                if name.is_empty() || name == "." || name == ".." || name.contains('/') {
                    continue;
                }
                match entry.file_type {
                    VFileType::File => listing.files.push(name.to_string()),
                    VFileType::Directory => listing.dirs.push(name.to_string()),
                    VFileType::Symlink => {}
                }
            }
            listing.files.sort();
            listing.dirs.sort();
            if listing.has_file(UAC_LOG) && listing.has_dir(UAC_ROOT) {
                uac.get_or_insert_with(|| dir.clone());
            } else if generic.is_none() && looks_like_linux_root(fs, dir, &listing) {
                generic = Some(dir.clone());
            }
            if depth < MAX_DEPTH {
                next.extend(listing.dirs.iter().map(|n| child(dir, n)));
            }
        }
        if let Some(dir) = uac {
            return Ok(Some(uac_layout(fs, &dir)));
        }
        if let Some(dir) = generic {
            return Ok(Some(Layout {
                collector: Collector::Generic,
                root: FPathBuf::from(dir.as_str()),
                extras: Vec::new(),
                marker: None,
            }));
        }
        if next.is_empty() || budget == 0 {
            break;
        }
        // By path components, so "/a/z" comes before "/a-b/x" (a plain string sort puts "-" first).
        next.sort_by(|a, b| a.split('/').cmp(b.split('/')));
        level = next;
    }
    Ok(None)
}

fn looks_like_linux_root(fs: &dyn FileSystem, dir: &str, listing: &Listing) -> bool {
    if !listing.has_dir("etc") {
        return false;
    }
    let etc = child(dir, "etc");
    is_plain_file(fs, &child(&etc, "os-release"))
        || (listing.has_dir("var") && is_plain_file(fs, &child(&etc, "passwd")))
}

fn uac_layout(fs: &dyn FileSystem, dir: &str) -> Layout {
    let extras = UAC_EXTRAS
        .iter()
        .map(|(kind, rel)| (*kind, child(dir, rel)))
        .filter(|(_, path)| is_plain_file(fs, path))
        .map(|(kind, path)| (kind, FPathBuf::from(path.as_str())))
        .collect::<Vec<_>>();
    // Declaration order of the kinds; the sort is stable so each kind keeps its preference order.
    let mut extras = extras;
    extras.sort_by_key(|(kind, _)| *kind);
    Layout {
        collector: Collector::Uac,
        root: FPathBuf::from(child(dir, UAC_ROOT).as_str()),
        extras,
        marker: Some(FPathBuf::from(child(dir, UAC_LOG).as_str())),
    }
}

/// What the head of `uac.log` tells about the collection.
#[derive(Debug, Default, PartialEq, Eq)]
struct UacLog {
    started: Option<ForensicTimestamp>,
    version: Option<String>,
    command_line: Option<String>,
    hostname: Option<String>,
    timezone: Option<String>,
    architecture: Option<String>,
    /// Output fields whose value came from a line cut at a size cap, in the order met.
    truncated_keys: Vec<&'static str>,
}

/// `2026-08-01 09:34:25 +0000`: date, time and numeric offset.
fn parse_log_time(date: &str, time: &str, zone: &str) -> Option<ForensicTimestamp> {
    let zone = zone.as_bytes();
    if zone.len() != 5
        || !matches!(zone[0], b'+' | b'-')
        || !zone[1..].iter().all(u8::is_ascii_digit)
    {
        return None;
    }
    let rfc = format!(
        "{date}T{time}{}{}:{}",
        zone[0] as char,
        std::str::from_utf8(&zone[1..3]).ok()?,
        std::str::from_utf8(&zone[3..5]).ok()?
    );
    crate::containers::time::parse_rfc3339_nano(&rfc)
}

fn parse_log_line(log: &mut UacLog, first: bool, cut: bool, line: &str) {
    let mut parts = line.splitn(5, ' ');
    let (Some(date), Some(time), Some(zone), Some(_level), Some(message)) = (
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
    ) else {
        return;
    };
    if first {
        log.started = parse_log_time(date, time, zone);
    }
    let message = message.trim();
    let mut flagged: Option<&'static str> = None;
    let mut keep = |slot: &mut Option<String>, value: &str, key: &'static str| {
        if slot.is_none() {
            *slot = Some(value.trim().to_string());
            if cut {
                flagged = Some(key);
            }
        }
    };
    if let Some(v) = message.strip_prefix("Unix-like Artifacts Collector ") {
        keep(&mut log.version, v, "linux.collector.version");
    } else if let Some(v) = message.strip_prefix("Command line:") {
        keep(&mut log.command_line, v, "linux.collector.command_line");
    } else if let Some(v) = message.strip_prefix("Hostname:") {
        keep(&mut log.hostname, v, "host.name");
    } else if let Some(v) = message.strip_prefix("Time zone:") {
        keep(&mut log.timezone, v, "linux.collector.timezone");
    } else if let Some(v) = message.strip_prefix("System architecture:") {
        keep(&mut log.architecture, v, "host.architecture");
    }
    if let Some(key) = flagged {
        log.truncated_keys.push(key);
    }
}

/// Reads one line of at most [`MAX_LINE_BYTES`] into `buf` (terminator stripped); the rest of a longer
/// line is skipped without being kept. `None` at end of input; otherwise `Some(cut)`, where `cut` says
/// the line was longer than what `buf` keeps (the read cap, or [`MAX_VALUE_BYTES`]).
fn read_capped_line<R: BufRead>(
    reader: &mut R,
    buf: &mut Vec<u8>,
) -> std::io::Result<Option<bool>> {
    buf.clear();
    let n = (&mut *reader)
        .take(MAX_LINE_BYTES as u64 + 1)
        .read_until(b'\n', buf)?;
    if n == 0 {
        return Ok(None);
    }
    let mut cut = false;
    if buf.last() == Some(&b'\n') {
        buf.pop();
    } else if buf.len() > MAX_LINE_BYTES {
        buf.truncate(MAX_LINE_BYTES);
        cut = true;
        loop {
            let available = reader.fill_buf()?;
            if available.is_empty() {
                break;
            }
            match available.iter().position(|b| *b == b'\n') {
                Some(at) => {
                    reader.consume(at + 1);
                    break;
                }
                None => {
                    let len = available.len();
                    reader.consume(len);
                }
            }
        }
    }
    if buf.last() == Some(&b'\r') {
        buf.pop();
    }
    cut |= buf.len() > MAX_VALUE_BYTES;
    buf.truncate(MAX_VALUE_BYTES);
    Ok(Some(cut))
}

fn read_uac_log(fs: &dyn FileSystem, path: &FPath) -> ForensicResult<UacLog> {
    let file = fs
        .open(path)
        .map_err(|e| e.with_path(FPathBuf::from(path.as_str())))?;
    let mut reader = BufReader::new(file.take(MAX_LOG_BYTES));
    let mut log = UacLog::default();
    let mut buf = Vec::new();
    let mut number = 0usize;
    while number < MAX_LOG_LINES {
        let cut = read_capped_line(&mut reader, &mut buf).map_err(|e| {
            ForensicError::io_error_with_source(e, format!("{PARSER_ID}: reading {path}"))
        })?;
        let Some(cut) = cut else { break };
        number += 1;
        parse_log_line(&mut log, number == 1, cut, &String::from_utf8_lossy(&buf));
    }
    Ok(log)
}

/// Emits the [`Layout`] of the collection as one `linux.collector` record.
pub struct CollectorParserFactory {
    descriptor: ParserDescriptor,
}

impl Default for CollectorParserFactory {
    fn default() -> Self {
        Self {
            descriptor: ParserDescriptor::new(
                PARSER_ID,
                "Linux collection layout and collector",
                "Detects a Linux root and the collector that made the collection (UAC or a plain \
                 tree) and emits one record with the root, the collector's extra outputs and, for \
                 UAC, the collection's version, command line, host and start time; emits nothing \
                 for a tree that is not a Linux collection",
                env!("CARGO_PKG_VERSION"),
            )
            .with_artifacts(vec![Artifact::from(LinuxArtifacts::Other(
                "collector".to_string(),
            ))]),
        }
    }
}

impl CollectorParserFactory {
    pub fn new() -> Self {
        Self::default()
    }
}

impl ArtifactParserFactory for CollectorParserFactory {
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
        let described = layout.marker.clone().unwrap_or_else(|| layout.root.clone());
        let source = ctx.register_source(SourceKey::Path(described.as_str().to_string()));

        Ok(ParserRun::push(move |out| {
            if cancellation.is_cancelled() {
                return Ok(());
            }
            let log = layout
                .marker
                .as_deref()
                .map(|marker| read_uac_log(fs.as_ref(), marker));
            let mut data = ForensicData::new(
                &host,
                Artifact::from(LinuxArtifacts::Other("collector".to_string())),
                source.mint(acquisition, Recovery::Allocated),
            );
            data.set(ARTIFACT_PATH, described.as_str().to_string());
            data.set("linux.collector.name", layout.collector.name());
            data.set("linux.collector.root", layout.root.as_str().to_string());
            let extras: Vec<Text> = layout
                .extras
                .iter()
                .map(|(kind, path)| Text::from(format!("{}:{}", kind.name(), path.as_str())))
                .collect();
            data.set("linux.collector.extras", extras);
            let mut log_error = None;
            match log {
                Some(Ok(log)) => {
                    if let Some(ts) = log.started {
                        data.set(TIMESTAMP, ts);
                    }
                    if let Some(v) = log.version {
                        data.set("linux.collector.version", v);
                    }
                    if let Some(v) = log.command_line {
                        data.set("linux.collector.command_line", v);
                    }
                    if let Some(v) = log.hostname {
                        data.set("host.name", v.clone());
                        data.set(HOST_HOSTNAME, v);
                    }
                    if let Some(v) = log.timezone {
                        data.set("linux.collector.timezone", v);
                    }
                    if let Some(v) = log.architecture {
                        data.set("host.architecture", v);
                    }
                    if !log.truncated_keys.is_empty() {
                        data.set("linux.collector.truncated", true);
                        let keys: Vec<Text> = log
                            .truncated_keys
                            .iter()
                            .map(|k| Text::from(k.to_string()))
                            .collect();
                        data.set("linux.collector.truncated_keys", keys);
                    }
                }
                Some(Err(e)) => log_error = Some(e),
                None => {}
            }
            if out.emit(Ok(data)).is_stop() {
                return Ok(());
            }
            if let Some(e) = log_error {
                let _ = out.emit(Err(e));
            }
            Ok(())
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn log_time_honours_the_numeric_offset() {
        let ts = parse_log_time("2026-08-01", "09:34:25", "+0200").unwrap();
        // 09:34:25 at +02:00 is 07:34:25 UTC.
        assert_eq!(ts.to_unix_secs(), 1785569665);
    }

    #[test]
    fn log_time_rejects_garbage() {
        assert!(parse_log_time("2026-13-01", "09:34:25", "+0000").is_none());
        assert!(parse_log_time("2026-08-01", "09:34:25", "UTC").is_none());
        assert!(parse_log_time("2026-08-01", "09:34:25", "+00é0").is_none());
    }

    #[test]
    fn a_long_line_is_cut_and_the_next_line_still_read() {
        let mut bytes = vec![b'a'; MAX_LINE_BYTES + 10];
        bytes.extend_from_slice(b"\nnext\r\n");
        let mut reader = BufReader::new(&bytes[..]);
        let mut buf = Vec::new();
        assert_eq!(read_capped_line(&mut reader, &mut buf).unwrap(), Some(true));
        assert_eq!(buf.len(), MAX_VALUE_BYTES);
        assert_eq!(
            read_capped_line(&mut reader, &mut buf).unwrap(),
            Some(false)
        );
        assert_eq!(buf, b"next");
        assert_eq!(read_capped_line(&mut reader, &mut buf).unwrap(), None);
    }

    #[test]
    fn log_lines_fill_the_fields_first_wins() {
        let mut log = UacLog::default();
        parse_log_line(
            &mut log,
            true,
            false,
            "2026-08-01 09:34:25 +0000 INF Hostname: a",
        );
        parse_log_line(
            &mut log,
            false,
            false,
            "2026-08-01 09:34:26 +0000 INF Hostname: b",
        );
        parse_log_line(&mut log, false, false, "short");
        assert_eq!(log.hostname.as_deref(), Some("a"));
        assert!(log.started.is_some());
    }
}
