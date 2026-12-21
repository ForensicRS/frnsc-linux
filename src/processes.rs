//! The process lists a collector writes next to the Linux root (UAC's `live_response/process/`),
//! parsed by [`ProcessesParserFactory`] (`linux.processes`).
//!
//! # Formats
//!
//! Every `ps` file names its columns on its first line and the parser follows that header
//! ([`PsHeader`]): `PID USER STARTED COMMAND` (`ps -o pid,user,lstart,args`), `PID USER ELAPSED COMMAND`
//! (`etime`), `USER PID %CPU ... START TIME COMMAND` (`ps aux`), `UID PID PPID ... CMD` (`ps -ef`) and
//! `PID TTY TIME CMD` (`ps`). The command is always the last column and is the rest of the line, spaces
//! and tabs kept; every column before it is one word, except `STARTED` (`lstart`: five words,
//! `Sat Aug  1 09:28:45 2026`). A word that is not valid for its column is left out of the record and named
//! in `linux.processes.bad_fields`; only a pid that is not a number makes the line an error.
//!
//! # Times
//!
//! `lstart` is local time without a zone. `process.start` (and the record's time) is set only when
//! [`utc_offset_seconds`](crate::collector::utc_offset_seconds) knows the offset of the collected host;
//! otherwise the text goes to `linux.processes.start_raw` and the record has no time. `etime` becomes
//! `process.uptime` in seconds and is never turned into a time; `STIME`/`START` (no date) is only
//! `start_raw`. Nothing is dated by the parse or by the collection.
//!
//! # Several files
//!
//! The first ps file of the layout's order of preference with a usable header and a row is the primary:
//! one record per row (an empty file or one with an unusable header costs one error and is passed over). The other
//! ps files and `running_processes_full_paths.txt` (`ls -l /proc/*/exe`) only add what the primary row
//! lacks, by pid, through a map of at most [`MAX_PIDS`] pids; `linux.processes.joined` names each field
//! taken from another file. Only the `exe` file gives `process.executable` (a ` (deleted)` suffix is
//! dropped and sets `linux.processes.exe_deleted`). A pid only a secondary file lists has no record.
//!
//! # Bounds
//!
//! Files are streamed line by line: at most [`MAX_FILE_BYTES`] are read, a line is kept to
//! [`MAX_LINE_BYTES`] (a longer one is cut and its record has `linux.processes.truncated`), and after
//! [`MAX_RECORDS`] lines (records and errors) the rest is only counted, in one trailing error. A value
//! taken from a secondary file that is over [`MAX_JOIN_VALUE`] bytes, or a pid past the map's cap, is
//! not joined and one error says how many.
//!
//! The files of a collection are captured one after another, so the join by pid is across different
//! instants: a pid that was reused between two captures can attach another process's parent, user or
//! executable. `linux.processes.joined` marks every such field so a reader can weigh it. Worst-case memory of
//! the join map is its pids (at most [`MAX_PIDS`] entries, each a `Join` of about 150-180 bytes) plus the
//! strings they own (user name, start text, executable path; a path at most [`MAX_JOIN_VALUE`] bytes), all
//! under one byte budget of about [`MAX_JOIN_BYTES`] (64 MiB; an estimate of the entries and strings, the hash
//! table's own overhead is not charged, so the peak can reach about twice that); a pid or value past it is not joined and is counted
//! in the same error as the other losses. A record also gets a copy of its pid's path.

use std::collections::HashMap;
use std::io::{BufReader, Read};

use forensic_rs::prelude::*;

use crate::collector::{detect, utc_offset_seconds, Extra};
use crate::text::read_line_capped;

/// Registration id of [`ProcessesParserFactory`].
pub const PARSER_ID: &str = "linux.processes";

/// Most bytes read from one file.
pub const MAX_FILE_BYTES: u64 = crate::log::text::MAX_DECOMPRESSED_BYTES;
/// Longest line kept; the rest of a longer line is dropped and the record flagged.
pub const MAX_LINE_BYTES: usize = 16 * 1024 * 1024;
/// Most lines (records and errors) taken from one file.
pub const MAX_RECORDS: u64 = 10_000_000;
/// Most pids the join map holds.
pub const MAX_PIDS: usize = 262_144;
/// Longest value taken from a secondary file (a path is at most 4096 bytes on Linux).
pub const MAX_JOIN_VALUE: usize = 4096;
/// Most bytes the join map may hold: each pid's `Join` (about 150-180 bytes) plus the strings it
/// owns (user name, start text, executable path). A value or pid past it is not joined and is counted.
pub const MAX_JOIN_BYTES: usize = 64 * 1024 * 1024;
/// Longest user, start or elapsed word kept from a row.
const MAX_WORD: usize = 256;

const READ_CHUNK: usize = 64 * 1024;
const CANCEL_EVERY: u64 = 4096; // a power of two

/// The file that lists `/proc/<pid>/exe` links.
const EXE_FILE: &str = "running_processes_full_paths.txt";

/// A time from `lstart`.
pub type Time = ForensicTimestamp;

/// Why a line (or a header) is not usable.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PsError {
    /// The header has no `PID` column.
    NoPidColumn,
    /// The header has no `COMMAND`/`CMD`/`ARGS` column.
    NoCommandColumn,
    /// The command column is not the last one.
    CommandNotLast,
    /// The line has fewer words than the header's columns before the command.
    TooFewColumns { found: usize, need: usize },
    /// The pid is not a number.
    BadPid,
    /// The command column is empty.
    EmptyCommand,
    /// The line was cut at the line cap and what was left is not a whole row.
    LineTooLong { kept: usize },
    /// Not a `/proc/<pid>/exe` listing.
    NotAnExeLine,
}

impl std::fmt::Display for PsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PsError::NoPidColumn => write!(f, "the header has no PID column"),
            PsError::NoCommandColumn => write!(f, "the header has no COMMAND, CMD or ARGS column"),
            PsError::CommandNotLast => write!(f, "the command column is not the last one"),
            PsError::TooFewColumns { found, need } => {
                write!(
                    f,
                    "{found} word(s) where the header needs {need} before the command"
                )
            }
            PsError::BadPid => write!(f, "the pid is not a number"),
            PsError::EmptyCommand => write!(f, "the command is empty"),
            PsError::LineTooLong { kept } => write!(
                f,
                "the line is longer than the {kept}-byte cap and what was kept is not a whole row"
            ),
            PsError::NotAnExeLine => write!(f, "not a /proc/<pid>/exe listing"),
        }
    }
}

impl std::error::Error for PsError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Column {
    Pid,
    Ppid,
    User,
    /// `lstart`: five words.
    Started,
    Elapsed,
    /// `STIME`/`START`: one word, no date.
    Stime,
    Command,
    Other,
}

impl Column {
    fn width(self) -> usize {
        if self == Column::Started {
            5
        } else {
            1
        }
    }
}

/// The columns a ps file names on its first line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PsHeader {
    /// Every column in order; the last is the command.
    columns: Vec<Column>,
}

impl PsHeader {
    /// Reads a header line (`PID USER STARTED COMMAND`, `UID PID PPID ... CMD`, ...).
    pub fn parse(line: &str) -> Result<PsHeader, PsError> {
        let mut columns = Vec::new();
        for word in line.split_ascii_whitespace() {
            let upper = word.to_ascii_uppercase();
            columns.push(match upper.as_str() {
                "PID" => Column::Pid,
                "PPID" => Column::Ppid,
                "USER" | "UID" | "EUSER" | "RUSER" => Column::User,
                "STARTED" | "LSTART" => Column::Started,
                "ELAPSED" | "ETIME" => Column::Elapsed,
                "STIME" | "START" => Column::Stime,
                "COMMAND" | "CMD" | "ARGS" => Column::Command,
                _ => Column::Other,
            });
        }
        if !columns.contains(&Column::Pid) {
            return Err(PsError::NoPidColumn);
        }
        match columns.iter().position(|c| *c == Column::Command) {
            None => return Err(PsError::NoCommandColumn),
            Some(at) if at + 1 != columns.len() => return Err(PsError::CommandNotLast),
            Some(_) => {}
        }
        Ok(PsHeader { columns })
    }

    /// Whether rows carry a parent pid.
    pub fn has_parent_pid(&self) -> bool {
        self.columns.contains(&Column::Ppid)
    }

    /// Whether rows carry a full `lstart` start time.
    pub fn has_lstart(&self) -> bool {
        self.columns.contains(&Column::Started)
    }

    /// Whether rows carry an elapsed time.
    pub fn has_elapsed(&self) -> bool {
        self.columns.contains(&Column::Elapsed)
    }

    /// Words a row has before its command.
    fn words_before_command(&self) -> usize {
        self.columns.iter().map(|c| c.width()).sum::<usize>() - 1
    }
}

/// Who runs a process: a name, or the numeric id ps prints when it has no name.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PsUser {
    Name(String),
    Id(u32),
}

/// `lstart`: local time of the collected host, no zone.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LocalTime {
    pub year: u16,
    pub month: u8,
    pub day: u8,
    pub hour: u8,
    pub minute: u8,
    pub second: u8,
}

impl LocalTime {
    /// The instant this local time is when the host was `offset_seconds` ahead of UTC.
    pub fn to_timestamp(&self, offset_seconds: i32) -> Option<Time> {
        if offset_seconds.unsigned_abs() >= 24 * 3600 {
            return None;
        }
        let sign = if offset_seconds < 0 { '-' } else { '+' };
        let abs = offset_seconds.unsigned_abs();
        let rfc = format!(
            "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}{sign}{:02}:{:02}",
            self.year,
            self.month,
            self.day,
            self.hour,
            self.minute,
            self.second,
            abs / 3600,
            abs % 3600 / 60
        );
        crate::containers::time::parse_rfc3339_nano(&rfc)
    }
}

/// One row of a ps file.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Default)]
pub struct PsRow {
    pub pid: u32,
    pub ppid: Option<u32>,
    pub user: Option<PsUser>,
    /// The `lstart` column, when there is one and it is a valid date.
    pub lstart: Option<LocalTime>,
    /// The text of the start column (`lstart` words joined by a space, or `STIME`).
    pub start_raw: Option<String>,
    /// The `etime` column in seconds.
    pub elapsed_secs: Option<u64>,
    /// The rest of the line; the command's spaces and tabs are kept.
    pub command: String,
    /// Columns that held something that is not a value of their type, in column order.
    pub bad_fields: Vec<&'static str>,
}

impl PsRow {
    /// The command is in square brackets, as ps shows a kernel thread. Only what argv says: a
    /// process can set its own argv to look like one, so this is never called a kernel thread.
    pub fn is_bracketed(&self) -> bool {
        self.command.starts_with('[') && self.command.ends_with(']')
    }
}

fn next_word<'a>(rest: &mut &'a str) -> Option<&'a str> {
    let text = rest.trim_start_matches(|c: char| c.is_ascii_whitespace());
    if text.is_empty() {
        *rest = text;
        return None;
    }
    let end = text
        .find(|c: char| c.is_ascii_whitespace())
        .unwrap_or(text.len());
    let (word, after) = text.split_at(end);
    *rest = after;
    Some(word)
}

pub(crate) fn parse_u32(word: &str) -> Option<u32> {
    if word.is_empty() || word.len() > 10 || !word.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    word.parse().ok()
}

fn parse_small(word: &str) -> Option<u64> {
    if word.is_empty() || word.len() > 9 || !word.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    word.parse().ok()
}

const DAYS: [&str; 7] = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];
const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

/// `Sat Aug  1 09:28:45 2026` as five words.
fn parse_lstart(words: &[&str; 5]) -> Option<LocalTime> {
    let [dow, month, day, time, year] = *words;
    if !DAYS.contains(&dow) {
        return None;
    }
    let month = MONTHS.iter().position(|m| *m == month)? as u8 + 1;
    let day = u8::try_from(parse_small(day)?).ok()?;
    let year = u16::try_from(parse_small(year)?).ok()?;
    if year < 1000 || day == 0 {
        return None;
    }
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let last = match month {
        2 if leap => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    };
    if day > last {
        return None;
    }
    let mut parts = time.split(':');
    let (h, m, s) = (parts.next()?, parts.next()?, parts.next()?);
    if parts.next().is_some() {
        return None;
    }
    let (hour, minute, second) = (
        u8::try_from(parse_small(h)?).ok()?,
        u8::try_from(parse_small(m)?).ok()?,
        u8::try_from(parse_small(s)?).ok()?,
    );
    if hour > 23 || minute > 59 || second > 59 {
        return None;
    }
    Some(LocalTime {
        year,
        month,
        day,
        hour,
        minute,
        second,
    })
}

/// `[[dd-]hh:]mm:ss` in seconds.
fn parse_elapsed(word: &str) -> Option<u64> {
    let (days, clock) = match word.split_once('-') {
        Some((d, rest)) => (parse_small(d)?, rest),
        None => (0, word),
    };
    let mut nums = [0u64; 3];
    let mut count = 0;
    for part in clock.split(':') {
        *nums.get_mut(count)? = parse_small(part)?;
        count += 1;
    }
    let [h, m, s] = match count {
        2 => [0, nums[0], nums[1]],
        3 => nums,
        _ => return None,
    };
    days.checked_mul(86_400)?
        .checked_add(h.checked_mul(3_600)?)?
        .checked_add(m.checked_mul(60)?)?
        .checked_add(s)
}

/// Parses one row of a ps file under its header.
pub fn parse_ps_line(header: &PsHeader, line: &str) -> Result<PsRow, PsError> {
    let need = header.words_before_command();
    let mut rest = line;
    let mut found = 0usize;
    let mut row = PsRow::default();
    let mut pid = None;
    let mut bad: Vec<&'static str> = Vec::new();
    let columns = header
        .columns
        .split_last()
        .map(|(_, before)| before)
        .unwrap_or(&[]);
    for column in columns {
        let before = rest;
        let mut words: [&str; 5] = [""; 5];
        for slot in words.iter_mut().take(column.width()) {
            *slot = next_word(&mut rest).ok_or(PsError::TooFewColumns { found, need })?;
            found += 1;
        }
        let word = words[0];
        match column {
            Column::Pid => pid = Some(parse_u32(word).ok_or(PsError::BadPid)?),
            Column::Ppid => match parse_u32(word) {
                Some(v) => row.ppid = Some(v),
                None => bad.push("ppid"),
            },
            Column::User => {
                if word.len() > MAX_WORD {
                    bad.push("user");
                } else {
                    row.user = Some(match parse_u32(word) {
                        Some(id) => PsUser::Id(id),
                        None => PsUser::Name(word.to_string()),
                    });
                }
            }
            Column::Started => {
                let raw = before
                    .get(..before.len() - rest.len())
                    .unwrap_or("")
                    .trim_start_matches(|c: char| c.is_ascii_whitespace())
                    .to_string();
                if raw.len() > MAX_WORD {
                    bad.push("start");
                } else {
                    row.lstart = parse_lstart(&words);
                    if row.lstart.is_none() {
                        bad.push("start");
                    }
                    row.start_raw = Some(raw);
                }
            }
            Column::Stime => {
                if word.len() > MAX_WORD {
                    bad.push("start");
                } else {
                    row.start_raw = Some(word.to_string());
                }
            }
            Column::Elapsed => match parse_elapsed(word) {
                Some(v) => row.elapsed_secs = Some(v),
                None => bad.push("elapsed"),
            },
            Column::Command | Column::Other => {}
        }
    }
    let command = rest.trim_start_matches(|c: char| c.is_ascii_whitespace());
    if command.is_empty() {
        return Err(PsError::EmptyCommand);
    }
    row.pid = pid.ok_or(PsError::BadPid)?;
    row.command = command.to_string();
    row.bad_fields = bad;
    Ok(row)
}

/// A `/proc/<pid>/exe -> target` line of `ls -l`.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExeLink {
    pub pid: u32,
    pub path: String,
    /// The target ended with ` (deleted)` (dropped from [`Self::path`]).
    pub deleted: bool,
}

/// Parses one line of `running_processes_full_paths.txt`. `Ok(None)` is a process whose link could not
/// be read (kernel threads, no permission): the line names the pid and no target.
pub fn parse_exe_line(line: &str) -> Result<Option<ExeLink>, PsError> {
    for (at, _) in line.match_indices("/proc/") {
        if line[..at]
            .chars()
            .next_back()
            .is_some_and(|c| !c.is_ascii_whitespace())
        {
            continue;
        }
        let Some(after) = line.get(at + 6..) else {
            continue;
        };
        let digits = after.bytes().take_while(u8::is_ascii_digit).count();
        let (Some(pid), Some(tail)) = (
            after.get(..digits).and_then(parse_u32),
            after.get(digits..).and_then(|t| t.strip_prefix("/exe")),
        ) else {
            continue;
        };
        if tail.trim().is_empty() {
            return Ok(None);
        }
        let Some(target) = tail.strip_prefix(" -> ") else {
            return Err(PsError::NotAnExeLine);
        };
        let (path, deleted) = match target.strip_suffix(" (deleted)") {
            Some(path) => (path, true),
            None => (target, false),
        };
        if path.is_empty() {
            return Ok(None);
        }
        return Ok(Some(ExeLink {
            pid,
            path: path.to_string(),
            deleted,
        }));
    }
    Err(PsError::NotAnExeLine)
}

/// The sizes the scans enforce; the production values are the public constants.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Limits {
    pub max_bytes: u64,
    pub max_line: usize,
    pub max_records: u64,
    pub max_pids: usize,
    pub max_join_bytes: usize,
}

const LIMITS: Limits = Limits {
    max_bytes: MAX_FILE_BYTES,
    max_line: MAX_LINE_BYTES,
    max_records: MAX_RECORDS,
    max_pids: MAX_PIDS,
    max_join_bytes: MAX_JOIN_BYTES,
};

/// What a scan found, in file order.
#[derive(Debug)]
pub(crate) enum Entry<T> {
    Row {
        number: u64,
        row: Box<T>,
        /// The line was cut at the line cap.
        cut: bool,
        /// The line had bytes that are not UTF-8.
        lossy: bool,
    },
    Bad {
        number: u64,
        error: PsError,
    },
    /// After the record cap: lines left uncounted as records.
    Skipped(u64),
    /// The file is longer than the byte cap; nothing past it was read.
    TooLarge,
    /// The reader failed.
    Failed(std::io::Error),
}

pub(crate) enum Item<'a> {
    Line {
        number: u64,
        bytes: &'a [u8],
        cut: bool,
    },
    Skipped(u64),
    TooLarge,
    Failed(std::io::Error),
}

/// Streams the non-blank lines of `reader` to `sink` (which returns false to stop), one at a time.
pub(crate) fn drive<R: Read>(
    reader: R,
    limits: &Limits,
    cancelled: &dyn Fn() -> bool,
    sink: &mut dyn FnMut(Item<'_>) -> bool,
) {
    let mut reader =
        BufReader::with_capacity(READ_CHUNK, reader.take(limits.max_bytes.saturating_add(1)));
    let mut buf: Vec<u8> = Vec::new();
    let (mut number, mut consumed, mut emitted, mut skipped) = (0u64, 0u64, 0u64, 0u64);
    if cancelled() {
        return;
    }
    loop {
        let read = match read_line_capped(&mut reader, &mut buf, limits.max_line) {
            Ok(Some(read)) => read,
            Ok(None) => break,
            Err(e) => {
                sink(Item::Failed(e));
                return;
            }
        };
        number += 1;
        consumed += read.consumed;
        if consumed > limits.max_bytes {
            if !sink(Item::TooLarge) {
                return;
            }
            break;
        }
        if number & (CANCEL_EVERY - 1) == 0 && cancelled() {
            return;
        }
        if buf.last() == Some(&b'\r') {
            buf.pop();
        }
        if buf.iter().all(u8::is_ascii_whitespace) {
            continue;
        }
        if emitted >= limits.max_records {
            skipped += 1;
            continue;
        }
        emitted += 1;
        if !sink(Item::Line {
            number,
            bytes: &buf,
            cut: read.cut,
        }) {
            return;
        }
    }
    if skipped > 0 {
        sink(Item::Skipped(skipped));
    }
}

/// Streams the rows of a ps file. The first non-blank line is the header; one that is not a usable
/// header is a single `Bad` and ends the scan.
pub(crate) fn scan_ps<R: Read>(
    reader: R,
    limits: &Limits,
    cancelled: &dyn Fn() -> bool,
    sink: &mut dyn FnMut(Entry<PsRow>) -> bool,
) {
    let mut header: Option<PsHeader> = None;
    let mut header_text = String::new();
    drive(reader, limits, cancelled, &mut |item| match item {
        Item::Line { number, bytes, cut } => {
            let text = String::from_utf8_lossy(bytes);
            let lossy = matches!(text, std::borrow::Cow::Owned(_));
            let Some(h) = &header else {
                return match PsHeader::parse(&text) {
                    Ok(h) => {
                        header = Some(h);
                        header_text = text.to_string();
                        true
                    }
                    Err(error) => {
                        sink(Entry::Bad { number, error });
                        false
                    }
                };
            };
            // A header repeated inside the file (two runs concatenated) is not a row.
            if text
                .split_ascii_whitespace()
                .eq(header_text.split_ascii_whitespace())
            {
                return true;
            }
            sink(match parse_ps_line(h, &text) {
                Ok(row) => Entry::Row {
                    number,
                    row: Box::new(row),
                    cut,
                    lossy,
                },
                Err(_) if cut => Entry::Bad {
                    number,
                    error: PsError::LineTooLong { kept: bytes.len() },
                },
                Err(error) => Entry::Bad { number, error },
            })
        }
        Item::Skipped(n) => sink(Entry::Skipped(n)),
        Item::TooLarge => sink(Entry::TooLarge),
        Item::Failed(e) => sink(Entry::Failed(e)),
    });
}

/// Streams the `/proc/<pid>/exe` links of `running_processes_full_paths.txt`; a process with no
/// readable link is skipped.
pub(crate) fn scan_exe<R: Read>(
    reader: R,
    limits: &Limits,
    cancelled: &dyn Fn() -> bool,
    sink: &mut dyn FnMut(Entry<ExeLink>) -> bool,
) {
    drive(reader, limits, cancelled, &mut |item| match item {
        Item::Line { number, bytes, cut } => {
            let text = String::from_utf8_lossy(bytes);
            let lossy = matches!(text, std::borrow::Cow::Owned(_));
            match parse_exe_line(&text) {
                Ok(Some(link)) => sink(Entry::Row {
                    number,
                    row: Box::new(link),
                    cut,
                    lossy,
                }),
                Ok(None) => true,
                Err(error) => sink(Entry::Bad { number, error }),
            }
        }
        Item::Skipped(n) => sink(Entry::Skipped(n)),
        Item::TooLarge => sink(Entry::TooLarge),
        Item::Failed(e) => sink(Entry::Failed(e)),
    });
}

/// Parses the process lists of a collection (`linux.processes`); see the module docs.
pub struct ProcessesParserFactory {
    descriptor: ParserDescriptor,
    limits: Limits,
}

impl Default for ProcessesParserFactory {
    fn default() -> Self {
        Self {
            limits: LIMITS,
            descriptor: ParserDescriptor::new(
                PARSER_ID,
                "Collector process lists (ps)",
                "Streams the ps output a collection carries (UAC's live_response/process): one \
                 record per process with its pid, parent, user, command line and, when the \
                 collection states a UTC host, its start time; the pid-matched executable of \
                 running_processes_full_paths.txt; nothing for a collection that has none",
                env!("CARGO_PKG_VERSION"),
            )
            .with_artifacts(vec![Artifact::from(LinuxArtifacts::Other(
                "processes".to_string(),
            ))]),
        }
    }
}

impl ProcessesParserFactory {
    pub fn new() -> Self {
        Self::default()
    }

    /// Lowers the line cap (default [`MAX_RECORDS`]); for tests and callers that want fewer.
    pub fn with_max_records(mut self, max: u64) -> Self {
        self.limits.max_records = max.min(MAX_RECORDS);
        self
    }

    /// Lowers the join map's byte budget (default [`MAX_JOIN_BYTES`]).
    pub fn with_max_join_bytes(mut self, max: usize) -> Self {
        self.limits.max_join_bytes = max.min(MAX_JOIN_BYTES);
        self
    }

    /// Lowers the join map's pid cap (default [`MAX_PIDS`]).
    pub fn with_max_pids(mut self, max: usize) -> Self {
        self.limits.max_pids = max.min(MAX_PIDS);
        self
    }
}

/// A value taken from another file, and the index of that file.
struct Sourced<T> {
    value: T,
    from: usize,
}

#[derive(Default)]
struct Join {
    ppid: Option<Sourced<u32>>,
    user: Option<Sourced<PsUser>>,
    /// The `lstart` and the raw text of it.
    start: Option<Sourced<(LocalTime, String)>>,
    elapsed: Option<Sourced<u64>>,
    exe: Option<ExeLink>,
}

/// What joining the secondary files left out.
#[derive(Default)]
struct JoinLosses {
    /// Rows of pids that did not fit in the map.
    map_full: u64,
    /// Values over [`MAX_JOIN_VALUE`] or cut at the line cap.
    too_long: u64,
    /// Pids and values that did not fit in the byte budget ([`MAX_JOIN_BYTES`]).
    over_budget: u64,
    /// Bytes the join map holds so far (entries and their strings).
    held: usize,
}

impl JoinLosses {
    /// Takes `n` bytes from the budget; `false` (and a count) when they do not fit.
    fn charge(&mut self, limits: &Limits, n: usize) -> bool {
        match self.held.checked_add(n) {
            Some(total) if total <= limits.max_join_bytes => {
                self.held = total;
                true
            }
            _ => {
                self.over_budget += 1;
                false
            }
        }
    }

    /// Takes a new pid's entry from the budget.
    fn charge_entry(&mut self, limits: &Limits) -> bool {
        self.charge(limits, std::mem::size_of::<Join>())
    }
}

fn absorb_ps(
    map: &mut HashMap<u32, Join>,
    limits: &Limits,
    losses: &mut JoinLosses,
    from: usize,
    row: PsRow,
) {
    if !map.contains_key(&row.pid) {
        if map.len() >= limits.max_pids {
            losses.map_full += 1;
            return;
        }
        if !losses.charge_entry(limits) {
            return;
        }
    }
    let join = map.entry(row.pid).or_default();
    if join.ppid.is_none() {
        join.ppid = row.ppid.map(|value| Sourced { value, from });
    }
    if join.user.is_none() {
        if let Some(user) = row.user {
            let cost = match &user {
                PsUser::Name(name) => name.len(),
                PsUser::Id(_) => 0,
            };
            if losses.charge(limits, cost) {
                join.user = Some(Sourced { value: user, from });
            }
        }
    }
    if join.start.is_none() {
        if let Some(l) = row.lstart {
            let raw = row.start_raw.unwrap_or_default();
            if losses.charge(limits, raw.len()) {
                join.start = Some(Sourced {
                    value: (l, raw),
                    from,
                });
            }
        }
    }
    if join.elapsed.is_none() {
        join.elapsed = row.elapsed_secs.map(|value| Sourced { value, from });
    }
}

fn absorb_exe(
    map: &mut HashMap<u32, Join>,
    limits: &Limits,
    losses: &mut JoinLosses,
    link: ExeLink,
    cut: bool,
) {
    if cut || link.path.len() > MAX_JOIN_VALUE {
        losses.too_long += 1;
        return;
    }
    if !map.contains_key(&link.pid) {
        if map.len() >= limits.max_pids {
            losses.map_full += 1;
            return;
        }
        if !losses.charge_entry(limits) {
            return;
        }
    }
    let join = map.entry(link.pid).or_default();
    if join.exe.is_none() && losses.charge(limits, link.path.len()) {
        join.exe = Some(link);
    }
}

/// The error an entry other than a row stands for.
fn problem<T>(path: &FPath, limits: &Limits, entry: Entry<T>) -> Option<ForensicError> {
    Some(match entry {
        Entry::Row { .. } => return None,
        Entry::Bad { number, error } => ForensicError::invalid_format(
            "ps output",
            format!("{PARSER_ID}: line {number}: {error}"),
        )
        .with_path(path.to_owned()),
        Entry::Skipped(n) => ForensicError::other(
            PARSER_ID,
            format!(
                "{path}: {n} line(s) after the first {} lines were skipped",
                limits.max_records
            ),
        ),
        Entry::TooLarge => ForensicError::limit_exceeded(
            "reading a ps file: only the lines before the limit were read",
            forensic_rs::core::limits::LimitExceeded::ExpandedBytes {
                would_total: MAX_FILE_BYTES + 1,
                max: MAX_FILE_BYTES,
            },
        )
        .with_path(path.to_owned()),
        Entry::Failed(e) => {
            ForensicError::io_error_with_source(e, format!("{PARSER_ID}: reading {path}"))
        }
    })
}

/// Where a record came from in its file.
struct Origin {
    number: u64,
    cut: bool,
    lossy: bool,
    /// The host's UTC offset, when the collection states it.
    offset: Option<i32>,
}

/// What a record carries besides its row.
struct Extras {
    /// `field<-file` for each field taken from another file.
    joined: Vec<Text>,
    exe: Option<ExeLink>,
}

fn record_data(
    host: &str,
    path: &str,
    source: &SourceHandle,
    acquisition: Acquisition,
    origin: Origin,
    row: PsRow,
    extras: Extras,
) -> ForensicData {
    let mut data = ForensicData::new(
        host,
        Artifact::from(LinuxArtifacts::Other("processes".to_string())),
        source.mint(acquisition, Recovery::Allocated),
    );
    data.set(ARTIFACT_PATH, path.to_string());
    let start = row
        .lstart
        .and_then(|l| origin.offset.and_then(|o| l.to_timestamp(o)));
    if let Some(ts) = start {
        data.set(TIMESTAMP, ts);
        data.set(PROCESS_START, ts);
    } else if let Some(raw) = &row.start_raw {
        data.set("linux.processes.start_raw", raw.clone());
    }
    data.set("linux.processes.line_number", origin.number);
    if let Some(name) = path.rsplit('/').next() {
        data.set("linux.processes.source", name.to_string());
    }
    if origin.cut {
        data.set("linux.processes.truncated", true);
    }
    if origin.lossy {
        data.set("linux.processes.command_lossy", true);
    }
    if row.is_bracketed() {
        data.set("linux.processes.bracketed", true);
    }
    if !row.bad_fields.is_empty() {
        let names: Vec<Text> = row
            .bad_fields
            .iter()
            .map(|n| Text::from(n.to_string()))
            .collect();
        data.set("linux.processes.bad_fields", names);
    }
    if !extras.joined.is_empty() {
        data.set("linux.processes.joined", extras.joined);
    }
    data.set(PROCESS_PID, row.pid);
    if let Some(v) = row.ppid {
        data.set(PROCESS_PARENT_PID, v);
    }
    match row.user {
        Some(PsUser::Name(name)) => data.set(USER_NAME, name),
        Some(PsUser::Id(id)) => data.set(USER_ID, id),
        None => {}
    }
    if let Some(v) = row.elapsed_secs {
        data.set("process.uptime", v);
    }
    if let Some(exe) = extras.exe {
        data.set(PROCESS_EXECUTABLE, exe.path);
        data.set("linux.processes.executable_source", EXE_FILE.to_string());
        if exe.deleted {
            data.set("linux.processes.exe_deleted", true);
        }
    }
    data.set(PROCESS_COMMAND_LINE, row.command);
    data
}

fn is_header_error(error: &PsError) -> bool {
    matches!(
        error,
        PsError::NoPidColumn | PsError::NoCommandColumn | PsError::CommandNotLast
    )
}

/// Reads the head of a ps file: `None` when it has a usable header and a first line to go on, else the
/// error that says why it cannot be the primary.
fn probe(
    fs: &dyn FileSystem,
    path: &FPath,
    limits: &Limits,
    cancelled: &dyn Fn() -> bool,
) -> Option<ForensicError> {
    let file = match fs.open(path) {
        Ok(file) => file,
        Err(e) => return Some(e.with_path(path.to_owned())),
    };
    let mut verdict = Some(ForensicError::invalid_format(
        "ps output",
        format!("{PARSER_ID}: {path}: no header or no process rows"),
    ));
    scan_ps(file, limits, cancelled, &mut |entry| {
        if let Entry::Bad { error, .. } = &entry {
            if is_header_error(error) {
                verdict = problem(path, limits, entry);
                return false;
            }
        }
        verdict = None;
        false
    });
    verdict
}

fn is_exe_file(path: &FPath) -> bool {
    path.file_name() == Some(EXE_FILE)
}

impl ArtifactParserFactory for ProcessesParserFactory {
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
        let files: Vec<FPathBuf> = layout
            .extras_of(Extra::Processes)
            .map(|p| p.to_owned())
            .collect();
        // The first ps file with a usable header and at least one row is the primary; one that is
        // empty or whose header is unusable costs one error and is passed over.
        let mut preamble: Vec<ForensicError> = Vec::new();
        let mut passed_over: Vec<FPathBuf> = Vec::new();
        let mut chosen: Option<FPathBuf> = None;
        for path in files.iter().filter(|p| !is_exe_file(p)) {
            match probe(fs.as_ref(), path, &limits, &|| cancellation.is_cancelled()) {
                None => {
                    chosen = Some(path.clone());
                    break;
                }
                Some(e) => {
                    preamble.push(e);
                    passed_over.push(path.clone());
                }
            }
        }
        let Some(primary) = chosen else {
            return Ok(ParserRun::push(move |out| {
                for e in preamble {
                    if out.emit(Err(e)).is_stop() {
                        break;
                    }
                }
                Ok(())
            }));
        };
        let others: Vec<FPathBuf> = files
            .into_iter()
            .filter(|p| *p != primary && !passed_over.contains(p))
            .collect();
        let source = ctx.register_source(SourceKey::Path(primary.as_str().to_string()));
        let offset = utc_offset_seconds(fs.as_ref(), &layout);

        Ok(ParserRun::push(move |out| {
            let mut stopped = false;
            for e in std::mem::take(&mut preamble) {
                if out.emit(Err(e)).is_stop() {
                    return Ok(());
                }
            }
            let cancelled = || cancellation.is_cancelled();
            let mut joins: HashMap<u32, Join> = HashMap::new();
            let mut losses = JoinLosses::default();
            for (from, path) in others.iter().enumerate() {
                let file = match fs.open(path) {
                    Ok(file) => file,
                    Err(e) => {
                        if out.emit(Err(e.with_path(path.clone()))).is_stop() {
                            return Ok(());
                        }
                        continue;
                    }
                };
                if is_exe_file(path) {
                    scan_exe(file, &limits, &cancelled, &mut |entry| match entry {
                        Entry::Row { row, cut, .. } => {
                            absorb_exe(&mut joins, &limits, &mut losses, *row, cut);
                            true
                        }
                        other => {
                            if let Some(e) = problem(path, &limits, other) {
                                if out.emit(Err(e)).is_stop() {
                                    stopped = true;
                                    return false;
                                }
                            }
                            true
                        }
                    });
                } else {
                    scan_ps(file, &limits, &cancelled, &mut |entry| match entry {
                        Entry::Row { row, .. } => {
                            absorb_ps(&mut joins, &limits, &mut losses, from, *row);
                            true
                        }
                        other => {
                            if let Some(e) = problem(path, &limits, other) {
                                if out.emit(Err(e)).is_stop() {
                                    stopped = true;
                                    return false;
                                }
                            }
                            true
                        }
                    });
                }
                if stopped {
                    return Ok(());
                }
            }
            let names: Vec<String> = others
                .iter()
                .map(|p| p.file_name().unwrap_or_default().to_string())
                .collect();
            if losses.map_full > 0 || losses.too_long > 0 || losses.over_budget > 0 {
                let message = format!(
                    "{} row(s) of pids past the {}-pid join map, {} value(s) over the size cap and \
                     {} pid(s) or value(s) past the {}-byte join budget were not joined",
                    losses.map_full,
                    limits.max_pids,
                    losses.too_long,
                    losses.over_budget,
                    limits.max_join_bytes
                );
                if out
                    .emit(Err(ForensicError::other(PARSER_ID, message)))
                    .is_stop()
                {
                    return Ok(());
                }
            }

            let file = match fs.open(&primary) {
                Ok(file) => file,
                Err(e) => {
                    let _ = out.emit(Err(e.with_path(primary.clone())));
                    return Ok(());
                }
            };
            scan_ps(file, &limits, &cancelled, &mut |entry| {
                let item = match entry {
                    Entry::Row {
                        number,
                        row,
                        cut,
                        lossy,
                    } => {
                        let mut row = *row;
                        let mut extras = Extras {
                            joined: Vec::new(),
                            exe: None,
                        };
                        if let Some(join) = joins.get_mut(&row.pid) {
                            let mut note = |field: &str, from: usize| {
                                extras.joined.push(Text::from(format!(
                                    "{field}<-{}",
                                    names.get(from).map(String::as_str).unwrap_or("")
                                )));
                            };
                            if let (None, Some(s)) = (row.ppid, &join.ppid) {
                                row.ppid = Some(s.value);
                                note("ppid", s.from);
                            }
                            if let (None, Some(s)) = (&row.user, &join.user) {
                                row.user = Some(s.value.clone());
                                note("user", s.from);
                            }
                            if let (None, Some(s)) = (row.lstart, &join.start) {
                                row.lstart = Some(s.value.0);
                                row.start_raw = Some(s.value.1.clone());
                                row.bad_fields.retain(|f| *f != "start");
                                note("start", s.from);
                            }
                            if let (None, Some(s)) = (row.elapsed_secs, &join.elapsed) {
                                row.elapsed_secs = Some(s.value);
                                note("uptime", s.from);
                            }
                            extras.exe = join.exe.clone();
                        }
                        Ok(record_data(
                            &host,
                            primary.as_str(),
                            &source,
                            acquisition,
                            Origin {
                                number,
                                cut,
                                lossy,
                                offset,
                            },
                            row,
                            extras,
                        ))
                    }
                    other => match problem(&primary, &limits, other) {
                        Some(e) => Err(e),
                        None => return true,
                    },
                };
                if out.emit(item).is_stop() {
                    return false;
                }
                true
            });
            Ok(())
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const AUX: &str = "USER         PID %CPU %MEM    VSZ   RSS TTY      STAT START   TIME COMMAND";
    const EF: &str = "UID          PID    PPID  C STIME TTY          TIME CMD";
    const EFL: &str =
        "F S UID          PID    PPID  C PRI  NI ADDR SZ WCHAN  STIME TTY          TIME CMD";
    const LSTART: &str = "    PID USER                      STARTED COMMAND";
    const ETIME: &str = "    PID USER         ELAPSED COMMAND";
    const PLAIN: &str = "    PID TTY          TIME CMD";

    fn h(line: &str) -> PsHeader {
        PsHeader::parse(line).unwrap()
    }

    #[test]
    fn each_header_shape_is_understood() {
        assert!(h(LSTART).has_lstart() && !h(LSTART).has_parent_pid() && !h(LSTART).has_elapsed());
        assert!(h(ETIME).has_elapsed() && !h(ETIME).has_lstart());
        assert!(!h(AUX).has_parent_pid());
        assert!(h(EF).has_parent_pid() && h(EFL).has_parent_pid());
        assert!(!h(PLAIN).has_parent_pid());
        assert!(PsHeader::parse("pid user lstart args").is_ok());
    }

    #[test]
    fn a_header_needs_a_pid_and_a_last_command_column() {
        assert_eq!(PsHeader::parse("USER COMMAND"), Err(PsError::NoPidColumn));
        assert_eq!(PsHeader::parse("PID USER"), Err(PsError::NoCommandColumn));
        assert_eq!(
            PsHeader::parse("PID COMMAND USER"),
            Err(PsError::CommandNotLast)
        );
        assert_eq!(PsHeader::parse(""), Err(PsError::NoPidColumn));
    }

    #[test]
    fn an_lstart_row_keeps_its_date_words_and_command() {
        let r = parse_ps_line(
            &h(LSTART),
            "     44 root     Sat Aug  1 09:28:46 2026 /usr/bin/x --flag a b",
        )
        .unwrap();
        assert_eq!(r.pid, 44);
        assert_eq!(r.user, Some(PsUser::Name("root".into())));
        assert_eq!(r.command, "/usr/bin/x --flag a b");
        assert_eq!(r.start_raw.as_deref(), Some("Sat Aug  1 09:28:46 2026"));
        let t = r.lstart.unwrap();
        assert_eq!(
            (t.year, t.month, t.day, t.hour, t.minute, t.second),
            (2026, 8, 1, 9, 28, 46)
        );
        assert!(r.bad_fields.is_empty() && r.ppid.is_none() && r.elapsed_secs.is_none());
    }

    #[test]
    fn lstart_becomes_a_time_only_through_an_offset() {
        let r = parse_ps_line(&h(LSTART), "1 root Tue Nov 14 22:13:20 2023 init").unwrap();
        let t = r.lstart.unwrap();
        assert_eq!(t.to_timestamp(0).unwrap().to_unix_secs(), 1_700_000_000);
        // A host one hour ahead of UTC: its 22:13:20 is 21:13:20 UTC.
        assert_eq!(t.to_timestamp(3_600).unwrap().to_unix_secs(), 1_699_996_400);
        assert_eq!(
            t.to_timestamp(-5_400).unwrap().to_unix_secs(),
            1_700_005_400
        );
        assert!(t.to_timestamp(90_000).is_none());
    }

    #[test]
    fn an_impossible_lstart_is_flagged_and_keeps_its_text() {
        for bad in [
            "Sat Feb 30 09:28:46 2026",
            "Sat Foo  1 09:28:46 2026",
            "Sat Aug  1 25:28:46 2026",
            "Xyz Aug  1 09:28:46 2026",
            "Sat Aug  0 09:28:46 2026",
            "Sat Aug  1 09:28 2026 x",
        ] {
            let r = parse_ps_line(&h(LSTART), &format!("1 root {bad} cmd")).unwrap();
            assert!(r.lstart.is_none(), "{bad}");
            assert_eq!(r.bad_fields, ["start"], "{bad}");
            assert!(r.start_raw.is_some());
        }
        // A leap day is a date.
        let r = parse_ps_line(&h(LSTART), "1 root Thu Feb 29 09:28:46 2024 cmd").unwrap();
        assert!(r.lstart.is_some());
    }

    #[test]
    fn elapsed_time_is_seconds_and_never_a_time() {
        let row = |w: &str| parse_ps_line(&h(ETIME), &format!("7 root {w} /bin/sh -c x"));
        assert_eq!(row("05:41").unwrap().elapsed_secs, Some(341));
        assert_eq!(row("01:02:03").unwrap().elapsed_secs, Some(3_723));
        assert_eq!(row("1-02:03:04").unwrap().elapsed_secs, Some(93_784));
        let r = row("zz").unwrap();
        assert_eq!(
            (r.elapsed_secs, &r.bad_fields[..]),
            (None, &["elapsed"][..])
        );
        assert_eq!(row("99999999999-00:00").unwrap().bad_fields, ["elapsed"]);
        assert_eq!(row("1:2:3:4").unwrap().bad_fields, ["elapsed"]);
        assert!(row("05:41").unwrap().lstart.is_none());
    }

    #[test]
    fn aux_ef_efl_and_plain_rows() {
        let r = parse_ps_line(
            &h(AUX),
            "root           1  0.9  0.6  22208 13404 ?        Ss   09:28   0:03 /sbin/init splash",
        )
        .unwrap();
        assert_eq!((r.pid, r.ppid), (1, None));
        assert_eq!(r.start_raw.as_deref(), Some("09:28"));
        assert_eq!(r.command, "/sbin/init splash");
        let r = parse_ps_line(
            &h(EF),
            "daemon      812       1  0 Aug01 ?        00:00:00 /usr/sbin/atd -f",
        )
        .unwrap();
        assert_eq!((r.pid, r.ppid), (812, Some(1)));
        assert_eq!(r.start_raw.as_deref(), Some("Aug01"));
        let r = parse_ps_line(
            &h(EFL),
            "1 S root           2       0  0  80   0 -     0 kthrea 09:28 ?        00:00:00 [kthreadd]",
        )
        .unwrap();
        assert_eq!((r.pid, r.ppid), (2, Some(0)));
        assert!(r.is_bracketed());
        let r = parse_ps_line(&h(PLAIN), "   1409 tty1     00:00:00 login").unwrap();
        assert_eq!(
            (r.pid, r.user.clone(), r.command.as_str()),
            (1409, None, "login")
        );
        assert!(!r.is_bracketed());
    }

    #[test]
    fn a_command_keeps_spaces_tabs_and_utf8() {
        let r = parse_ps_line(&h(ETIME), "9 root 00:01 sh -c  'a\tb'   ünï  ").unwrap();
        assert_eq!(r.command, "sh -c  'a\tb'   ünï  ");
    }

    #[test]
    fn the_pid_may_be_wider_than_its_header_and_must_be_a_number() {
        assert_eq!(
            parse_ps_line(&h(ETIME), "4194304 root 00:01 x")
                .unwrap()
                .pid,
            4_194_304
        );
        for bad in ["-5", "abc", "99999999999", "+5", "0x10"] {
            assert_eq!(
                parse_ps_line(&h(ETIME), &format!("{bad} root 00:01 x")),
                Err(PsError::BadPid),
                "{bad}"
            );
        }
    }

    #[test]
    fn a_numeric_user_is_an_id() {
        let r = parse_ps_line(&h(ETIME), "9 1000 00:01 x").unwrap();
        assert_eq!(r.user, Some(PsUser::Id(1000)));
        let r = parse_ps_line(&h(ETIME), "9 99999999999 00:01 x").unwrap();
        assert_eq!(r.user, Some(PsUser::Name("99999999999".into())));
        let r = parse_ps_line(&h(ETIME), &format!("9 {} 00:01 x", "u".repeat(300))).unwrap();
        assert!(r.user.is_none());
        assert_eq!(r.bad_fields, ["user"]);
    }

    #[test]
    fn a_short_or_commandless_row_is_an_error() {
        assert_eq!(
            parse_ps_line(&h(ETIME), "9 root"),
            Err(PsError::TooFewColumns { found: 2, need: 3 })
        );
        assert_eq!(
            parse_ps_line(&h(ETIME), "9 root 00:01"),
            Err(PsError::EmptyCommand)
        );
        assert_eq!(
            parse_ps_line(&h(ETIME), ""),
            Err(PsError::TooFewColumns { found: 0, need: 3 })
        );
        assert_eq!(
            parse_ps_line(&h(EF), "root 5 x 0 Aug01 ? 00:00:00 c")
                .unwrap()
                .bad_fields,
            ["ppid"]
        );
    }

    #[test]
    fn exe_lines() {
        let l = parse_exe_line(
            "lrwxrwxrwx 1 root root 0 Aug  1 09:28 /proc/1/exe -> /usr/lib/systemd/systemd",
        )
        .unwrap()
        .unwrap();
        assert_eq!(
            (l.pid, l.path.as_str(), l.deleted),
            (1, "/usr/lib/systemd/systemd", false)
        );
        let l = parse_exe_line("lrwxrwxrwx 1 a b 0 Aug  1 09:29 /proc/77/exe -> /tmp/x (deleted)")
            .unwrap()
            .unwrap();
        assert_eq!((l.path.as_str(), l.deleted), ("/tmp/x", true));
        let l = parse_exe_line("l 1 a b 0 Aug  1 09:29 /proc/8/exe -> /a -> b")
            .unwrap()
            .unwrap();
        assert_eq!(l.path, "/a -> b");
        assert_eq!(
            parse_exe_line("lrwxrwxrwx 1 root root 0 Aug  1 09:29 /proc/103/exe"),
            Ok(None)
        );
        assert_eq!(parse_exe_line("total 0"), Err(PsError::NotAnExeLine));
        assert_eq!(
            parse_exe_line("x /proc/1/exe junk"),
            Err(PsError::NotAnExeLine)
        );
        assert_eq!(
            parse_exe_line("x /proc/self/exe -> /a"),
            Err(PsError::NotAnExeLine)
        );
        assert_eq!(
            parse_exe_line("x/proc/1/exe -> /a"),
            Err(PsError::NotAnExeLine)
        );
    }

    fn limits() -> Limits {
        Limits {
            max_bytes: 1 << 20,
            max_line: 1 << 10,
            max_records: 1_000,
            max_pids: 10,
            max_join_bytes: 1 << 20,
        }
    }

    fn scan_all(input: &[u8], limits: &Limits) -> Vec<Entry<PsRow>> {
        let mut out = Vec::new();
        scan_ps(input, limits, &|| false, &mut |e| {
            out.push(e);
            true
        });
        out
    }

    #[test]
    fn scan_reads_the_header_skips_blanks_and_numbers_physical_lines() {
        let text = format!("\n{ETIME}\n\n 1 root 00:01 a\r\nbroken\n 2 root 00:02 b\n");
        let e = scan_all(text.as_bytes(), &limits());
        assert_eq!(e.len(), 3);
        match &e[0] {
            Entry::Row { number: 4, row, .. } => assert_eq!(row.command, "a"),
            other => panic!("{other:?}"),
        }
        assert!(matches!(
            e[1],
            Entry::Bad {
                number: 5,
                error: PsError::BadPid
            }
        ));
        assert!(matches!(e[2], Entry::Row { number: 6, .. }));
    }

    #[test]
    fn scan_stops_at_a_header_it_cannot_use() {
        let e = scan_all(b"hello world\n 1 root 00:01 a\n", &limits());
        assert_eq!(e.len(), 1);
        assert!(matches!(
            e[0],
            Entry::Bad {
                number: 1,
                error: PsError::NoPidColumn
            }
        ));
        assert!(scan_all(b"", &limits()).is_empty());
    }

    #[test]
    fn scan_flags_invalid_utf8_and_a_cut_line() {
        let mut limits = limits();
        limits.max_line = 60;
        let mut bytes = format!("{ETIME}\n").into_bytes();
        bytes.extend_from_slice(b" 1 root 00:01 a\xff\n");
        bytes.extend_from_slice(
            format!(" 2 root 00:01 {}\n 3 root 00:01 ok\n", "z".repeat(100)).as_bytes(),
        );
        let e = scan_all(&bytes, &limits);
        assert!(matches!(
            &e[0],
            Entry::Row {
                lossy: true,
                cut: false,
                ..
            }
        ));
        match &e[1] {
            Entry::Row { cut, row, .. } => {
                assert!(*cut);
                assert_eq!(row.command.len(), 60 - " 2 root 00:01 ".len());
            }
            other => panic!("{other:?}"),
        }
        assert!(matches!(
            &e[2],
            Entry::Row {
                cut: false,
                lossy: false,
                ..
            }
        ));
    }

    #[test]
    fn scan_turns_a_cut_that_loses_columns_into_a_line_too_long_error() {
        let mut limits = limits();
        limits.max_line = 100;
        let e = scan_all(
            format!("{ETIME}\n 1 {}\n", "r".repeat(150)).as_bytes(),
            &limits,
        );
        assert!(matches!(
            e[0],
            Entry::Bad {
                number: 2,
                error: PsError::LineTooLong { kept: 100 }
            }
        ));
    }

    #[test]
    fn scan_counts_lines_after_the_record_cap_and_stops_at_the_byte_cap() {
        let mut limits = limits();
        limits.max_records = 3; // the header counts as a line
        let text = format!(
            "{ETIME}\n 1 root 00:01 a\n 2 root 00:01 a\n 3 root 00:01 a\n 4 root 00:01 a\n"
        );
        let e = scan_all(text.as_bytes(), &limits);
        assert_eq!(e.len(), 3);
        assert!(matches!(e[2], Entry::Skipped(2)));
        let mut limits = self::limits();
        limits.max_bytes = ETIME.len() as u64 + 1 + 16;
        let text = format!("{ETIME}\n 1 root 00:01 a\n 2 root 00:01 a\n");
        let e = scan_all(text.as_bytes(), &limits);
        assert!(matches!(e.last(), Some(Entry::TooLarge)));
    }

    #[test]
    fn scan_stops_when_the_sink_says_so_or_the_run_is_cancelled() {
        let text = format!("{ETIME}\n{}", " 1 root 00:01 a\n".repeat(10));
        let mut n = 0;
        scan_ps(text.as_bytes(), &limits(), &|| false, &mut |_| {
            n += 1;
            n < 4
        });
        assert_eq!(n, 4);
        let mut m = 0;
        scan_ps(text.as_bytes(), &limits(), &|| true, &mut |_| {
            m += 1;
            true
        });
        assert_eq!(m, 0);
    }

    #[test]
    fn scan_skips_a_header_line_repeated_inside_the_file() {
        // A file concatenated from two runs repeats its header: not a row, not an error.
        let text = format!("{ETIME}\n 1 root 00:01 a\n{ETIME}\n   PID  USER   ELAPSED  COMMAND  \n 2 root 00:01 b\n");
        let e = scan_all(text.as_bytes(), &limits());
        assert_eq!(e.len(), 2);
        assert!(matches!(e[0], Entry::Row { number: 2, .. }));
        assert!(matches!(e[1], Entry::Row { number: 5, .. }));
    }

    #[test]
    fn scan_exe_skips_unreadable_links_and_reports_junk() {
        let text =
            "l 1 r r 0 Aug  1 09:28 /proc/1/exe -> /a\nl 1 r r 0 Aug  1 09:28 /proc/2/exe\njunk\n";
        let mut got = Vec::new();
        scan_exe(text.as_bytes(), &limits(), &|| false, &mut |e| {
            got.push(e);
            true
        });
        assert_eq!(got.len(), 2);
        assert!(matches!(got[0], Entry::Row { number: 1, .. }));
        assert!(matches!(
            got[1],
            Entry::Bad {
                number: 3,
                error: PsError::NotAnExeLine
            }
        ));
    }
}
