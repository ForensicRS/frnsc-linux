//! Orchestrates one journal file end to end: header, indexed walk, recovery scan, integrity
//! checks, and per-entry field resolution (decompression, hash cross-checks, `NAME=value`
//! splitting) — then exposes it three ways: [`JournalFile::read_all`] (the data
//! `crate::journal::parser` turns into [`forensic_rs::field::Field`]s), and the
//! [`forensic_rs::traits::events::EventLogReader`] impl below for callers that want the
//! framework's generic event-log shape instead.
//!
//! # Read order
//!
//! [`JournalFile::read_all`] always runs the indexed path (following `entry_array_offset`) first,
//! then the recovery scan (an independent linear walk of the whole arena), and appends whatever
//! the recovery scan found that the indexed walk did not reach, each tagged
//! [`ResolvedEntry::recovery_only`]. This is not a fallback used only when the indexed path fails
//! — it always runs, because `state == ONLINE` with stale tail pointers (an image taken from a
//! running host) is exactly the case where the indexed path alone quietly under-reports, with no
//! error of its own to signal it.
//!
//! # Trusted vs. client-forgeable fields
//!
//! journald prefixes the fields it sets itself (`_PID`, `_UID`, `_COMM`, `_EXE`,
//! `_SYSTEMD_UNIT`, `_BOOT_ID`, `_MACHINE_ID`, `_HOSTNAME`, ...) with `_`; fields without the
//! prefix (`MESSAGE`, `PRIORITY`, `SYSLOG_IDENTIFIER`, `CODE_FILE`, ...) come from the logging
//! client and are exactly as forgeable as anything else that client writes to a socket. This
//! reader keeps that distinction rather than flattening it, but does **not** encode it by minting
//! a fake `Recovery`/`Acquisition` pair to force a different
//! [`forensic_rs::provenance::Confidence`] on forgeable fields: `Confidence` in `forensic-rs`
//! answers "how reliably was this recovered from storage", not "how much should an analyst trust
//! what the field claims" — those are different questions, and it would be inventing data about
//! *how* a field was recovered (it wasn't recovered any differently) to bend that API into
//! answering the second one. Instead, [`crate::journal::parser`] records two explicit,
//! sorted field-name lists (`linux.journal.trusted_fields` / `linux.journal.forgeable_fields`) on
//! every record, so the distinction is visible to an analyst without misusing provenance.

use std::collections::BTreeSet;

use forensic_rs::prelude::*;

use crate::journal::array;
use crate::journal::compress;
use crate::journal::hash;
use crate::journal::header::{self, Header};
use crate::journal::integrity::{self, IndexedEntry as IntegrityEntry, Signals};
use crate::journal::object::{self, EntryObject};
use crate::journal::scan;
use crate::journal::window::Window;

/// One field resolved from an `ENTRY` item's referenced `DATA` object.
#[derive(Debug, Clone)]
pub struct ResolvedField {
    /// The field name, lossy-decoded for display and lookup — the overwhelmingly common case for
    /// journal fields is a plain ASCII identifier, where this is exact. See [`Self::name_raw`]
    /// for the bytes this was decoded from.
    pub raw_name: String,
    /// The exact name bytes as they appeared before the payload's `=`, always kept regardless of
    /// [`Self::raw_name`]'s lossy decoding — the same hostile-input rule applied to
    /// [`Self::value_raw`] applies to the name: a hostile or corrupted payload can make the name
    /// portion non-UTF-8 too, and the original bytes must survive that.
    pub name_raw: Vec<u8>,
    /// The decoded value if it is valid UTF-8 — the overwhelmingly common case for journal
    /// fields.
    pub value_utf8: Option<String>,
    /// The exact decompressed value bytes, always kept regardless of [`Self::value_utf8`] — see
    /// the crate-level hostile-input rule that non-UTF-8 values are never dropped.
    pub value_raw: Vec<u8>,
}

/// One `ENTRY` object resolved into its fields.
#[derive(Debug, Clone)]
pub struct ResolvedEntry {
    pub offset: u64,
    pub seqnum: u64,
    pub realtime: u64,
    pub monotonic: u64,
    pub boot_id: [u8; 16],
    /// `true` when this entry was found only by the recovery scan — not reachable from
    /// `entry_array_offset`'s chain. See the module docs' "Read order" section.
    pub recovery_only: bool,
    pub fields: Vec<ResolvedField>,
}

/// [`JournalFile::read_all`]'s result: entries (each independently `Ok`/`Err` — one corrupt entry
/// never drops the rest) and the file-level integrity findings.
pub struct JournalReadResult {
    pub entries: Vec<ForensicResult<ResolvedEntry>>,
    pub findings: Vec<ForensicError>,
}

/// A parsed journal file, ready for [`Self::read_all`] or the [`EventLogReader`] impl below.
pub struct JournalFile {
    header: Header,
    data: Vec<u8>,
}

/// Bound on entry-array chain hops and on total recovery-scan object count, independent of any
/// count the header itself declares (a hostile header could declare `n_objects = 0` and still
/// have a huge arena). Generous enough for any real journal file, since a hop or an object is at
/// minimum a handful of bytes.
fn safety_hop_limit(file_len: u64) -> u64 {
    (file_len / 16).max(4096)
}

/// How much one [`JournalFile::read_all`] may resolve, in bytes: every resolved entry and field
/// is charged what it holds in memory (see `ResolveBudget`). A `DATA` object is shared by every
/// entry that has the same field, so what a file resolves to is larger than the file, but only by
/// a bounded factor in a real journal; a hostile one can point every item of every entry at one
/// large object, which without a budget grows with the square of the file size. The floor lets a
/// small file still hold two fields of the full per-field cap.
fn resolution_budget(file_len: u64, max_decompressed: u64) -> u64 {
    file_len
        .saturating_mul(RESOLUTION_BYTES_PER_FILE_BYTE)
        .max(max_decompressed.saturating_mul(2))
}

/// See [`resolution_budget`]. A real entry resolves to well under 16 times its on-disk size
/// (about 25 items of 16 bytes, each a ~100-byte field record plus its value twice over).
const RESOLUTION_BYTES_PER_FILE_BYTE: u64 = 64;

impl JournalFile {
    /// Parses just the header. Bounds-checked and cheap — the indexed/recovery walks only happen
    /// in [`Self::read_all`], not here, so a caller that only wants
    /// [`Self::header`] (e.g. [`crate::journal::factory`]'s probe) never pays for them.
    pub fn parse(data: Vec<u8>) -> ForensicResult<Self> {
        let header = header::parse(&data)?;
        Ok(JournalFile { header, data })
    }

    pub fn header(&self) -> &Header {
        &self.header
    }

    fn window(&self) -> Window<'_> {
        Window::new(&self.data, self.header.header_size, self.header.arena_size)
    }

    /// Runs the indexed path, then the recovery scan, resolves every entry's fields, and runs
    /// every integrity check. `max_decompressed` bounds any single field's decompressed size (see
    /// [`compress::MAX_DECOMPRESSED_SIZE`] for the default).
    pub fn read_all(&self, max_decompressed: u64) -> JournalReadResult {
        let win = self.window();
        let compact = self.header.is_compact();
        let hop_limit = safety_hop_limit(win.file_len());

        let mut entries: Vec<ForensicResult<ResolvedEntry>> = Vec::new();
        let mut hash_stats = HashStats::default();
        let mut budget = ResolveBudget::new(resolution_budget(win.file_len(), max_decompressed));

        let chain = array::walk_chain(&win, self.header.entry_array_offset, compact, hop_limit);
        if chain.cycle_detected {
            entries.push(Err(ForensicError::invalid_format(
                "journal entry array chain",
                "a cycle was detected while following next_entry_array_offset; the indexed walk \
                 stopped there (see the recovery scan for entries beyond it)",
            )));
        }
        if chain.hop_limit_reached {
            entries.push(Err(ForensicError::invalid_format(
                "journal entry array chain",
                format!(
                    "the entry-array chain did not terminate within {hop_limit} hops; the \
                     indexed walk stopped there"
                ),
            )));
        }
        let item_offsets = array::flatten_item_offsets(&chain);
        if let Some(e) = chain.error {
            entries.push(Err(e));
        }
        let mut indexed_summaries: Vec<IntegrityEntry> = Vec::with_capacity(item_offsets.len());
        let mut reachable: BTreeSet<u64> = BTreeSet::new();
        // Every offset the entry arrays list, resolved or not: a repeat is resolved only once.
        let mut listed: BTreeSet<u64> = BTreeSet::new();
        let mut repeats: u64 = 0;
        let mut first_repeat: Option<u64> = None;
        let mut out_of_budget = false;

        for offset in item_offsets {
            if !listed.insert(offset) {
                repeats += 1;
                first_repeat.get_or_insert(offset);
                continue;
            }
            match parse_and_resolve_entry(
                &win,
                &self.header,
                offset,
                compact,
                max_decompressed,
                &mut hash_stats,
                &mut budget,
            ) {
                Err(Unresolved::OutOfBudget(e)) => {
                    entries.push(Err(e));
                    out_of_budget = true;
                    break;
                }
                Ok((entry, mut field_errors)) => {
                    indexed_summaries.push(IntegrityEntry {
                        offset: entry.offset,
                        seqnum: entry.seqnum,
                        realtime: entry.realtime,
                        boot_id: entry.boot_id,
                    });
                    reachable.insert(entry.offset);
                    entries.append(&mut field_errors);
                    entries.push(Ok(entry));
                }
                Err(Unresolved::Invalid(e)) => entries.push(Err(e.with_offset(offset))),
            }
        }
        if repeats > 0 {
            entries.push(Err(ForensicError::invalid_format(
                "journal entry array chain",
                format!(
                    "the entry arrays list {repeats} entry offset(s) already listed before (first \
                     repeat: offset {}); each entry was read once",
                    first_repeat.unwrap_or_default()
                ),
            )));
        }

        let recovery = scan::scan(
            &win,
            self.header.header_size,
            compact,
            self.header.n_objects.saturating_add(hop_limit),
        );
        for (offset, entry_obj) in &recovery.entries {
            if out_of_budget {
                break;
            }
            if reachable.contains(offset) {
                continue;
            }
            let (fields, mut field_errors) = match resolve_fields(
                &win,
                &self.header,
                entry_obj,
                compact,
                max_decompressed,
                &mut hash_stats,
                &mut budget,
            ) {
                Ok(resolved) => resolved,
                Err(e) => {
                    entries.push(Err(e));
                    break;
                }
            };
            entries.append(&mut field_errors);
            entries.push(Ok(ResolvedEntry {
                offset: *offset,
                seqnum: entry_obj.seqnum,
                realtime: entry_obj.realtime,
                monotonic: entry_obj.monotonic,
                boot_id: entry_obj.boot_id,
                recovery_only: true,
                fields,
            }));
        }
        for err in recovery.errors.iter() {
            entries.push(Err(err.clone()));
        }

        let signals = Signals {
            header: &self.header,
            indexed_entries: &indexed_summaries,
            recovery: &recovery,
            item_hash_mismatches: hash_stats.item_hash_mismatches,
            item_hash_mismatch_first_offset: hash_stats.item_hash_mismatch_first_offset,
            data_hash_recompute_mismatches: hash_stats.data_hash_recompute_mismatches,
            data_hash_recompute_mismatch_first_offset: hash_stats
                .data_hash_recompute_mismatch_first_offset,
        };
        let findings = integrity::run(&signals);

        JournalReadResult { entries, findings }
    }
}

/// What [`JournalFile::read_all`] has left of its [`resolution_budget`]. Each resolved entry is
/// charged its record and one field record per item up front, and each field its value bytes
/// (held twice: raw and decoded), so the charge follows what the result holds in memory.
struct ResolveBudget {
    max: u64,
    used: u64,
}

impl ResolveBudget {
    fn new(max: u64) -> Self {
        ResolveBudget { max, used: 0 }
    }

    /// Charges `bytes`, or returns the error that ends the read when they do not fit.
    fn charge(&mut self, bytes: u64, offset: u64) -> ForensicResult<()> {
        let would_total = self.used.saturating_add(bytes);
        if would_total > self.max {
            return Err(ForensicError::limit_exceeded(
                "resolving journal entries: the entries from this offset on were not read",
                forensic_rs::core::limits::LimitExceeded::MaterializedBytes {
                    at: would_total,
                    max: self.max,
                },
            )
            .with_offset(offset));
        }
        self.used = would_total;
        Ok(())
    }
}

/// Why an entry the entry arrays list was not resolved.
enum Unresolved {
    /// The entry object itself is unreadable; the next one is still tried.
    Invalid(ForensicError),
    /// The [`ResolveBudget`] ran out: nothing more is resolved.
    OutOfBudget(ForensicError),
}

#[derive(Default)]
struct HashStats {
    item_hash_mismatches: u64,
    item_hash_mismatch_first_offset: Option<u64>,
    data_hash_recompute_mismatches: u64,
    data_hash_recompute_mismatch_first_offset: Option<u64>,
}

fn parse_and_resolve_entry(
    win: &Window<'_>,
    header: &Header,
    offset: u64,
    compact: bool,
    max_decompressed: u64,
    hash_stats: &mut HashStats,
    budget: &mut ResolveBudget,
) -> Result<(ResolvedEntry, Vec<ForensicResult<ResolvedEntry>>), Unresolved> {
    let entry_obj = object::parse_header(win, offset)
        .and_then(|h| object::parse_entry_object(win, offset, &h, compact))
        .map_err(Unresolved::Invalid)?;
    let (fields, field_errors) = resolve_fields(
        win,
        header,
        &entry_obj,
        compact,
        max_decompressed,
        hash_stats,
        budget,
    )
    .map_err(Unresolved::OutOfBudget)?;
    Ok((
        ResolvedEntry {
            offset: entry_obj.offset,
            seqnum: entry_obj.seqnum,
            realtime: entry_obj.realtime,
            monotonic: entry_obj.monotonic,
            boot_id: entry_obj.boot_id,
            recovery_only: false,
            fields,
        },
        field_errors,
    ))
}

/// Resolves every item of one already-parsed `ENTRY` object into fields, and runs the two
/// hash-consistency checks along the way (folded into `hash_stats` rather than returned per-item,
/// since the design aggregates them into one summary finding — see
/// `crate::journal::integrity`). A field that fails to resolve (a corrupt `DATA` object, a
/// decompression failure, a payload with no `=`) is one `Err` item in the returned list, and the
/// rest of the entry's fields are still resolved — mirroring the crate-wide "one bad record is
/// one `Err` item" rule at field granularity, since a journal entry has many independent fields
/// where `utmp`'s fixed-width record has none.
fn resolve_fields(
    win: &Window<'_>,
    header: &Header,
    entry: &EntryObject,
    compact: bool,
    max_decompressed: u64,
    hash_stats: &mut HashStats,
    budget: &mut ResolveBudget,
) -> ForensicResult<(Vec<ResolvedField>, Vec<ForensicResult<ResolvedEntry>>)> {
    let record_bytes = (entry.items.len() as u64)
        .saturating_mul(std::mem::size_of::<ResolvedField>() as u64)
        .saturating_add(std::mem::size_of::<ResolvedEntry>() as u64);
    budget.charge(record_bytes, entry.offset)?;
    let mut fields = Vec::with_capacity(entry.items.len());
    let mut errors: Vec<ForensicResult<ResolvedEntry>> = Vec::new();

    for item in &entry.items {
        if item.object_offset == 0 {
            continue; // an empty/unused item slot, not a real reference
        }
        let mut data_obj = match object::parse_header(win, item.object_offset)
            .and_then(|h| object::parse_data_object(win, item.object_offset, &h, compact))
        {
            Ok(d) => d,
            Err(e) => {
                let context = format!("journal entry at offset {}", entry.offset);
                errors.push(Err(e
                    .with_offset(item.object_offset)
                    .with_path(FPathBuf::from(context.as_str()))));
                continue;
            }
        };

        if let Some(item_hash) = item.hash {
            if item_hash != data_obj.hash {
                hash_stats.item_hash_mismatches += 1;
                hash_stats
                    .item_hash_mismatch_first_offset
                    .get_or_insert(entry.offset);
            }
        }

        let decompressed = match data_obj.compression {
            None => std::mem::take(&mut data_obj.payload_raw),
            Some(codec) => {
                match compress::decompress(codec, &data_obj.payload_raw, max_decompressed) {
                    Ok(bytes) => bytes,
                    Err(e) => {
                        errors.push(Err(e.with_offset(data_obj.offset)));
                        continue;
                    }
                }
            }
        };

        budget.charge((decompressed.len() as u64).saturating_mul(2), entry.offset)?;

        let recomputed = if header.is_keyed_hash() {
            hash::keyed_hash64(&decompressed, &header.file_id)
        } else {
            hash::jenkins_hash64(&decompressed)
        };
        if recomputed != data_obj.hash {
            hash_stats.data_hash_recompute_mismatches += 1;
            hash_stats
                .data_hash_recompute_mismatch_first_offset
                .get_or_insert(data_obj.offset);
        }

        match split_field(&decompressed) {
            Some((name, value)) => {
                let raw_name = String::from_utf8_lossy(name).into_owned();
                let value_utf8 = std::str::from_utf8(value).ok().map(|s| s.to_string());
                fields.push(ResolvedField {
                    raw_name,
                    name_raw: name.to_vec(),
                    value_utf8,
                    value_raw: value.to_vec(),
                });
            }
            None => {
                errors.push(Err(ForensicError::invalid_format(
                    "journal data object",
                    format!(
                        "payload at offset {} has no '=' separator between field name and value",
                        data_obj.offset
                    ),
                )
                .with_offset(data_obj.offset)));
            }
        }
    }
    Ok((fields, errors))
}

/// Splits a decompressed `DATA` payload at its first `=` into `(name, value)`, both as byte
/// slices — journald field names are always plain ASCII identifiers in practice, but this is
/// hostile input, so the caller (not this function) decides how to decode each side and keeps
/// the exact bytes regardless of what that decoding produces.
fn split_field(payload: &[u8]) -> Option<(&[u8], &[u8])> {
    let pos = payload.iter().position(|&b| b == b'=')?;
    Some((&payload[..pos], &payload[pos + 1..]))
}

// ---------------------------------------------------------------------------------------------
// EventLogReader: the framework's generic event-log abstraction. Real pipeline integration goes
// through `crate::journal::parser::JournalParserFactory` instead (see the module docs); this impl
// exists because the design calls for it and because a generic consumer that already knows how to
// walk an `EventLogReader` (independent of `frnsc-linux`) can use it, accepting that it is a
// lossier view: `EventRecord` has no slot for the trusted/forgeable distinction above, and no
// slot for non-UTF-8 raw bytes, so both are necessarily flattened here.
// ---------------------------------------------------------------------------------------------

/// The one pseudo-channel this reader exposes: a single journal file has no notion of multiple
/// Windows-style channels, so it is treated as one channel named after the file's own `file_id`.
fn channel_name(header: &Header) -> String {
    format!("journal:{}", header::hex_encode(&header.file_id))
}

/// journald's `PRIORITY` field is a syslog severity 0-7; [`EventLevel`] only has five variants.
/// This mapping is deliberately lossy and documented rather than silently approximate:
/// 0-2 (Emergency/Alert/Critical) -> Critical, 3 (Error) -> Error, 4 (Warning) -> Warning,
/// 5-6 (Notice/Informational) -> Information, 7 (Debug) -> Verbose.
fn priority_to_level(priority: u8) -> EventLevel {
    match priority {
        0..=2 => EventLevel::Critical,
        3 => EventLevel::Error,
        4 => EventLevel::Warning,
        5 | 6 => EventLevel::Information,
        _ => EventLevel::Verbose,
    }
}

/// Maps one resolved entry onto the generic [`EventRecord`]. A header field the entry does not
/// state stays `None` rather than taking a made-up default: journald has no event ID, so
/// `event_id` is always `None`; `severity` is `None` without a parseable `PRIORITY`; `provider`
/// is the first non-empty `SYSLOG_IDENTIFIER`/`_COMM`, else `None`; `computer` is `_HOSTNAME`
/// when present. `severity` holds the Windows-style level [`priority_to_level`] maps `PRIORITY`
/// onto (so [`EventRecord::level`] and level queries work); the exact `PRIORITY` text is kept in
/// `data` like every other field.
fn resolved_entry_to_event_record(header: &Header, entry: &ResolvedEntry) -> EventRecord {
    let mut data = std::collections::BTreeMap::new();
    let mut severity = None;
    let mut provider: Option<String> = None;
    let mut computer = None;
    for f in &entry.fields {
        let value = f
            .value_utf8
            .clone()
            .unwrap_or_else(|| String::from_utf8_lossy(&f.value_raw).into_owned());
        match f.raw_name.as_str() {
            "PRIORITY" => {
                if let Ok(p) = value.parse::<u8>() {
                    severity = Some(priority_to_level(p).id());
                }
            }
            "SYSLOG_IDENTIFIER" | "_COMM" if provider.is_none() && !value.is_empty() => {
                provider = Some(value.clone())
            }
            "_HOSTNAME" => computer = Some(value.clone()),
            _ => {}
        }
        data.insert(
            Text::Owned(f.raw_name.clone()),
            Field::Text(Text::Owned(value)),
        );
    }
    EventRecord {
        record_id: entry.seqnum,
        event_id: None,
        timestamp: ForensicTimestamp::from_unix_micros(entry.realtime as i64),
        provider,
        channel: Some(channel_name(header)),
        severity,
        computer,
        user_sid: None,
        data,
    }
}

pub struct JournalEventLogReader {
    file: JournalFile,
}

impl JournalEventLogReader {
    pub fn from_bytes(data: Vec<u8>) -> ForensicResult<Self> {
        Ok(JournalEventLogReader {
            file: JournalFile::parse(data)?,
        })
    }
}

impl EventLogReader for JournalEventLogReader {
    fn channels(&self) -> ForensicResult<Vec<String>> {
        Ok(vec![channel_name(&self.file.header)])
    }

    fn query(&self, query: &EventLogQuery) -> ForensicResult<Box<dyn EventLogIterator + '_>> {
        let result = self.file.read_all(compress::MAX_DECOMPRESSED_SIZE);
        let header = self.file.header().clone();
        let records: Vec<EventRecord> = result
            .entries
            .into_iter()
            .filter_map(|e| e.ok())
            .map(|e| resolved_entry_to_event_record(&header, &e))
            .filter(|record| query.matches(record))
            .collect();
        Ok(Box::new(VecEventLogIterator {
            records: records.into_iter(),
        }))
    }

    fn event_count(&self, _channel: &str) -> ForensicResult<u64> {
        let result = self.file.read_all(compress::MAX_DECOMPRESSED_SIZE);
        Ok(result.entries.iter().filter(|e| e.is_ok()).count() as u64)
    }
}

struct VecEventLogIterator {
    records: std::vec::IntoIter<EventRecord>,
}

impl EventLogIterator for VecEventLogIterator {
    fn next(&mut self) -> ForensicResult<Option<EventRecord>> {
        Ok(self.records.next())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_a_simple_field() {
        let (name, value) = split_field(b"MESSAGE=hello world").unwrap();
        assert_eq!(name, b"MESSAGE");
        assert_eq!(value, b"hello world");
    }

    #[test]
    fn a_field_with_no_separator_is_none_not_a_panic() {
        assert!(split_field(b"NOVALUE").is_none());
    }

    #[test]
    fn a_value_containing_more_equals_signs_only_splits_on_the_first() {
        let (name, value) = split_field(b"CODE_FILE=src/main.rs=extra").unwrap();
        assert_eq!(name, b"CODE_FILE");
        assert_eq!(value, b"src/main.rs=extra");
    }

    #[test]
    fn a_non_utf8_field_name_keeps_the_exact_bytes_in_name_raw() {
        let (name, _value) = split_field(b"\xFF\xFEBAD=evil").unwrap();
        assert_eq!(name, b"\xFF\xFEBAD");
        // The lossy decode a caller derives from these bytes loses information, which is exactly
        // why `name_raw` exists on `ResolvedField` — this asserts the raw bytes split_field hands
        // back are the untouched originals, not a lossy string.
        assert_ne!(
            String::from_utf8_lossy(name).into_owned().into_bytes(),
            name
        );
    }

    fn test_header() -> Header {
        let mut bytes = header::SIGNATURE.to_vec();
        bytes.resize(184, 0);
        header::parse(&bytes).unwrap()
    }

    fn test_entry(fields: &[(&str, &str)]) -> ResolvedEntry {
        ResolvedEntry {
            offset: 0,
            seqnum: 7,
            realtime: 1_700_000_000_000_000,
            monotonic: 0,
            boot_id: [0; 16],
            recovery_only: false,
            fields: fields
                .iter()
                .map(|(name, value)| ResolvedField {
                    raw_name: name.to_string(),
                    name_raw: name.as_bytes().to_vec(),
                    value_utf8: Some(value.to_string()),
                    value_raw: value.as_bytes().to_vec(),
                })
                .collect(),
        }
    }

    #[test]
    fn an_entry_without_header_fields_leaves_them_none() {
        let record =
            resolved_entry_to_event_record(&test_header(), &test_entry(&[("MESSAGE", "x")]));
        assert_eq!(record.record_id, 7);
        assert_eq!(record.event_id, None);
        assert_eq!(record.provider, None);
        assert_eq!(record.severity, None);
        assert_eq!(record.level(), None);
        assert_eq!(record.computer, None);
        assert!(record
            .channel
            .as_deref()
            .is_some_and(|c| c.starts_with("journal:")));
    }

    #[test]
    fn an_entry_maps_priority_identifier_and_hostname() {
        let entry = test_entry(&[
            ("SYSLOG_IDENTIFIER", ""),
            ("_COMM", "sshd"),
            ("PRIORITY", "3"),
            ("_HOSTNAME", "web01"),
        ]);
        let record = resolved_entry_to_event_record(&test_header(), &entry);
        assert_eq!(record.event_id, None);
        assert_eq!(record.provider.as_deref(), Some("sshd"));
        assert_eq!(record.level(), Some(EventLevel::Error));
        assert_eq!(record.computer.as_deref(), Some("web01"));
        assert_eq!(
            record.data.get("PRIORITY"),
            Some(&Field::Text(Text::Owned("3".to_string())))
        );
    }

    /// A regular-layout journal: the 272-byte header, then `objects` laid out back to back from
    /// offset 272 (each padded to 8 bytes), with `entry_array_offset` set to `array_offset`.
    fn journal_bytes(objects: &[Vec<u8>], array_offset: u64) -> Vec<u8> {
        let mut buf = header::SIGNATURE.to_vec();
        buf.resize(272, 0);
        buf[88..96].copy_from_slice(&272u64.to_le_bytes()); // header_size
        buf[176..184].copy_from_slice(&array_offset.to_le_bytes()); // entry_array_offset
        for object in objects {
            buf.extend_from_slice(object);
            buf.resize(buf.len().div_ceil(8) * 8, 0);
        }
        let arena = buf.len() as u64 - 272;
        buf[96..104].copy_from_slice(&arena.to_le_bytes()); // arena_size
        buf
    }

    fn object_header(object_type: u8, size: u64) -> Vec<u8> {
        let mut buf = vec![object_type, 0, 0, 0, 0, 0, 0, 0];
        buf.extend_from_slice(&size.to_le_bytes());
        buf
    }

    /// An uncompressed regular `DATA` object holding `payload`.
    fn data_object(payload: &[u8]) -> Vec<u8> {
        let mut buf = object_header(1, 16 + 48 + payload.len() as u64);
        buf.extend_from_slice(&hash::jenkins_hash64(payload).to_le_bytes());
        buf.extend_from_slice(&[0u8; 40]); // next_hash .. n_entries
        buf.extend_from_slice(payload);
        buf
    }

    /// A regular `ENTRY` object whose items reference `data_offsets` (each with hash 0).
    fn entry_object(seqnum: u64, data_offsets: &[u64]) -> Vec<u8> {
        let mut buf = object_header(3, 16 + 48 + 16 * data_offsets.len() as u64);
        buf.extend_from_slice(&seqnum.to_le_bytes());
        buf.extend_from_slice(&1_700_000_000_000_000u64.to_le_bytes()); // realtime
        buf.extend_from_slice(&0u64.to_le_bytes()); // monotonic
        buf.extend_from_slice(&[0u8; 16]); // boot_id
        buf.extend_from_slice(&0u64.to_le_bytes()); // xor_hash
        for offset in data_offsets {
            buf.extend_from_slice(&offset.to_le_bytes());
            buf.extend_from_slice(&0u64.to_le_bytes());
        }
        buf
    }

    fn entry_array_object(items: &[u64]) -> Vec<u8> {
        let mut buf = object_header(6, 16 + 8 + 8 * items.len() as u64);
        buf.extend_from_slice(&0u64.to_le_bytes()); // next_entry_array_offset
        for item in items {
            buf.extend_from_slice(&item.to_le_bytes());
        }
        buf
    }

    fn padded_len(object: &[u8]) -> u64 {
        object.len().div_ceil(8) as u64 * 8
    }

    fn resolved_value_bytes(result: &JournalReadResult) -> u64 {
        result
            .entries
            .iter()
            .filter_map(|e| e.as_ref().ok())
            .flat_map(|e| e.fields.iter())
            .map(|f| f.value_raw.len() as u64)
            .sum()
    }

    /// R6: one `DATA` object referenced by every item of one `ENTRY` used to be copied out once
    /// per item, so a file of `n` bytes resolved to about `n * n / 32` bytes (a 4 MiB file to
    /// half a terabyte). What one `read_all` resolves is now budgeted, and running out is a
    /// `LimitExceeded` error, not an allocation.
    #[test]
    fn a_data_object_referenced_by_every_item_is_bounded_by_the_resolution_budget() {
        let data = data_object(&[b"MESSAGE=".as_slice(), &[b'x'; 64 * 1024]].concat());
        let data_offset = 272;
        let entry_offset = data_offset + padded_len(&data);
        let entry = entry_object(1, &vec![data_offset; 2048]);
        let array_offset = entry_offset + padded_len(&entry);
        let array = entry_array_object(&[entry_offset]);
        let bytes = journal_bytes(&[data, entry, array], array_offset);
        let file_len = bytes.len() as u64;
        let max_decompressed = 1024 * 1024;

        let result = JournalFile::parse(bytes)
            .unwrap()
            .read_all(max_decompressed);

        let budget = resolution_budget(file_len, max_decompressed);
        assert!(
            resolved_value_bytes(&result) <= budget,
            "resolved {} value bytes from a {file_len}-byte file, past the {budget}-byte budget",
            resolved_value_bytes(&result)
        );
        assert!(
            result.entries.iter().any(|e| e
                .as_ref()
                .is_err_and(|e| e.kind() == ErrorKind::LimitExceeded)),
            "running out of the budget must be reported"
        );
    }

    /// R6: an entry array listing the same `ENTRY` offset over and over resolved that entry once
    /// per listing. It is now resolved once, and the repeats are one error.
    #[test]
    fn an_entry_listed_twice_in_the_entry_array_is_resolved_once() {
        let data = data_object(b"MESSAGE=hello");
        let data_offset = 272;
        let entry_offset = data_offset + padded_len(&data);
        let entry = entry_object(1, &[data_offset]);
        let array_offset = entry_offset + padded_len(&entry);
        let array = entry_array_object(&vec![entry_offset; 1000]);
        let bytes = journal_bytes(&[data, entry, array], array_offset);

        let result = JournalFile::parse(bytes).unwrap().read_all(1024 * 1024);

        let ok: Vec<&ResolvedEntry> = result
            .entries
            .iter()
            .filter_map(|e| e.as_ref().ok())
            .collect();
        assert_eq!(ok.len(), 1, "the entry must be resolved exactly once");
        assert!(!ok[0].recovery_only);
        let errors: Vec<&ForensicError> = result
            .entries
            .iter()
            .filter_map(|e| e.as_ref().err())
            .collect();
        assert_eq!(errors.len(), 1, "the repeats are one error: {errors:?}");
        assert!(errors[0].to_string().contains("999"), "{}", errors[0]);
    }

    #[test]
    fn priority_mapping_is_lossy_but_deterministic() {
        assert_eq!(priority_to_level(0), EventLevel::Critical);
        assert_eq!(priority_to_level(3), EventLevel::Error);
        assert_eq!(priority_to_level(4), EventLevel::Warning);
        assert_eq!(priority_to_level(6), EventLevel::Information);
        assert_eq!(priority_to_level(7), EventLevel::Verbose);
    }
}
