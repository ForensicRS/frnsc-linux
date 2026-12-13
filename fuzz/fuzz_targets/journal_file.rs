//! `cargo +nightly fuzz run journal_file`: a hostile `.journal` file read end to end, both the
//! indexed walk (`entry_array_offset` chain) and the recovery scan (`JournalFile::read_all` always
//! runs both), with every field resolved and decompressed; then the same bytes through the
//! `EventLogReader` view, streamed to the end. No input may panic, hang or allocate without
//! bound: a timeout or an out-of-memory report from libFuzzer is a finding, like a crash.
//!
//! Seeds: synthetic journals from forensic-testenv's `generators/journal.sh`, shrunk (see the
//! README's "Fuzzing" section). Never a host's or a case's journal.
#![no_main]

use forensic_rs::prelude::*;
use frnsc_linux::journal::compress::MAX_DECOMPRESSED_SIZE;
use frnsc_linux::journal::{JournalEventLogReader, JournalFile};
use libfuzzer_sys::fuzz_target;

/// More `next()` calls than any fuzz-sized journal holds entries: a stream still going past this
/// never ends.
const MAX_CALLS: usize = 1_000_000;

fuzz_target!(|data: &[u8]| {
    if let Ok(file) = JournalFile::parse(data.to_vec()) {
        let _ = file.header().compression_codec();
        let result = file.read_all(MAX_DECOMPRESSED_SIZE);
        drop(result);
    }

    let Ok(reader) = JournalEventLogReader::from_bytes(data.to_vec()) else {
        return;
    };
    let Ok(mut records) = reader.query(&EventLogQuery::new()) else {
        return;
    };
    for _ in 0..MAX_CALLS {
        match records.next() {
            Ok(Some(_)) => {}
            Ok(None) => return,
            Err(_) => {}
        }
    }
    panic!("the record stream did not end after {MAX_CALLS} calls");
});
