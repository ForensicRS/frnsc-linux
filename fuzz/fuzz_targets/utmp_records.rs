//! `cargo +nightly fuzz run utmp_records`: hostile `utmp`/`wtmp`/`btmp` and `lastlog` bytes
//! through the record scanners (both on-disk layouts, picked from the length as the parser does).
#![no_main]

use frnsc_linux::unix::utmp::{
    detect_layout, parse_lastlog_record, parse_record, scan_lastlog_records, scan_records,
    UtmpLayout,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = detect_layout(data.len());
    let _ = scan_records(data);
    let _ = scan_lastlog_records(data);
    for layout in [UtmpLayout::Narrow32, UtmpLayout::Wide64] {
        let _ =
            parse_record(data, layout).map(|r| (r.line().len(), r.user().len(), r.host().len()));
    }
    let _ = parse_lastlog_record(data, 0).map(|r| (r.line().len(), r.host().len()));
});
