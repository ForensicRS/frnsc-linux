//! `cargo +nightly fuzz run text_lines`: hostile text through every line parser the text-log
//! family shares: `log::text::scan_lines`, then each line through the syslog (`RFC 3164`,
//! `RFC 3339`, `RFC 5424`, with the RFC 3164 year tracker) and audit line parsers, plus the
//! hex helpers. Whole-file behaviour (audit event grouping, container log reassembly, gzip) is
//! fuzzed through the parser factories in `artifact_parsers`.
#![no_main]

use forensic_rs::prelude::*;
use frnsc_linux::log::{audit, syslog, text};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let mtime = Some(ForensicTimestamp::from_unix_micros(1_700_000_000_000_000));
    let mut years = syslog::YearTracker::new(mtime);
    for line in text::scan_lines(data) {
        let line_text = line.text();
        if let Ok(parsed) = syslog::parse_line(&line_text) {
            if let Some((month, day, hour, minute, second)) = parsed.rfc3164_month_day {
                let _ = years.resolve(month, day, hour, minute, second, mtime);
            }
        }
        let _ = audit::parse_line(&line_text, line.number);
        let _ = text::hex_decode(&line_text);
    }
    let _ = text::hex_encode(data);
});
