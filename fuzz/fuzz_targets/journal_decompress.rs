//! `cargo +nightly fuzz run journal_decompress`: a hostile `DATA` payload through each codec
//! (`xz`, `lz4`, `zstd`) of `journal::compress::decompress`. The first byte picks the codec and
//! the output cap; the rest is the payload. The output may never exceed the cap, and no input may
//! panic, hang or allocate past it.
#![no_main]

use frnsc_linux::journal::compress::{decompress, Codec, MAX_DECOMPRESSED_SIZE};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Some((&selector, payload)) = data.split_first() else {
        return;
    };
    let codec = match selector % 3 {
        0 => Codec::Xz,
        1 => Codec::Lz4,
        _ => Codec::Zstd,
    };
    // Half the inputs run under the real cap, half under a small one so the cap's own edge
    // (exactly at, one past) is reachable with short inputs.
    let cap = if selector & 0x80 != 0 {
        MAX_DECOMPRESSED_SIZE
    } else {
        u64::from(selector & 0x7f) * 64
    };
    if let Ok(out) = decompress(codec, payload, cap) {
        assert!(
            out.len() as u64 <= cap,
            "{} output of {} bytes exceeds the {cap}-byte cap",
            codec.name(),
            out.len()
        );
    }
});
