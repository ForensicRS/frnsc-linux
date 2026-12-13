//! `cargo +nightly fuzz run gzip_text`: a hostile file through `log::text::read_text_file`, the
//! reader every text-log parser uses (gzip-compressed rotations included). Whatever the input,
//! the bytes handed to a parser never exceed `MAX_DECOMPRESSED_BYTES` (512 MiB): that cap is an
//! assertion here, not a hope. Run with `-rss_limit_mb=2048 -malloc_limit_mb=2048` so a cap that
//! stops holding shows up as an out-of-memory report too.
#![no_main]

use forensic_rs::prelude::testing::InMemoryVirtualFileSystem;
use forensic_rs::prelude::*;
use frnsc_linux::log::text::{read_text_file, MAX_DECOMPRESSED_BYTES};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let fs = InMemoryVirtualFileSystem::new().with_file("var/log/auth.log.2.gz", data.to_vec());
    let path = FPath::new("var/log/auth.log.2.gz");
    if let Ok(file) = read_text_file(&fs, path, "fuzz") {
        assert!(
            file.bytes.len() as u64 <= MAX_DECOMPRESSED_BYTES,
            "read_text_file returned {} bytes, past the {MAX_DECOMPRESSED_BYTES}-byte cap",
            file.bytes.len()
        );
        if file.compression.is_none() {
            assert_eq!(
                file.bytes, data,
                "an uncompressed file must come back unchanged"
            );
        }
    }
});
