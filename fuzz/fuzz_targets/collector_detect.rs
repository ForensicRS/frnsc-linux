//! `cargo +nightly fuzz run collector_detect`: hostile collection shapes through
//! `collector::detect`, `utc_offset_seconds` and the `linux.collector` parser. The input is split at
//! the first `\0\xff` into a `uac.log` body and a list of paths (one per line, each an empty file in
//! an in-memory tree, so any mix of `[root]`, `uac.log`, `etc/os-release`, nested roots and extras
//! can be built); the `uac.log` is hostile text too.
#![no_main]

use std::sync::Arc;

use forensic_rs::prelude::testing::InMemoryVirtualFileSystem;
use forensic_rs::prelude::*;
use frnsc_linux::collector::{self, CollectorParserFactory};
use libfuzzer_sys::fuzz_target;

/// More records than one collection can produce.
const MAX_CALLS: usize = 1_000;
/// Paths taken from one input; the rest is ignored.
const MAX_PATHS: usize = 512;

struct Drain(usize);

impl ParserOutput for Drain {
    fn emit(&mut self, record: ForensicResult<ForensicData>) -> OutputFlow {
        drop(record);
        self.0 += 1;
        if self.0 > MAX_CALLS {
            panic!("the collector parser emitted more than {MAX_CALLS} records");
        }
        OutputFlow::Continue
    }
}

fuzz_target!(|data: &[u8]| {
    let (log, tree) = match data.windows(2).position(|w| w == b"\0\xff") {
        Some(at) => (&data[..at], &data[at + 2..]),
        None => (&data[..0], data),
    };
    let mut vfs = InMemoryVirtualFileSystem::new();
    vfs.add_file("uac.log", log.to_vec());
    for name in tree.split(|b| *b == b'\n').take(MAX_PATHS) {
        if name.is_empty() {
            continue;
        }
        vfs.add_file(String::from_utf8_lossy(name).into_owned(), Vec::new());
    }
    let vfs: Arc<dyn FileSystem> = Arc::new(vfs);

    if let Ok(Some(layout)) = collector::detect(vfs.as_ref()) {
        let _ = collector::utc_offset_seconds(vfs.as_ref(), &layout);
        let _ = layout.chroot(vfs.clone());
        for kind in [
            collector::Extra::Bodyfile,
            collector::Extra::Processes,
            collector::Extra::Sockets,
            collector::Extra::Hashes,
        ] {
            let _ = layout.extras_of(kind).count();
        }
    }

    let sources = TriageSources::builder()
        .vfs(vfs)
        .acquisition(Acquisition::ImageRead)
        .build();
    let triage = TriageContext::new("FUZZ-HOST", "default");
    let cancellation = CancellationToken::new();
    let ctx = ParseContext::new(&sources, &triage, &cancellation);
    let parser = CollectorParserFactory::new();
    if parser.can_parse(&ctx) {
        if let Ok(run) = parser.open(&ctx) {
            match run {
                ParserRun::Pull(stream) => {
                    for (calls, record) in stream.enumerate() {
                        drop(record);
                        if calls > MAX_CALLS {
                            panic!("the collector parser streamed more than {MAX_CALLS} records");
                        }
                    }
                }
                ParserRun::Push(drive) => {
                    let _ = drive(&mut Drain(0));
                }
            }
        }
    }
});
