//! A real UAC collection through the five collector parsers, gated on `FRNSC_LINUX_UAC_SAMPLE`
//! (the folder that holds `uac.log`); skipped when unset. The sample is hostile and private: this
//! test reads it in place, asserts counts only and prints counts and the process's peak memory,
//! never any content.

use std::io::{BufRead, BufReader};
use std::sync::Arc;
use std::time::Instant;

use forensic_rs::prelude::*;
use frnsc_linux::collector::{self, CollectorParserFactory, Extra};
use frnsc_linux::{
    bodyfile::BodyfileParserFactory, hashes::HashesParserFactory,
    processes::ProcessesParserFactory, sockets::SocketsParserFactory,
};

struct Count {
    records: u64,
    errors: u64,
}

impl ParserOutput for Count {
    fn emit(&mut self, record: ForensicResult<ForensicData>) -> OutputFlow {
        match record {
            Ok(_) => self.records += 1,
            Err(_) => self.errors += 1,
        }
        OutputFlow::Continue
    }
}

fn drain(parser: &dyn ArtifactParserFactory, ctx: &ParseContext<'_>) -> Count {
    let mut count = Count {
        records: 0,
        errors: 0,
    };
    assert!(parser.can_parse(ctx));
    match parser.open(ctx).expect("the parser opens") {
        ParserRun::Pull(stream) => {
            for item in stream {
                match item {
                    Ok(_) => count.records += 1,
                    Err(_) => count.errors += 1,
                }
            }
        }
        ParserRun::Push(drive) => {
            let _ = drive(&mut count);
        }
    }
    count
}

/// Peak resident set of this process in KiB (`VmHWM`), when the OS says.
fn peak_rss_kib() -> Option<u64> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    let line = status.lines().find(|l| l.starts_with("VmHWM:"))?;
    line.split_whitespace().nth(1)?.parse().ok()
}

#[test]
fn a_real_uac_collection_parses() {
    let Some(dir) = std::env::var_os("FRNSC_LINUX_UAC_SAMPLE") else {
        eprintln!("skipped: FRNSC_LINUX_UAC_SAMPLE unset");
        return;
    };
    let dir = std::path::PathBuf::from(dir);
    let root = dir.to_string_lossy().into_owned();
    let fs: Arc<dyn FileSystem> = Arc::new(ChRootFileSystem::new(
        root.as_str(),
        Arc::new(StdVirtualFS::confined_to(&root).expect("the sample opens")),
    ));

    let layout = collector::detect(fs.as_ref())
        .expect("detect does not fail")
        .expect("the sample is a Linux collection");
    assert_eq!(layout.collector, collector::Collector::Uac);
    let kinds: Vec<&str> = [
        Extra::Bodyfile,
        Extra::Processes,
        Extra::Sockets,
        Extra::Hashes,
    ]
    .iter()
    .filter(|k| layout.extras_of(**k).next().is_some())
    .map(|k| k.name())
    .collect();
    eprintln!("layout: collector=uac extras={kinds:?}");

    let sources = TriageSources::builder()
        .vfs(fs)
        .acquisition(Acquisition::ImageRead)
        .build();
    let triage = TriageContext::new("SAMPLE-HOST", "default");
    let cancellation = CancellationToken::new();
    let ctx = ParseContext::new(&sources, &triage, &cancellation);

    let parsers: [(&str, Box<dyn ArtifactParserFactory>); 5] = [
        ("collector", Box::new(CollectorParserFactory::new())),
        ("bodyfile", Box::new(BodyfileParserFactory::new())),
        ("processes", Box::new(ProcessesParserFactory::new())),
        ("sockets", Box::new(SocketsParserFactory::new())),
        ("hashes", Box::new(HashesParserFactory::new())),
    ];
    let mut counts = Vec::new();
    for (name, parser) in &parsers {
        let started = Instant::now();
        let count = drain(parser.as_ref(), &ctx);
        eprintln!(
            "{name}: records={} errors={} wall_ms={} peak_rss_kib={:?}",
            count.records,
            count.errors,
            started.elapsed().as_millis(),
            peak_rss_kib()
        );
        counts.push((*name, count));
    }
    let of = |name: &str| counts.iter().find(|(n, _)| *n == name).map(|(_, c)| c);

    assert_eq!(of("collector").map(|c| (c.records, c.errors)), Some((1, 0)));
    for kind in [Extra::Bodyfile, Extra::Processes, Extra::Sockets] {
        assert!(
            layout.extras_of(kind).next().is_some(),
            "the sample has no {} extra",
            kind.name()
        );
    }
    for (name, count) in &counts {
        assert_eq!(count.errors, 0, "{name}: {} error items", count.errors);
    }
    {
        let path = layout
            .extras_of(Extra::Bodyfile)
            .next()
            .expect("checked above");
        let file = std::fs::File::open(format!("{root}/{}", path.as_str().trim_start_matches('/')))
            .expect("the bodyfile opens");
        let mut lines = 0u64;
        for line in BufReader::new(file).split(b'\n') {
            let line = line.expect("the bodyfile reads");
            if !line.is_empty() && !line.starts_with(b"#") {
                lines += 1;
            }
        }
        let count = of("bodyfile").expect("counted");
        assert_eq!(count.records + count.errors, lines);
    }
    assert!(of("processes").is_some_and(|c| c.records > 0));
    assert!(of("sockets").is_some_and(|c| c.records > 0));
}
