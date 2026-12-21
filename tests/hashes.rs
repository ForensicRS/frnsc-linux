//! The `linux.hashes` parser on synthetic in-memory collections.

use std::sync::Arc;

use forensic_rs::prelude::testing::{collect_run, InMemoryVirtualFileSystem};
use forensic_rs::prelude::*;
use frnsc_linux::hashes::HashesParserFactory;

const UAC_LOG: &str = "2026-08-01 09:34:25 +0000 INF Unix-like Artifacts Collector 9.9.9\n";
const MD5: &str = "0123456789abcdef0123456789abcdef";
const SHA1: &str = "0123456789abcdef0123456789abcdef01234567";
const EXE_MD5: &str = "hash_executables/hash_executables.md5";
const EXE_SHA1: &str = "hash_executables/hash_executables.sha1";
const RUN_MD5: &str = "live_response/process/hash_running_processes.md5";

fn uac(files: &[(&str, Vec<u8>)]) -> InMemoryVirtualFileSystem {
    let mut vfs = InMemoryVirtualFileSystem::new()
        .with_file("uac.log", UAC_LOG)
        .with_file("[root]/etc/os-release", "ID=debian\n");
    for (name, body) in files {
        vfs = vfs.with_file(*name, body.clone());
    }
    vfs
}

fn run_with(
    vfs: impl FileSystem + 'static,
    parser: HashesParserFactory,
) -> Vec<ForensicResult<ForensicData>> {
    let sources = TriageSources::builder()
        .vfs(Arc::new(vfs))
        .acquisition(Acquisition::ImageRead)
        .build();
    let triage = TriageContext::new("TEST-HOST", "default");
    let cancellation = CancellationToken::new();
    let ctx = ParseContext::new(&sources, &triage, &cancellation);
    assert!(parser.can_parse(&ctx));
    collect_run(parser.open(&ctx).unwrap()).unwrap()
}

fn run(vfs: impl FileSystem + 'static) -> Vec<ForensicResult<ForensicData>> {
    run_with(vfs, HashesParserFactory::new())
}

fn records(items: &[ForensicResult<ForensicData>]) -> Vec<&ForensicData> {
    items.iter().filter_map(|i| i.as_ref().ok()).collect()
}

fn errors(items: &[ForensicResult<ForensicData>]) -> Vec<&ForensicError> {
    items.iter().filter_map(|i| i.as_ref().err()).collect()
}

#[test]
fn one_record_per_line_with_the_hash_path_and_source_and_no_time() {
    let md5 = format!("{MD5}  /usr/bin/a b\n{MD5} */bin/ls\n");
    let sha1 = format!("{}  /usr/bin/a b\n", SHA1.to_uppercase());
    let items = run(uac(&[
        (EXE_MD5, md5.into_bytes()),
        (EXE_SHA1, sha1.into_bytes()),
    ]));
    let rs = records(&items);
    assert_eq!(rs.len(), 3, "{items:?}");
    assert_eq!(
        rs[0].artifact(),
        &Artifact::from(LinuxArtifacts::Other("hashes".to_string()))
    );
    assert_eq!(rs[0].field_as_str(FILE_PATH), Some("/usr/bin/a b"));
    assert_eq!(rs[0].field_as_str("file.hash.md5"), Some(MD5));
    assert_eq!(
        rs[0].field_as_str("linux.hashes.source"),
        Some("hash_executables.md5")
    );
    assert_eq!(rs[0].field_as_u64("linux.hashes.line_number"), Some(1));
    assert_eq!(rs[1].field_as_str(FILE_PATH), Some("/bin/ls"));
    assert_eq!(rs[1].field_as_u64("linux.hashes.line_number"), Some(2));
    // The same path in the sha1 list is its own record: no merge, so no memory kept across lines.
    assert_eq!(rs[2].field_as_str(FILE_PATH), Some("/usr/bin/a b"));
    assert_eq!(rs[2].field_as_str("file.hash.sha1"), Some(SHA1));
    assert!(rs[2].field("file.hash.md5").is_none());
    assert_eq!(
        rs[2].field_as_str("linux.hashes.source"),
        Some("hash_executables.sha1")
    );
    for r in &rs {
        assert!(r.field(TIMESTAMP).is_none());
        assert!(r.field("linux.hashes.truncated").is_none());
    }
}

#[test]
fn the_running_process_list_is_told_apart_by_its_source() {
    let items = run(uac(&[
        (EXE_MD5, format!("{MD5}  /bin/ls\n").into_bytes()),
        (RUN_MD5, format!("{MD5}  /proc/1/exe\n").into_bytes()),
    ]));
    let rs = records(&items);
    assert_eq!(rs.len(), 2);
    let mut sources: Vec<&str> = rs
        .iter()
        .filter_map(|r| r.field_as_str("linux.hashes.source"))
        .collect();
    sources.sort();
    assert_eq!(
        sources,
        ["hash_executables.md5", "hash_running_processes.md5"]
    );
}

#[test]
fn a_bad_line_is_an_error_and_the_file_goes_on() {
    let body = format!(
        "{MD5}  /a\n{}  /short\n{}z  /nothex\n{MD5}  -\nnot a hash line\n{MD5}  /b\n",
        &MD5[..30],
        &MD5[..31]
    );
    let items = run(uac(&[(EXE_MD5, body.into_bytes())]));
    assert_eq!(records(&items).len(), 2);
    assert_eq!(errors(&items).len(), 4);
    assert_eq!(items.len(), 6);
    assert!(errors(&items)[0].to_string().contains("line 2"));
}

#[test]
fn paths_with_invalid_utf8_are_flagged() {
    let mut body = format!("{MD5}  /bad").into_bytes();
    body.extend_from_slice(b"\xff\n");
    let items = run(uac(&[(EXE_MD5, body)]));
    let rs = records(&items);
    assert_eq!(rs.len(), 1);
    assert!(rs[0].field("linux.hashes.path_lossy").is_some());
}

#[test]
fn a_line_cut_at_the_cap_is_flagged() {
    let body = format!("{MD5}  /{}\n", "a".repeat(100));
    let items = run_with(
        uac(&[(EXE_MD5, body.into_bytes())]),
        HashesParserFactory::new().with_max_line(60),
    );
    let rs = records(&items);
    assert_eq!(rs.len(), 1);
    assert!(rs[0].field("linux.hashes.truncated").is_some());
    assert!(rs[0].field_as_str(FILE_PATH).unwrap().len() < 101);
}

#[test]
fn the_record_cap_ends_in_one_counting_error() {
    let body = format!("{MD5}  /a\n").repeat(10);
    let items = run_with(
        uac(&[(EXE_MD5, body.into_bytes())]),
        HashesParserFactory::new().with_max_records(4),
    );
    assert_eq!(records(&items).len(), 4);
    let errs = errors(&items);
    assert_eq!(errs.len(), 1);
    assert!(errs[0].to_string().contains("6 line(s)"), "{}", errs[0]);
}

#[test]
fn a_collection_without_hash_lists_or_without_a_collector_gives_nothing() {
    assert!(run(uac(&[])).is_empty());
    let plain = InMemoryVirtualFileSystem::new().with_file("etc/os-release", "ID=debian\n");
    assert!(run(plain).is_empty());
}

#[test]
fn it_streams_a_big_list() {
    let mut body = String::new();
    for i in 0..60_000 {
        body.push_str(&format!("{MD5}  /bin/f{i}\n"));
    }
    let items = run(uac(&[(EXE_MD5, body.into_bytes())]));
    assert_eq!(items.len(), 60_000);
}

#[test]
fn it_is_registered_with_the_collector_parsers_not_the_standard_ones() {
    let standard: Vec<String> = frnsc_linux::standard_parsers()
        .iter()
        .map(|p| p.descriptor().id.to_string())
        .collect();
    assert!(
        !standard.iter().any(|i| i == "linux.hashes"),
        "{standard:?}"
    );
    let ids: Vec<String> = frnsc_linux::collector_parsers()
        .iter()
        .map(|p| p.descriptor().id.to_string())
        .collect();
    assert!(ids.iter().any(|i| i == "linux.hashes"), "{ids:?}");
}

/// Counts only; nothing of the sample is printed or stored. Set `FRNSC_LINUX_UAC_SAMPLE` to a UAC folder.
#[test]
fn real_uac_hash_lists_parse_without_errors() {
    let Ok(root) = std::env::var("FRNSC_LINUX_UAC_SAMPLE") else {
        return;
    };
    let base = std::path::Path::new(&root);
    let mut expected = 0usize;
    for name in [
        "hash_executables/hash_executables.md5",
        "hash_executables/hash_executables.sha1",
        "live_response/process/hash_running_processes.md5",
        "live_response/process/hash_running_processes.sha1",
    ] {
        expected += std::fs::read(base.join(name))
            .map(|b| b.split(|c| *c == b'\n').filter(|l| !l.is_empty()).count())
            .unwrap_or(0);
    }
    assert!(expected > 0, "the sample has no hash lists");
    let vfs = ChRootFileSystem::new(root.clone(), Arc::new(StdVirtualFS::new()));
    let items = run(vfs);
    let rs = records(&items);
    eprintln!("records={} errors={}", rs.len(), errors(&items).len());
    assert_eq!(rs.len(), expected);
    assert!(errors(&items).is_empty());
    assert!(rs.iter().all(|r| r.field(TIMESTAMP).is_none()));
}

const SHA256: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

#[test]
fn a_sha256_line_a_gnu_escaped_line_and_a_tab_in_a_path_go_through_the_parser() {
    let body = format!(
        "{SHA256}  /usr/bin/x\n\\{MD5}  /tmp/a\\nb\\\\c\\rd\n{MD5}  /tmp/tab\tname\n{}  /bin/big\n",
        "0".repeat(128)
    );
    let items = run(uac(&[(EXE_MD5, body.into_bytes())]));
    let rs = records(&items);
    assert_eq!(rs.len(), 3, "{items:?}");
    assert_eq!(rs[0].field_as_str("file.hash.sha256"), Some(SHA256));
    assert_eq!(rs[1].field_as_str(FILE_PATH), Some("/tmp/a\nb\\c\rd"));
    assert_eq!(rs[2].field_as_str(FILE_PATH), Some("/tmp/tab\tname"));
    // SHA-512 (128 hex digits) is unsupported: one error, the file goes on.
    assert_eq!(errors(&items).len(), 1);
}

#[test]
fn the_hash_lists_and_the_bodyfile_spell_an_md5_the_same_way() {
    use frnsc_linux::bodyfile::BodyfileParserFactory;
    let upper = MD5.to_uppercase();
    let hashes = run(uac(&[(EXE_MD5, format!("{upper}  /bin/x\n").into_bytes())]));
    let vfs = uac(&[(
        "bodyfile/bodyfile.txt",
        format!("{upper}|/bin/x|1|-rw-r--r--|0|0|1|1|2|3|4\n").into_bytes(),
    )]);
    let sources = TriageSources::builder()
        .vfs(Arc::new(vfs))
        .acquisition(Acquisition::ImageRead)
        .build();
    let triage = TriageContext::new("TEST-HOST", "default");
    let cancellation = CancellationToken::new();
    let ctx = ParseContext::new(&sources, &triage, &cancellation);
    let body = BodyfileParserFactory::new();
    let body_items = collect_run(body.open(&ctx).unwrap()).unwrap();
    let a = records(&hashes)[0]
        .field_as_str("file.hash.md5")
        .unwrap()
        .to_string();
    let b = records(&body_items)[0]
        .field_as_str("file.hash.md5")
        .unwrap()
        .to_string();
    assert_eq!(a, MD5);
    assert_eq!(a, b);
}
