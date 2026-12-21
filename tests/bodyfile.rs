//! The `linux.bodyfile` parser on synthetic in-memory collections.

use std::sync::Arc;

use forensic_rs::prelude::testing::{collect_run, InMemoryVirtualFileSystem};
use forensic_rs::prelude::*;
use frnsc_linux::bodyfile::{BodyfileParserFactory, MAX_LINE_BYTES};

/// The ECS names the rest of the ecosystem reads: a literal that drifts from the dictionary fails here.
#[test]
fn the_times_use_the_dictionary_names() {
    assert_eq!(FILE_MODIFIED, "file.mtime");
    assert_eq!(FILE_CHANGED, "file.ctime");
    let items = run(uac_with_bodyfile("0|/a|1|-rw|0|0|1|1|2|3|4\n"));
    let r = items[0].as_ref().unwrap();
    assert_eq!(r.field_as_date("file.mtime").unwrap().to_unix_secs(), 2);
    assert_eq!(r.field_as_date("file.ctime").unwrap().to_unix_secs(), 3);
    assert!(r.field("file.modified").is_none() && r.field("file.changed").is_none());
}

const UAC_LOG: &str = "2026-08-01 09:34:25 +0000 INF Unix-like Artifacts Collector 9.9.9\n";

fn uac_with_bodyfile(body: impl Into<Vec<u8>>) -> InMemoryVirtualFileSystem {
    InMemoryVirtualFileSystem::new()
        .with_file("uac.log", UAC_LOG)
        .with_file("[root]/etc/os-release", "ID=debian\n")
        .with_file("bodyfile/bodyfile.txt", body.into())
}

fn run(vfs: impl FileSystem + 'static) -> Vec<ForensicResult<ForensicData>> {
    let sources = TriageSources::builder()
        .vfs(Arc::new(vfs))
        .acquisition(Acquisition::ImageRead)
        .build();
    let triage = TriageContext::new("TEST-HOST", "default");
    let cancellation = CancellationToken::new();
    let ctx = ParseContext::new(&sources, &triage, &cancellation);
    let parser = BodyfileParserFactory::new();
    assert!(parser.can_parse(&ctx));
    collect_run(parser.open(&ctx).unwrap()).unwrap()
}

fn records(items: &[ForensicResult<ForensicData>]) -> Vec<&ForensicData> {
    items.iter().filter_map(|i| i.as_ref().ok()).collect()
}

#[test]
fn it_streams_one_record_per_line_and_skips_comments() {
    let mut body = String::from("# comment\n");
    for i in 0..2_000 {
        body.push_str(&format!(
            "0|/d/f{i}|{i}|-rw-r--r--|1000|100|{i}|1700000003|1700000002|1700000001|1700000000\n"
        ));
    }
    let items = run(uac_with_bodyfile(body));
    assert_eq!(items.len(), 2_000);
    let rs = records(&items);
    assert_eq!(
        rs[0].artifact(),
        &Artifact::from(LinuxArtifacts::Other("bodyfile".to_string()))
    );
    assert_eq!(rs[7].field_as_str(FILE_PATH), Some("/d/f7"));
    assert_eq!(rs[7].field_as_str("file.mode"), Some("-rw-r--r--"));
    assert_eq!(rs[7].field_as_str(FILE_INODE), Some("7"));
    assert_eq!(
        rs[7].field_as_str("artifact.path"),
        Some("/bodyfile/bodyfile.txt")
    );
    assert_eq!(rs[7].field_as_u64(FILE_SIZE), Some(7));
    assert_eq!(rs[7].field_as_u64(FILE_UID), Some(1000));
    assert_eq!(rs[7].field_as_u64("file.gid"), Some(100));
    assert_eq!(rs[7].field_as_u64("linux.bodyfile.line_number"), Some(9));
    assert_eq!(
        rs[7].field_as_date(FILE_ACCESSED).unwrap().to_unix_secs(),
        1_700_000_003
    );
    assert_eq!(
        rs[7].field_as_date(FILE_MODIFIED).unwrap().to_unix_secs(),
        1_700_000_002
    );
    assert_eq!(
        rs[7].field_as_date(FILE_CHANGED).unwrap().to_unix_secs(),
        1_700_000_001
    );
    assert_eq!(
        rs[7].field_as_date(FILE_CREATED).unwrap().to_unix_secs(),
        1_700_000_000
    );
    assert!(rs[7].field("file.hash.md5").is_none());
}

#[test]
fn the_record_time_is_mtime_then_ctime_then_none() {
    let body = "0|/m|1|-rw|0|0|1|5|20|10|1\n\
                0|/c|1|-rw|0|0|1|5|0|10|1\n\
                0|/n|1|-rw|0|0|1|5|-1||1\n";
    let items = run(uac_with_bodyfile(body));
    let rs = records(&items);
    assert_eq!(rs.len(), 3);
    assert_eq!(rs[0].field_as_date(TIMESTAMP).unwrap().to_unix_secs(), 20);
    assert_eq!(rs[1].field_as_date(TIMESTAMP).unwrap().to_unix_secs(), 10);
    // No mtime or ctime: no time at all, though atime and crtime exist.
    assert!(rs[2].field_as_date(TIMESTAMP).is_none());
    assert!(rs[2].field(FILE_MODIFIED).is_none());
    assert!(rs[2].field(FILE_CHANGED).is_none());
    assert_eq!(
        rs[2].field_as_date(FILE_ACCESSED).unwrap().to_unix_secs(),
        5
    );
}

#[test]
fn names_links_hashes_and_flags_are_recorded() {
    let mut body = b"5d41402abc4b2a76b9719d911017c592|/a|b|c|7|-rw|0|0|1|1|2|3|4\n".to_vec();
    body.extend_from_slice(b"0|/bin -> usr/bin|12|lrwxrwxrwx|0|0|7|1|2|3|4\n");
    body.extend_from_slice(b"0|/bad\xff|1|-rw|0|0|1|1|2|3|4\n");
    body.extend_from_slice(b"0|/x|1|-rw|zz|0|1|1|junk|3|4\n");
    let items = run(uac_with_bodyfile(body));
    let rs = records(&items);
    assert_eq!(rs.len(), 4);
    assert_eq!(rs[0].field_as_str(FILE_PATH), Some("/a|b|c"));
    assert_eq!(
        rs[0].field_as_str("file.hash.md5"),
        Some("5d41402abc4b2a76b9719d911017c592")
    );
    assert_eq!(rs[1].field_as_str(FILE_PATH), Some("/bin -> usr/bin"));
    assert_eq!(
        rs[1].field_as_str("linux.bodyfile.link_target"),
        Some("usr/bin")
    );
    assert!(rs[0].field("linux.bodyfile.link_target").is_none());
    assert!(rs[2].field("linux.bodyfile.path_lossy").is_some());
    assert!(rs[0].field("linux.bodyfile.path_lossy").is_none());
    assert!(rs[3].field("linux.bodyfile.bad_fields").is_some());
    assert!(rs[3].field(FILE_UID).is_none());
}

#[test]
fn a_bad_line_is_an_error_and_the_file_goes_on() {
    let body = "0|/a|1|-rw|0|0|1|1|2|3|4\nnot a bodyfile line\n0|/b|1|-rw|0|0|1|1|2|3|4\n";
    let items = run(uac_with_bodyfile(body));
    assert_eq!(items.len(), 3);
    assert!(items[0].is_ok() && items[1].is_err() && items[2].is_ok());
}

#[test]
fn a_line_cut_at_the_cap_is_flagged_in_its_record() {
    // The name alone is longer than the cap, so the cut removes the trailing columns and the line is
    // an error, not a record.
    let mut body = format!("0|/{}", "a".repeat(MAX_LINE_BYTES + 10)).into_bytes();
    body.extend_from_slice(b"|1|-rw|0|0|1|1|2|3|4\n0|/next|1|-rw|0|0|1|1|2|3|4\n");
    let items = run(uac_with_bodyfile(body));
    assert_eq!(items.len(), 2);
    // The cut dropped the columns, so the first line is an error that says it was cut...
    let message = format!("{:?}", items[0].as_ref().unwrap_err());
    assert!(message.contains("longer than"), "{message}");
    // ...and the line after it is intact.
    assert_eq!(
        items[1].as_ref().unwrap().field_as_str(FILE_PATH),
        Some("/next")
    );
    assert!(items[1]
        .as_ref()
        .unwrap()
        .field("linux.bodyfile.truncated")
        .is_none());
}

#[test]
fn a_cut_line_that_still_parses_is_flagged_truncated() {
    // 10 trailing columns, the last of them (crtime) longer than the cap: the first 11 columns fit.
    let mut body = b"0|/a|1|-rw|0|0|1|1|2|3|".to_vec();
    body.extend(std::iter::repeat_n(b'9', MAX_LINE_BYTES));
    body.extend_from_slice(b"\n");
    let items = run(uac_with_bodyfile(body));
    assert_eq!(items.len(), 1);
    let r = items[0].as_ref().unwrap();
    assert!(r.field("linux.bodyfile.truncated").is_some());
    assert_eq!(r.field_as_str(FILE_PATH), Some("/a"));
    // The cut crtime is 16 MiB of nines: not a time, so it is listed and no time is invented.
    assert!(r.field(FILE_CREATED).is_none());
    assert!(r.field("linux.bodyfile.bad_fields").is_some());
}

#[test]
fn the_record_cap_ends_the_file_with_one_counting_error() {
    let body = "0|/a|1|-rw|0|0|1|1|2|3|4\n".repeat(5);
    let sources = TriageSources::builder()
        .vfs(Arc::new(uac_with_bodyfile(body)))
        .acquisition(Acquisition::ImageRead)
        .build();
    let triage = TriageContext::new("TEST-HOST", "default");
    let cancellation = CancellationToken::new();
    let ctx = ParseContext::new(&sources, &triage, &cancellation);
    let parser = BodyfileParserFactory::new().with_max_records(3);
    let items = collect_run(parser.open(&ctx).unwrap()).unwrap();
    assert_eq!(items.len(), 4);
    assert!(items[..3].iter().all(|i| i.is_ok()));
    let message = format!("{:?}", items[3].as_ref().unwrap_err());
    assert!(message.contains("2 line(s)"), "{message}");
}

#[test]
fn no_bodyfile_and_no_collection_emit_nothing() {
    let no_extra = InMemoryVirtualFileSystem::new()
        .with_file("uac.log", UAC_LOG)
        .with_file("[root]/etc/os-release", "x");
    assert!(run(no_extra).is_empty());
    let generic = InMemoryVirtualFileSystem::new().with_file("etc/os-release", "x");
    assert!(run(generic).is_empty());
    assert!(run(InMemoryVirtualFileSystem::new().with_file("C/Windows/x", "x")).is_empty());
}

#[test]
fn it_is_registered_with_the_collector_parsers_not_the_standard_ones() {
    let standard: Vec<String> = frnsc_linux::standard_parsers()
        .iter()
        .map(|p| p.descriptor().id.to_string())
        .collect();
    assert!(
        !standard.iter().any(|i| i == "linux.bodyfile"),
        "{standard:?}"
    );
    let ids: Vec<String> = frnsc_linux::collector_parsers()
        .iter()
        .map(|p| p.descriptor().id.to_string())
        .collect();
    assert!(ids.iter().any(|i| i == "linux.bodyfile"));
}

/// Real UAC collection, extracted: set `FRNSC_LINUX_UAC_SAMPLE` to its folder. Asserts counts only.
#[test]
fn real_uac_bodyfile_streams_every_line() {
    let Some(path) = std::env::var_os("FRNSC_LINUX_UAC_SAMPLE") else {
        return;
    };
    let file = std::path::Path::new(&path).join("bodyfile/bodyfile.txt");
    let lines = std::fs::read(&file)
        .unwrap()
        .split(|b| *b == b'\n')
        .filter(|l| !l.is_empty() && l[0] != b'#')
        .count();
    let fs = ChRootFileSystem::new(
        path.to_string_lossy().to_string(),
        Arc::new(StdVirtualFS::new()),
    );
    let items = run(fs);
    assert_eq!(items.len(), lines);
    assert!(items.iter().all(|i| i.is_ok()));
}

#[test]
fn crlf_line_ends_keep_the_last_time_and_blank_crlf_lines_are_skipped() {
    let items = run(uac_with_bodyfile(
        "0|/a|1|-rw-r--r--|0|0|1|1|2|3|4\r\n\r\n# note\r\n0|/b|2|-rw-r--r--|0|0|1|1|2|3|5\r\n",
    ));
    assert_eq!(items.len(), 2, "{items:?}");
    let rs = records(&items);
    assert_eq!(
        rs[0].field_as_date("file.created").unwrap().to_unix_secs(),
        4
    );
    assert_eq!(
        rs[1].field_as_date("file.created").unwrap().to_unix_secs(),
        5
    );
}
