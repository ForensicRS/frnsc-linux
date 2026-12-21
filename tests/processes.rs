//! The `linux.processes` parser on synthetic in-memory collections.

use std::sync::Arc;

use forensic_rs::prelude::testing::{collect_run, InMemoryVirtualFileSystem};
use forensic_rs::prelude::*;
use frnsc_linux::processes::{ProcessesParserFactory, MAX_LINE_BYTES};

const LSTART_FILE: &str = "live_response/process/ps_-axo_pid_user_lstart_args.txt";
const ETIME_FILE: &str = "live_response/process/ps_-axo_pid_user_etime_args.txt";
const AUX_FILE: &str = "live_response/process/ps_auxwww.txt";
const EXE_FILE: &str = "live_response/process/running_processes_full_paths.txt";

const LSTART: &str = "    PID USER                      STARTED COMMAND\n\
     1 root     Tue Nov 14 22:13:20 2023 /sbin/init\n\
     2 root     Tue Nov 14 22:13:21 2023 [kthreadd]\n\
   311 www-data Tue Nov 14 22:14:00 2023 nginx: worker process  -g 'a\tb'\n";
const ETIME: &str = "    PID USER         ELAPSED COMMAND\n\
     1 root           05:41 /sbin/init\n\
     2 root           05:41 [kthreadd]\n\
   311 www-data     1-01:02:03 nginx: worker\n\
   999 ghost           00:01 only-in-the-secondary\n";
const EXE: &str = "lrwxrwxrwx 1 root root 0 Aug  1 09:28 /proc/1/exe -> /usr/lib/systemd/systemd\n\
lrwxrwxrwx 1 root root 0 Aug  1 09:29 /proc/2/exe\n\
lrwxrwxrwx 1 root root 0 Aug  1 09:29 /proc/311/exe -> /tmp/dropped (deleted)\n";

fn uac(log: &str, files: &[(&str, &str)]) -> InMemoryVirtualFileSystem {
    let mut vfs = InMemoryVirtualFileSystem::new()
        .with_file("uac.log", log.to_string())
        .with_file("[root]/etc/os-release", "ID=debian\n");
    for (name, body) in files {
        vfs = vfs.with_file(*name, body.to_string());
    }
    vfs
}

const UTC_LOG: &str = "2026-08-01 09:34:25 +0000 INF Unix-like Artifacts Collector 9.9.9\n\
2026-08-01 09:34:25 +0000 INF Time zone: Etc/UTC\n";
const NO_ZONE_LOG: &str = "2026-08-01 09:34:25 +0000 INF Unix-like Artifacts Collector 9.9.9\n";

fn run_with(
    vfs: impl FileSystem + 'static,
    parser: ProcessesParserFactory,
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
    run_with(vfs, ProcessesParserFactory::new())
}

fn records(items: &[ForensicResult<ForensicData>]) -> Vec<&ForensicData> {
    items.iter().filter_map(|i| i.as_ref().ok()).collect()
}

fn errors(items: &[ForensicResult<ForensicData>]) -> Vec<String> {
    items
        .iter()
        .filter_map(|i| i.as_ref().err())
        .map(|e| format!("{e:?}"))
        .collect()
}

#[test]
fn the_names_are_the_dictionary_ones() {
    assert_eq!(PROCESS_PID, "process.pid");
    assert_eq!(PROCESS_PARENT_PID, "process.parent.pid");
    assert_eq!(PROCESS_COMMAND_LINE, "process.command_line");
    assert_eq!(PROCESS_START, "process.start");
    assert_eq!(PROCESS_EXECUTABLE, "process.executable");
    assert_eq!(USER_NAME, "user.name");
    assert_eq!(USER_ID, "user.id");
}

#[test]
fn lstart_with_a_known_utc_offset_gives_the_start_time() {
    let items = run(uac(UTC_LOG, &[(LSTART_FILE, LSTART)]));
    let rs = records(&items);
    assert_eq!(items.len(), 3);
    assert_eq!(
        rs[0].artifact(),
        &Artifact::from(LinuxArtifacts::Other("processes".to_string()))
    );
    assert_eq!(rs[0].field_as_u64(PROCESS_PID), Some(1));
    assert_eq!(rs[0].field_as_str(USER_NAME), Some("root"));
    assert_eq!(rs[0].field_as_str(PROCESS_COMMAND_LINE), Some("/sbin/init"));
    assert_eq!(
        rs[0].field_as_date(PROCESS_START).unwrap().to_unix_secs(),
        1_700_000_000
    );
    assert_eq!(
        rs[0].field_as_date(TIMESTAMP).unwrap().to_unix_secs(),
        1_700_000_000
    );
    assert!(rs[0].field("linux.processes.start_raw").is_none());
    assert_eq!(
        rs[0].field_as_str("linux.processes.source"),
        Some("ps_-axo_pid_user_lstart_args.txt")
    );
    assert_eq!(rs[0].field_as_u64("linux.processes.line_number"), Some(2));
    assert_eq!(rs[1].field_as_str(PROCESS_COMMAND_LINE), Some("[kthreadd]"));
    assert!(rs[1].field("linux.processes.bracketed").is_some());
    assert!(rs[0].field("linux.processes.bracketed").is_none());
    // A bracketed command is only what argv says: it is never called a kernel thread.
    assert!(rs[1].field("linux.processes.kernel_thread").is_none());
    assert_eq!(
        rs[2].field_as_str(PROCESS_COMMAND_LINE),
        Some("nginx: worker process  -g 'a\tb'")
    );
    // ps columns never give an executable.
    assert!(rs.iter().all(|r| r.field(PROCESS_EXECUTABLE).is_none()));
}

#[test]
fn lstart_with_an_unknown_offset_has_no_time_and_keeps_the_text() {
    let items = run(uac(NO_ZONE_LOG, &[(LSTART_FILE, LSTART)]));
    let rs = records(&items);
    assert_eq!(rs.len(), 3);
    for r in &rs {
        assert!(r.field(PROCESS_START).is_none());
        assert!(r.field(TIMESTAMP).is_none());
    }
    assert_eq!(
        rs[0].field_as_str("linux.processes.start_raw"),
        Some("Tue Nov 14 22:13:20 2023")
    );
    // A host in another zone is no better.
    let log = "2026-08-01 09:34:25 +0200 INF Unix-like Artifacts Collector 9\n\
               2026-08-01 09:34:25 +0200 INF Time zone: Europe/Madrid\n";
    let items = run(uac(log, &[(LSTART_FILE, LSTART)]));
    assert!(records(&items)[0].field(PROCESS_START).is_none());
}

#[test]
fn date_txt_can_state_utc_when_the_log_does_not() {
    let items = run(uac(
        NO_ZONE_LOG,
        &[
            (LSTART_FILE, LSTART),
            (
                "live_response/system/date.txt",
                "Sat Aug  1 09:38:47 UTC 2026\n",
            ),
        ],
    ));
    assert_eq!(
        records(&items)[0]
            .field_as_date(PROCESS_START)
            .unwrap()
            .to_unix_secs(),
        1_700_000_000
    );
}

#[test]
fn etime_is_an_uptime_and_never_a_time() {
    let items = run(uac(UTC_LOG, &[(ETIME_FILE, ETIME)]));
    let rs = records(&items);
    assert_eq!(rs.len(), 4);
    assert_eq!(rs[0].field_as_u64("process.uptime"), Some(341));
    assert_eq!(rs[2].field_as_u64("process.uptime"), Some(90_123));
    for r in &rs {
        assert!(r.field(TIMESTAMP).is_none() && r.field(PROCESS_START).is_none());
    }
}

#[test]
fn aux_rows_have_no_parent_and_a_numeric_user_is_an_id() {
    let aux = "USER         PID %CPU %MEM    VSZ   RSS TTY      STAT START   TIME COMMAND\n\
               root           1  0.9  0.6  22208 13404 ?        Ss   09:28   0:03 /sbin/init splash\n\
               1000        5  0.0  0.0      0     0 ?        S    Aug01   0:00 /bin/x\n";
    let items = run(uac(UTC_LOG, &[(AUX_FILE, aux)]));
    let rs = records(&items);
    assert_eq!(rs.len(), 2);
    assert!(rs[0].field(PROCESS_PARENT_PID).is_none());
    assert_eq!(
        rs[0].field_as_str("linux.processes.start_raw"),
        Some("09:28")
    );
    assert!(rs[0].field(TIMESTAMP).is_none());
    assert_eq!(rs[1].field_as_u64(USER_ID), Some(1000));
    assert!(rs[1].field(USER_NAME).is_none());
}

#[test]
fn the_first_file_is_primary_and_the_others_fill_what_it_lacks() {
    let items = run(uac(
        UTC_LOG,
        &[(LSTART_FILE, LSTART), (ETIME_FILE, ETIME), (EXE_FILE, EXE)],
    ));
    let rs = records(&items);
    // Only the primary's pids; pid 999 is only in the etime file.
    assert_eq!(rs.len(), 3);
    assert_eq!(rs[0].field_as_u64("process.uptime"), Some(341));
    assert!(format!("{:?}", rs[0].field("linux.processes.joined")).contains("uptime"));
    assert_eq!(rs[2].field_as_u64("process.uptime"), Some(90_123));
    // The primary's own start stays its own.
    assert_eq!(
        rs[0].field_as_date(PROCESS_START).unwrap().to_unix_secs(),
        1_700_000_000
    );
    assert_eq!(
        rs[0].field_as_str(PROCESS_EXECUTABLE),
        Some("/usr/lib/systemd/systemd")
    );
    assert!(rs[0].field("linux.processes.exe_deleted").is_none());
    // A kernel thread has no link.
    assert!(rs[1].field(PROCESS_EXECUTABLE).is_none());
    assert_eq!(rs[2].field_as_str(PROCESS_EXECUTABLE), Some("/tmp/dropped"));
    assert!(rs[2].field("linux.processes.exe_deleted").is_some());
    assert!(errors(&items).is_empty(), "{:?}", errors(&items));
}

#[test]
fn a_primary_without_a_start_gets_none_from_files_that_lack_it() {
    // The layout prefers the lstart file; an aux primary below it still takes lstart as a secondary.
    let aux = "USER PID %CPU %MEM VSZ RSS TTY STAT START TIME COMMAND\n\
               root 1 0.9 0.6 22208 13404 ? Ss 09:28 0:03 /sbin/init\n";
    let items = run(uac(UTC_LOG, &[(LSTART_FILE, LSTART), (AUX_FILE, aux)]));
    // lstart is primary here, aux adds nothing it lacks; one record per lstart row.
    assert_eq!(records(&items).len(), 3);
    let items = run(uac(UTC_LOG, &[(ETIME_FILE, ETIME), (AUX_FILE, aux)]));
    let rs = records(&items);
    assert_eq!(rs.len(), 4);
    assert_eq!(rs[0].field_as_u64("process.uptime"), Some(341));
    // aux has no lstart: no start at all.
    assert!(rs[0].field(PROCESS_START).is_none());
}

#[test]
fn the_pid_map_is_bounded() {
    let items = run_with(
        uac(UTC_LOG, &[(LSTART_FILE, LSTART), (ETIME_FILE, ETIME)]),
        ProcessesParserFactory::new().with_max_pids(2),
    );
    let rs = records(&items);
    assert_eq!(rs.len(), 3);
    // The map took the first two pids of the secondary (1 and 2); pid 311 is not joined.
    assert!(rs[0].field("process.uptime").is_some());
    assert!(rs[2].field("process.uptime").is_none());
    let errs = errors(&items);
    assert_eq!(errs.len(), 1, "{errs:?}");
    assert!(errs[0].contains("pid"), "{errs:?}");
}

#[test]
fn the_join_map_has_a_byte_budget() {
    // A budget of one byte holds no pid at all: nothing is joined and one error counts the losses.
    let items = run_with(
        uac(UTC_LOG, &[(LSTART_FILE, LSTART), (ETIME_FILE, ETIME)]),
        ProcessesParserFactory::new().with_max_join_bytes(1),
    );
    let rs = records(&items);
    assert_eq!(rs.len(), 3);
    assert!(rs.iter().all(|r| r.field("process.uptime").is_none()));
    let errs = errors(&items);
    assert_eq!(errs.len(), 1, "{errs:?}");
    assert!(errs[0].contains("byte"), "{errs:?}");
    // The default budget joins them all.
    let items = run(uac(UTC_LOG, &[(LSTART_FILE, LSTART), (ETIME_FILE, ETIME)]));
    assert!(records(&items)[0].field("process.uptime").is_some());
}

#[test]
fn hostile_commands_are_kept_and_flagged() {
    let mut body = b"    PID USER         ELAPSED COMMAND\n".to_vec();
    body.extend_from_slice(b"     1 root           05:41 /bin/\xff\xfe --x\n");
    body.extend_from_slice("     2 root           05:41 /bin/ünï\ttab  two\n".as_bytes());
    let items = run(uac(UTC_LOG, &[]).with_file(ETIME_FILE, body));
    let rs = records(&items);
    assert_eq!(rs.len(), 2);
    assert!(rs[0].field("linux.processes.command_lossy").is_some());
    assert!(rs[0]
        .field_as_str(PROCESS_COMMAND_LINE)
        .unwrap()
        .contains('\u{FFFD}'));
    assert!(rs[1].field("linux.processes.command_lossy").is_none());
    assert_eq!(
        rs[1].field_as_str(PROCESS_COMMAND_LINE),
        Some("/bin/ünï\ttab  two")
    );
}

#[test]
fn a_command_cut_at_the_line_cap_is_flagged() {
    let mut body = b"    PID USER         ELAPSED COMMAND\n     1 root 05:41 ".to_vec();
    body.extend(std::iter::repeat_n(b'a', MAX_LINE_BYTES));
    body.extend_from_slice(b"\n     2 root 00:01 next\n");
    let items = run(uac(UTC_LOG, &[]).with_file(ETIME_FILE, body));
    let rs = records(&items);
    assert_eq!(rs.len(), 2);
    assert!(rs[0].field("linux.processes.truncated").is_some());
    assert!(rs[0].field_as_str(PROCESS_COMMAND_LINE).unwrap().len() < MAX_LINE_BYTES);
    assert!(rs[1].field("linux.processes.truncated").is_none());
}

#[test]
fn a_bad_line_is_an_error_and_the_file_goes_on() {
    let body = "    PID USER ELAPSED COMMAND\n 1 root 00:01 a\n x root 00:01 b\n 3 root 00:01 c\n";
    let items = run(uac(UTC_LOG, &[(ETIME_FILE, body)]));
    assert_eq!(items.len(), 3);
    assert!(items[0].is_ok() && items[1].is_err() && items[2].is_ok());
    assert!(errors(&items)[0].contains("line 3"), "{:?}", errors(&items));
}

#[test]
fn an_unusable_header_is_one_error_and_no_records() {
    let items = run(uac(
        UTC_LOG,
        &[(ETIME_FILE, "this is not ps\n 1 root 00:01 a\n")],
    ));
    assert_eq!(items.len(), 1);
    assert!(items[0].is_err());
}

#[test]
fn the_record_cap_ends_the_file_with_one_counting_error() {
    let mut body = String::from("    PID USER ELAPSED COMMAND\n");
    body.push_str(&" 1 root 00:01 a\n".repeat(5));
    let items = run_with(
        uac(UTC_LOG, &[(ETIME_FILE, &body)]),
        ProcessesParserFactory::new().with_max_records(3),
    );
    // The header is a line: two rows, then the count of the other three.
    assert_eq!(records(&items).len(), 2);
    let errs = errors(&items);
    assert_eq!(errs.len(), 1);
    assert!(errs[0].contains("3 line(s)"), "{errs:?}");
}

#[test]
fn a_collection_without_process_files_or_not_uac_emits_nothing() {
    assert!(run(uac(UTC_LOG, &[])).is_empty());
    let generic = InMemoryVirtualFileSystem::new()
        .with_file("etc/os-release", "ID=debian\n")
        .with_file(ETIME_FILE, ETIME);
    assert!(run(generic).is_empty());
    assert!(run(InMemoryVirtualFileSystem::new().with_file("x", "y")).is_empty());
}

#[test]
fn a_large_file_streams() {
    let mut body = String::from("    PID USER ELAPSED COMMAND\n");
    for i in 0..60_000 {
        body.push_str(&format!("{i} root 00:01 /bin/c{i} arg\n"));
    }
    let items = run(uac(UTC_LOG, &[(ETIME_FILE, &body)]));
    assert_eq!(items.len(), 60_000);
}

/// Counts only; nothing of the sample is printed or stored. Set `FRNSC_LINUX_UAC_SAMPLE` to a UAC folder.
#[test]
fn real_uac_process_lists_parse_without_errors() {
    let Ok(root) = std::env::var("FRNSC_LINUX_UAC_SAMPLE") else {
        return;
    };
    let dir = std::path::Path::new(&root).join("live_response/process");
    let nonblank = |name: &str| -> usize {
        std::fs::read_to_string(dir.join(name))
            .map(|t| t.lines().filter(|l| !l.trim().is_empty()).count())
            .unwrap_or(0)
    };
    let expected = nonblank("ps_-axo_pid_user_lstart_args.txt").saturating_sub(1);
    assert!(expected > 0, "the sample has no lstart ps file");
    let vfs = ChRootFileSystem::new(root.clone(), Arc::new(StdVirtualFS::new()));
    let items = run(vfs);
    let rs = records(&items);
    assert_eq!(rs.len(), expected);
    assert!(
        errors(&items).is_empty(),
        "{} error(s)",
        errors(&items).len()
    );
    let started = rs
        .iter()
        .filter(|r| r.field(PROCESS_START).is_some())
        .count();
    let with_exe = rs
        .iter()
        .filter(|r| r.field(PROCESS_EXECUTABLE).is_some())
        .count();
    let uptime = rs
        .iter()
        .filter(|r| r.field("process.uptime").is_some())
        .count();
    let truncated = rs
        .iter()
        .filter(|r| r.field("linux.processes.truncated").is_some())
        .count();
    eprintln!(
        "records={} start={started} exe={with_exe} uptime={uptime} truncated={truncated}",
        rs.len()
    );
    assert_eq!(started, rs.len());
    assert_eq!(truncated, 0);
}

#[test]
fn it_is_registered_with_the_collector_parsers_not_the_standard_ones() {
    let standard: Vec<String> = frnsc_linux::standard_parsers()
        .iter()
        .map(|p| p.descriptor().id.to_string())
        .collect();
    assert!(
        !standard.iter().any(|i| i == "linux.processes"),
        "{standard:?}"
    );
    let ids: Vec<String> = frnsc_linux::collector_parsers()
        .iter()
        .map(|p| p.descriptor().id.to_string())
        .collect();
    assert!(ids.iter().any(|i| i == "linux.processes"), "{ids:?}");
}

const EF_FILE: &str = "live_response/process/ps_-ef.txt";
const EF: &str = "UID          PID    PPID  C STIME TTY          TIME CMD\n\
root           1       0  0 09:28 ?        00:00:03 /sbin/init\n\
root           2       0  0 09:28 ?        00:00:00 [kthreadd]\n\
www-data     311       1  0 09:28 ?        00:00:00 nginx: worker\n";

#[test]
fn an_lstart_primary_takes_the_parent_pid_from_ps_ef() {
    let items = run(uac(UTC_LOG, &[(LSTART_FILE, LSTART), (EF_FILE, EF)]));
    let rs = records(&items);
    assert_eq!(rs.len(), 3);
    assert_eq!(rs[0].field_as_u64(PROCESS_PARENT_PID), Some(0));
    assert_eq!(rs[2].field_as_u64(PROCESS_PARENT_PID), Some(1));
    assert!(format!("{:?}", rs[2].field("linux.processes.joined")).contains("ppid<-ps_-ef.txt"));
    // The start still comes from the primary's own column.
    assert_eq!(
        rs[2].field_as_date(PROCESS_START).unwrap().to_unix_secs(),
        1_700_000_040
    );
}

#[test]
fn a_date_txt_that_says_gmt_or_only_plus_0000_is_not_utc() {
    for date in [
        "Sat Dec 12 09:38:47 GMT +0000 2026\n",
        "Sat Dec 12 09:38:47 +0000 2026\n",
    ] {
        let items = run(uac(
            NO_ZONE_LOG,
            &[
                (LSTART_FILE, LSTART),
                ("live_response/system/date.txt", date),
            ],
        ));
        let rs = records(&items);
        assert_eq!(rs.len(), 3);
        assert!(rs[0].field(PROCESS_START).is_none() && rs[0].field(TIMESTAMP).is_none());
        assert_eq!(
            rs[0].field_as_str("linux.processes.start_raw"),
            Some("Tue Nov 14 22:13:20 2023")
        );
    }
}

#[test]
fn the_start_text_keeps_the_padding_ps_printed() {
    let lstart = "    PID USER                      STARTED COMMAND\n\
                  1 root     Sat Aug  1 09:28:45 2026 /sbin/init\n";
    let items = run(uac(NO_ZONE_LOG, &[(LSTART_FILE, lstart)]));
    assert_eq!(
        records(&items)[0].field_as_str("linux.processes.start_raw"),
        Some("Sat Aug  1 09:28:45 2026")
    );
}

#[test]
fn an_unusable_or_empty_primary_falls_through_to_the_next_ps_file() {
    for bad in ["garbage here\n", ""] {
        let items = run(uac(UTC_LOG, &[(LSTART_FILE, bad), (ETIME_FILE, ETIME)]));
        assert_eq!(errors(&items).len(), 1, "{:?}", errors(&items));
        let rs = records(&items);
        assert_eq!(rs.len(), 4);
        assert_eq!(
            rs[0].field_as_str("linux.processes.source"),
            Some("ps_-axo_pid_user_etime_args.txt")
        );
        // The file that was given up on is not joined from either.
        assert!(rs[0].field("linux.processes.joined").is_none());
    }
}

#[test]
fn a_joined_start_replaces_the_primary_s_unreadable_one() {
    let primary = "    PID USER STARTED COMMAND\n 1 root Sat Foo  1 09:28:46 2026 /sbin/init\n";
    let items = run(uac(
        UTC_LOG,
        &[(LSTART_FILE, primary), (ETIME_FILE, LSTART)],
    ));
    let rs = records(&items);
    assert_eq!(rs.len(), 1);
    assert_eq!(
        rs[0].field_as_date(PROCESS_START).unwrap().to_unix_secs(),
        1_700_000_000
    );
    assert!(rs[0].field("linux.processes.bad_fields").is_none());
    assert!(format!("{:?}", rs[0].field("linux.processes.joined")).contains("start<-"));
}

#[test]
fn every_row_of_a_duplicate_pid_gets_the_executable() {
    let body = "    PID USER ELAPSED COMMAND\n 1 root 00:01 a\n 1 root 00:02 b\n";
    let items = run(uac(UTC_LOG, &[(ETIME_FILE, body), (EXE_FILE, EXE)]));
    let rs = records(&items);
    assert_eq!(rs.len(), 2);
    assert!(rs
        .iter()
        .all(|r| r.field_as_str(PROCESS_EXECUTABLE) == Some("/usr/lib/systemd/systemd")));
}
