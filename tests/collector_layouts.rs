//! Layout detection and the `linux.collector` parser, on synthetic in-memory trees.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use forensic_rs::prelude::testing::{collect_run, InMemoryVirtualFileSystem};
use forensic_rs::prelude::*;
use forensic_rs::traits::vfs::VMetadata;
use frnsc_linux::collector::{
    detect, Collector, CollectorParserFactory, Extra, Layout, MAX_DIR_ENTRIES,
};

const UAC_LOG: &str = "2026-08-01 09:34:25 +0000 INF Unix-like Artifacts Collector 9.9.9\n\
2026-08-01 09:34:25 +0000 INF Command line: ./uac -p full /out/\n\
2026-08-01 09:34:25 +0000 INF System architecture: x86_64\n\
2026-08-01 09:34:25 +0000 INF Hostname: host-a.example\n\
2026-08-01 09:34:25 +0000 INF Time zone: Etc/UTC\n";

fn uac_vfs(prefix: &str) -> InMemoryVirtualFileSystem {
    InMemoryVirtualFileSystem::new()
        .with_file(format!("{prefix}uac.log"), UAC_LOG)
        .with_file(format!("{prefix}[root]/etc/os-release"), "ID=debian\n")
        .with_file(
            format!("{prefix}bodyfile/bodyfile.txt"),
            "0|/a|1|0|0|0|1|0|0|0|0\n",
        )
        .with_file(format!("{prefix}live_response/process/ps.txt"), "PID\n")
        .with_file(
            format!("{prefix}live_response/process/ps_-axo_pid_user_lstart_args.txt"),
            "PID\n",
        )
        .with_file(format!("{prefix}live_response/network/ss_-anp.txt"), "x\n")
        .with_file(
            format!("{prefix}hash_executables/hash_executables.sha1"),
            "x\n",
        )
}

fn paths(layout: &Layout, kind: Extra) -> Vec<String> {
    layout
        .extras_of(kind)
        .map(|p| p.as_str().to_string())
        .collect()
}

#[test]
fn uac_layout_is_detected_with_its_root_and_extras() {
    let layout = detect(&uac_vfs("")).unwrap().unwrap();
    assert_eq!(layout.collector, Collector::Uac);
    assert_eq!(layout.root.as_str(), "/[root]");
    assert_eq!(layout.marker.as_ref().unwrap().as_str(), "/uac.log");
    assert_eq!(paths(&layout, Extra::Bodyfile), ["/bodyfile/bodyfile.txt"]);
    // Preference order: the lstart variant before plain ps.
    assert_eq!(
        paths(&layout, Extra::Processes),
        [
            "/live_response/process/ps_-axo_pid_user_lstart_args.txt",
            "/live_response/process/ps.txt"
        ]
    );
    assert_eq!(
        paths(&layout, Extra::Sockets),
        ["/live_response/network/ss_-anp.txt"]
    );
    assert_eq!(
        paths(&layout, Extra::Hashes),
        ["/hash_executables/hash_executables.sha1"]
    );
    let kinds: Vec<Extra> = layout.extras.iter().map(|(k, _)| *k).collect();
    assert!(kinds.windows(2).all(|w| w[0] <= w[1]));
}

#[test]
fn uac_folder_one_level_down_keeps_paths_relative_to_the_handed_filesystem() {
    let layout = detect(&uac_vfs("case/")).unwrap().unwrap();
    assert_eq!(layout.root.as_str(), "/case/[root]");
    assert_eq!(layout.marker.as_ref().unwrap().as_str(), "/case/uac.log");
    assert_eq!(
        paths(&layout, Extra::Bodyfile),
        ["/case/bodyfile/bodyfile.txt"]
    );
}

#[test]
fn uac_with_every_extra_missing_is_still_a_uac_layout() {
    let vfs = InMemoryVirtualFileSystem::new()
        .with_file("uac.log", "")
        .with_file("[root]/etc/passwd", "root:x:0:0::/root:/bin/sh\n");
    let layout = detect(&vfs).unwrap().unwrap();
    assert_eq!(layout.collector, Collector::Uac);
    assert!(layout.extras.is_empty());
}

#[test]
fn a_bare_tree_with_os_release_is_a_generic_root() {
    let vfs = InMemoryVirtualFileSystem::new().with_file("etc/os-release", "ID=x\n");
    let layout = detect(&vfs).unwrap().unwrap();
    assert_eq!(layout.collector, Collector::Generic);
    assert_eq!(layout.root.as_str(), "/");
    assert!(layout.extras.is_empty() && layout.marker.is_none());
}

#[test]
fn passwd_needs_var_and_passwd_alone_is_not_a_root() {
    let both = InMemoryVirtualFileSystem::new()
        .with_file("etc/passwd", "root:x:0:0::/root:/bin/sh\n")
        .with_file("var/log/syslog", "");
    assert_eq!(
        detect(&both).unwrap().unwrap().collector,
        Collector::Generic
    );
    let alone =
        InMemoryVirtualFileSystem::new().with_file("etc/passwd", "root:x:0:0::/root:/bin/sh\n");
    assert!(detect(&alone).unwrap().is_none());
}

#[test]
fn a_root_one_level_down_is_found() {
    let vfs = InMemoryVirtualFileSystem::new().with_file("host1/etc/os-release", "ID=x\n");
    let layout = detect(&vfs).unwrap().unwrap();
    assert_eq!(layout.root.as_str(), "/host1");
}

#[test]
fn a_root_deeper_than_three_levels_is_not_searched() {
    let at3 = InMemoryVirtualFileSystem::new().with_file("a/b/c/etc/os-release", "x");
    assert_eq!(detect(&at3).unwrap().unwrap().root.as_str(), "/a/b/c");
    let at4 = InMemoryVirtualFileSystem::new().with_file("a/b/c/d/etc/os-release", "x");
    assert!(detect(&at4).unwrap().is_none());
}

#[test]
fn a_windows_looking_tree_is_none() {
    let vfs = InMemoryVirtualFileSystem::new()
        .with_file("C/Windows/System32/config/SYSTEM", "regf")
        .with_file("C/Users/a/NTUSER.DAT", "regf");
    assert!(detect(&vfs).unwrap().is_none());
    assert!(detect(&InMemoryVirtualFileSystem::new()).unwrap().is_none());
}

#[test]
fn uac_beats_generic_at_the_same_level_and_shallowest_wins() {
    // Both at the top: the UAC folder holds a root, and a plain tree sits beside it.
    let vfs = uac_vfs("").with_file("etc/os-release", "x");
    assert_eq!(detect(&vfs).unwrap().unwrap().collector, Collector::Uac);
    // A generic root at depth 0 beats a UAC folder at depth 1.
    let vfs = uac_vfs("case/").with_file("etc/os-release", "x");
    let layout = detect(&vfs).unwrap().unwrap();
    assert_eq!(layout.collector, Collector::Generic);
    assert_eq!(layout.root.as_str(), "/");
}

#[test]
fn nested_roots_resolve_to_the_outer_one_and_ties_to_the_first_path() {
    let nested = InMemoryVirtualFileSystem::new()
        .with_file("etc/os-release", "x")
        .with_file("var/lib/x/etc/os-release", "x");
    assert_eq!(detect(&nested).unwrap().unwrap().root.as_str(), "/");
    let tie = InMemoryVirtualFileSystem::new()
        .with_file("b/etc/os-release", "x")
        .with_file("a/etc/os-release", "x");
    assert_eq!(detect(&tie).unwrap().unwrap().root.as_str(), "/a");
}

#[test]
fn names_are_case_sensitive() {
    let vfs = InMemoryVirtualFileSystem::new()
        .with_file("UAC.LOG", "")
        .with_file("[ROOT]/x", "x")
        .with_file("Etc/os-release", "x");
    assert!(detect(&vfs).unwrap().is_none());
}

/// A filesystem that reports chosen paths as symbolic links, and counts the directory entries
/// it hands out.
struct LinkFs {
    inner: InMemoryVirtualFileSystem,
    links: Vec<&'static str>,
    entries: AtomicUsize,
}

impl LinkFs {
    fn new(inner: InMemoryVirtualFileSystem, links: &[&'static str]) -> Self {
        Self {
            inner,
            links: links.to_vec(),
            entries: AtomicUsize::new(0),
        }
    }
    fn is_link(&self, path: &FPath) -> bool {
        self.links.contains(&path.as_str().trim_matches('/'))
    }
}

impl FileSystem for LinkFs {
    fn open(&self, path: &FPath) -> ForensicResult<Box<dyn VirtualFile>> {
        self.inner.open(path)
    }
    fn metadata(&self, path: &FPath) -> ForensicResult<VMetadata> {
        let mut m = self.inner.metadata(path)?;
        if self.is_link(path) {
            m.file_type = VFileType::Symlink;
        }
        Ok(m)
    }
    fn read_dir(
        &self,
        path: &FPath,
    ) -> ForensicResult<Box<dyn Iterator<Item = ForensicResult<DirEntry>> + '_>> {
        let it = self.inner.read_dir(path)?;
        Ok(Box::new(it.map(move |e| {
            self.entries.fetch_add(1, Ordering::SeqCst);
            e.map(|mut e| {
                if self.is_link(e.path.as_path()) {
                    e.file_type = VFileType::Symlink;
                }
                e
            })
        })))
    }
    fn read_link(&self, path: &FPath) -> ForensicResult<FPathBuf> {
        if self.is_link(path) {
            Ok(FPathBuf::from("/elsewhere"))
        } else {
            self.inner.read_link(path)
        }
    }
    fn source(&self) -> SourceKind {
        self.inner.source()
    }
}

#[test]
fn a_symlinked_root_is_not_followed() {
    let fs = LinkFs::new(uac_vfs(""), &["[root]"]);
    assert!(detect(&fs).unwrap().is_none());
}

#[test]
fn a_symlinked_extra_or_marker_is_not_trusted() {
    let fs = LinkFs::new(uac_vfs(""), &["bodyfile/bodyfile.txt"]);
    let layout = detect(&fs).unwrap().unwrap();
    assert!(paths(&layout, Extra::Bodyfile).is_empty());
    assert!(!paths(&layout, Extra::Processes).is_empty());
    // A linked marker is no marker: the tree falls back to a plain root, never to UAC.
    let fs = LinkFs::new(uac_vfs(""), &["uac.log"]);
    assert_eq!(detect(&fs).unwrap().unwrap().collector, Collector::Generic);
}

#[test]
fn the_entry_budget_stops_a_wide_tree() {
    let mut vfs = InMemoryVirtualFileSystem::new();
    for i in 0..5_000 {
        vfs.add_file(format!("d{i:05}/x"), "");
    }
    // A UAC folder sorted after the budget is spent is not found, and nothing is read past it.
    vfs.add_file("zz/uac.log", "");
    vfs.add_file("zz/[root]/etc/os-release", "x");
    let fs = LinkFs::new(vfs, &[]);
    assert!(detect(&fs).unwrap().is_none());
    assert!(fs.entries.load(Ordering::SeqCst) <= MAX_DIR_ENTRIES);
}

#[test]
fn chroot_exposes_the_linux_root() {
    let fs: Arc<dyn FileSystem> = Arc::new(uac_vfs(""));
    let layout = detect(fs.as_ref()).unwrap().unwrap();
    let rooted = layout.chroot(fs);
    assert!(rooted.metadata(FPath::new("etc/os-release")).is_ok());
    let plain: Arc<dyn FileSystem> =
        Arc::new(InMemoryVirtualFileSystem::new().with_file("etc/os-release", "x"));
    let layout = detect(plain.as_ref()).unwrap().unwrap();
    assert!(layout
        .chroot(plain)
        .metadata(FPath::new("etc/os-release"))
        .is_ok());
}

fn run(vfs: impl FileSystem + 'static) -> Vec<ForensicResult<ForensicData>> {
    let sources = TriageSources::builder()
        .vfs(Arc::new(vfs))
        .acquisition(Acquisition::ImageRead)
        .build();
    let triage = TriageContext::new("TEST-HOST", "default");
    let cancellation = CancellationToken::new();
    let ctx = ParseContext::new(&sources, &triage, &cancellation);
    let parser = CollectorParserFactory::new();
    assert!(parser.can_parse(&ctx));
    collect_run(parser.open(&ctx).unwrap()).unwrap()
}

fn records(items: &[ForensicResult<ForensicData>]) -> Vec<&ForensicData> {
    items.iter().filter_map(|i| i.as_ref().ok()).collect()
}

#[test]
fn the_parser_emits_one_record_for_uac() {
    let items = run(uac_vfs(""));
    assert_eq!(items.len(), 1);
    let r = records(&items)[0];
    assert_eq!(
        r.artifact(),
        &Artifact::from(LinuxArtifacts::Other("collector".to_string()))
    );
    assert_eq!(r.field_as_str("linux.collector.name"), Some("uac"));
    assert_eq!(r.field_as_str("linux.collector.root"), Some("/[root]"));
    assert_eq!(r.field_as_str("linux.collector.version"), Some("9.9.9"));
    assert_eq!(
        r.field_as_str("linux.collector.command_line"),
        Some("./uac -p full /out/")
    );
    assert_eq!(r.field_as_str("host.name"), Some("host-a.example"));
    assert_eq!(r.field_as_str("linux.collector.timezone"), Some("Etc/UTC"));
    assert_eq!(r.field_as_str("host.architecture"), Some("x86_64"));
    assert_eq!(
        r.field_as_date(TIMESTAMP).unwrap().to_unix_secs(),
        1_785_576_865
    );
    assert!(r.field("linux.collector.extras").is_some());
    assert!(r.field("linux.collector.truncated").is_none());
    assert!(r.field("linux.collector.truncated_keys").is_none());
}

#[test]
fn the_parser_emits_a_generic_record_with_no_time() {
    let items = run(InMemoryVirtualFileSystem::new().with_file("etc/os-release", "x"));
    let r = records(&items)[0];
    assert_eq!(r.field_as_str("linux.collector.name"), Some("generic"));
    assert_eq!(r.field_as_str("linux.collector.root"), Some("/"));
    assert!(r.field_as_date(TIMESTAMP).is_none());
    assert!(r.field("linux.collector.version").is_none());
}

#[test]
fn the_parser_emits_nothing_for_a_tree_that_is_not_linux() {
    let items = run(InMemoryVirtualFileSystem::new().with_file("C/Windows/x", "x"));
    assert!(items.is_empty());
}

#[test]
fn uac_log_with_crlf_still_yields_the_fields() {
    let crlf = UAC_LOG.replace('\n', "\r\n");
    let items = run(uac_vfs("").with_file("uac.log", crlf));
    let r = records(&items)[0];
    assert_eq!(r.field_as_str("host.name"), Some("host-a.example"));
    assert_eq!(r.field_as_str("host.architecture"), Some("x86_64"));
}

#[test]
fn uac_log_without_a_version_line_still_yields_a_record() {
    let items = run(uac_vfs("").with_file(
        "uac.log",
        "2026-08-01 09:34:25 +0000 INF Hostname: host-a.example\n",
    ));
    let r = records(&items)[0];
    assert!(r.field("linux.collector.version").is_none());
    assert_eq!(r.field_as_str("host.name"), Some("host-a.example"));
    assert!(r.field_as_date(TIMESTAMP).is_some());
}

#[test]
fn an_unreadable_first_line_time_gives_no_time_never_an_invented_one() {
    let items = run(uac_vfs("").with_file("uac.log", b"garbage\nnot a log\n\xff\xfe\n".to_vec()));
    assert_eq!(items.len(), 1);
    assert!(records(&items)[0].field_as_date(TIMESTAMP).is_none());
}

#[test]
fn uac_log_with_a_ten_megabyte_line_is_bounded() {
    let mut log = String::from("2026-08-01 09:34:25 +0000 INF Command line: ");
    log.push_str(&"A".repeat(10 * 1024 * 1024));
    log.push_str("\n2026-08-01 09:34:25 +0000 INF Hostname: host-a.example\n");
    let items = run(uac_vfs("").with_file("uac.log", log));
    assert_eq!(items.len(), 1);
    let r = records(&items)[0];
    assert!(
        r.field_as_str("linux.collector.command_line")
            .unwrap()
            .len()
            <= 64 * 1024
    );
    assert_eq!(r.field_as_str("host.name"), Some("host-a.example"));
    assert_eq!(r.field_as_bool("linux.collector.truncated"), Some(true));
    let keys = format!("{:?}", r.field("linux.collector.truncated_keys"));
    assert!(keys.contains("linux.collector.command_line") && !keys.contains("host.name"));
}

#[test]
fn a_line_over_the_read_cap_is_flagged_and_the_next_line_still_read() {
    let mut log = String::from("2026-08-01 09:34:25 +0000 INF Hostname: ");
    log.push_str(&"h".repeat(17 * 1024 * 1024));
    log.push_str("\n2026-08-01 09:34:25 +0000 INF System architecture: x86_64\n");
    let items = run(uac_vfs("").with_file("uac.log", log));
    let r = records(&items)[0];
    assert_eq!(r.field_as_bool("linux.collector.truncated"), Some(true));
    assert!(format!("{:?}", r.field("linux.collector.truncated_keys")).contains("host.name"));
    assert_eq!(r.field_as_str("host.architecture"), Some("x86_64"));
}

#[test]
fn uac_log_beyond_the_line_limit_is_not_read() {
    let mut log = String::new();
    for _ in 0..4_000 {
        log.push_str("2026-08-01 09:34:25 +0000 INF Filler\n");
    }
    log.push_str("2026-08-01 09:34:25 +0000 INF Hostname: late\n");
    let items = run(uac_vfs("").with_file("uac.log", log));
    assert!(records(&items)[0].field("host.name").is_none());
}

#[test]
fn collector_parsers_register_the_five_and_standard_parsers_none_of_them() {
    let ids = |parsers: Vec<std::sync::Arc<dyn ArtifactParserFactory>>| -> Vec<String> {
        parsers
            .iter()
            .map(|p| p.descriptor().id.to_string())
            .collect()
    };
    let collector = ids(frnsc_linux::collector_parsers());
    let standard = ids(frnsc_linux::standard_parsers());
    for id in [
        "linux.collector",
        "linux.bodyfile",
        "linux.processes",
        "linux.sockets",
        "linux.hashes",
    ] {
        assert!(collector.iter().any(|i| i == id), "{collector:?}");
        assert!(!standard.iter().any(|i| i == id), "{standard:?}");
    }
}

/// Real UAC collection, extracted: set `FRNSC_LINUX_UAC_SAMPLE` to its folder. Asserts structure only.
#[test]
fn real_uac_sample_is_detected() {
    let Some(path) = std::env::var_os("FRNSC_LINUX_UAC_SAMPLE") else {
        return;
    };
    let fs = ChRootFileSystem::new(
        path.to_string_lossy().to_string(),
        Arc::new(StdVirtualFS::new()),
    );
    let layout = detect(&fs).unwrap().expect("a UAC layout");
    assert_eq!(layout.collector, Collector::Uac);
    assert_eq!(layout.root.as_str(), "/[root]");
    for kind in [
        Extra::Bodyfile,
        Extra::Processes,
        Extra::Sockets,
        Extra::Hashes,
    ] {
        assert!(layout.extras_of(kind).next().is_some(), "{kind:?} missing");
    }
    let items = run(fs);
    assert_eq!(items.len(), 1);
    assert!(items[0].is_ok());
}

/// A UAC folder `a` (2 entries) beside `fillers` other root entries: it is reached with
/// `1 + fillers + 2` entries read. `[root]` sorts before `uac.log`, so one entry short loses the marker.
fn budget_tree(fillers: usize) -> InMemoryVirtualFileSystem {
    let mut vfs = InMemoryVirtualFileSystem::new()
        .with_file("a/uac.log", "")
        .with_file("a/[root]/etc/os-release", "x");
    for i in 0..fillers {
        vfs.add_file(format!("f{i:05}"), "");
    }
    vfs
}

#[test]
fn a_uac_folder_at_exactly_the_entry_budget_is_found_and_one_past_is_not() {
    let at_edge = budget_tree(MAX_DIR_ENTRIES - 3);
    let layout = detect(&at_edge).unwrap().unwrap();
    assert_eq!(layout.collector, Collector::Uac);
    assert_eq!(layout.root.as_str(), "/a/[root]");
    let past = budget_tree(MAX_DIR_ENTRIES - 2);
    assert!(detect(&past).unwrap().is_none());
}

#[test]
fn the_entry_budget_is_shared_by_every_directory() {
    // "a" uses the rest of the budget; a per-directory budget would still reach the UAC folder in "b".
    let mut vfs = InMemoryVirtualFileSystem::new()
        .with_file("b/uac.log", "")
        .with_file("b/[root]/etc/os-release", "x");
    for i in 0..(MAX_DIR_ENTRIES - 2) {
        vfs.add_file(format!("a/f{i:05}"), "");
    }
    let fs = LinkFs::new(vfs, &[]);
    assert!(detect(&fs).unwrap().is_none());
    assert_eq!(fs.entries.load(Ordering::SeqCst), MAX_DIR_ENTRIES);
}

#[test]
fn candidate_directories_sort_by_path_component() {
    // As strings "/a-b/x" < "/a/z" ('-' < '/'); by component "a" < "a-b", so /a/z wins the tie.
    let vfs = InMemoryVirtualFileSystem::new()
        .with_file("a-b/x/etc/os-release", "x")
        .with_file("a/z/etc/os-release", "x");
    assert_eq!(detect(&vfs).unwrap().unwrap().root.as_str(), "/a/z");
}

fn zone_vfs(log: &str, extra: &[(&str, &str)]) -> InMemoryVirtualFileSystem {
    let mut vfs = InMemoryVirtualFileSystem::new()
        .with_file("uac.log", log.to_string())
        .with_file("[root]/etc/os-release", "ID=debian\n");
    for (name, body) in extra {
        vfs = vfs.with_file(*name, body.to_string());
    }
    vfs
}

fn offset(vfs: InMemoryVirtualFileSystem) -> Option<i32> {
    let layout = detect(&vfs).unwrap().unwrap();
    frnsc_linux::collector::utc_offset_seconds(&vfs, &layout)
}

#[test]
fn the_utc_offset_is_known_only_when_the_collection_says_utc() {
    let line = "2026-08-01 09:34:25 +0000 INF";
    assert_eq!(
        offset(zone_vfs(&format!("{line} Time zone: Etc/UTC\n"), &[])),
        Some(0)
    );
    assert_eq!(
        offset(zone_vfs(&format!("{line} Time zone: UTC\n"), &[])),
        Some(0)
    );
    assert_eq!(
        offset(zone_vfs(&format!("{line} Time zone: Europe/Madrid\n"), &[])),
        None
    );
    // A log with a zone that is not UTC wins over a date.txt that says UTC.
    assert_eq!(
        offset(zone_vfs(
            &format!("{line} Time zone: Europe/Madrid\n"),
            &[(
                "live_response/system/date.txt",
                "Sat Aug  1 09:38:47 UTC 2026\n"
            )]
        )),
        None
    );
    // No zone line: nothing is guessed from the log's own +0000, only from date.txt.
    assert_eq!(offset(zone_vfs(&format!("{line} INF x\n"), &[])), None);
    assert_eq!(
        offset(zone_vfs(
            &format!("{line} INF x\n"),
            &[(
                "live_response/system/date.txt",
                "Sat Aug  1 09:38:47 UTC 2026\n"
            )]
        )),
        Some(0)
    );
    assert_eq!(
        offset(zone_vfs(
            &format!("{line} INF x\n"),
            &[(
                "live_response/system/date.txt",
                "Sat Aug  1 11:38:47 CEST 2026\n"
            )]
        )),
        None
    );
}

#[test]
fn a_generic_root_has_no_known_offset() {
    let vfs = InMemoryVirtualFileSystem::new().with_file("etc/os-release", "ID=debian\n");
    assert_eq!(offset(vfs), None);
}

#[test]
fn ps_ef_and_efl_come_after_ps_and_before_the_exe_list() {
    let vfs = uac_vfs("")
        .with_file("live_response/process/ps_-ef.txt", "x\n")
        .with_file("live_response/process/ps_-efl.txt", "x\n")
        .with_file(
            "live_response/process/running_processes_full_paths.txt",
            "x\n",
        );
    let layout = detect(&vfs).unwrap().unwrap();
    assert_eq!(
        paths(&layout, Extra::Processes),
        [
            "/live_response/process/ps_-axo_pid_user_lstart_args.txt",
            "/live_response/process/ps.txt",
            "/live_response/process/ps_-ef.txt",
            "/live_response/process/ps_-efl.txt",
            "/live_response/process/running_processes_full_paths.txt",
        ]
    );
}

#[test]
fn a_date_txt_with_gmt_or_a_bare_offset_gives_no_utc_offset() {
    let line = "2026-08-01 09:34:25 +0000 INF x\n";
    for date in [
        "Sat Dec 12 09:38:47 GMT +0000 2026\n",
        "Sat Dec 12 09:38:47 +0000 2026\n",
    ] {
        assert_eq!(
            offset(zone_vfs(line, &[("live_response/system/date.txt", date)])),
            None,
            "{date}"
        );
    }
}
