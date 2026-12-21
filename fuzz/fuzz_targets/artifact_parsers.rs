//! `cargo +nightly fuzz run artifact_parsers`: hostile file contents through every
//! `frnsc_linux::standard_parsers()` and `collector_parsers()` factory, the way the pipeline runs them: an in-memory
//! filesystem, an artifact catalog, `open`, then the record stream drained to the end. This is
//! where whole-file logic gets fuzzed: syslog and packages logs (gzip rotations included), audit
//! event grouping, Docker `json-file` and CRI line reassembly, shell histories, accounts, SSH
//! keys, cron/at/anacron/timers, systemd units and SysV scripts, identity files, utmp/wtmp/lastlog
//! and journald.
//!
//! The first input byte picks which artifact the rest is written as (bits 0-5, see `SLOTS` then
//! `UAC_SLOTS`; for a UAC slot bit 6 states `Time zone: UTC` in `uac.log` and bit 7 prints UTC in
//! `date.txt` instead); for the slots with a companion file (Docker's log and `config.v2.json`), the body
//! is split at the first `\0\xff` into the main file and the companion. The `UAC_SLOTS` are the
//! text outputs of a UAC collection (bodyfile, ps, ss/lsof//proc/net, hash lists): they are not in
//! the artifact catalog, so the file is written into a synthetic UAC tree (`uac.log`, `[root]`)
//! that `frnsc_linux::collector::detect` recognises.
#![no_main]

use std::borrow::Cow;
use std::sync::{Arc, OnceLock};

use forensic_rs::prelude::testing::InMemoryVirtualFileSystem;
use forensic_rs::prelude::*;
use libfuzzer_sys::fuzz_target;

/// More records than any fuzz-sized file can produce: a stream still going past this never ends.
const MAX_CALLS: usize = 1_000_000;

/// `(definition, glob the catalog lists, file the input is written to, companion file)`.
const SLOTS: &[(&str, &str, &str, Option<&str>)] = &[
    ("LinuxAuthLogs", "/var/log/auth*", "var/log/auth.log", None),
    (
        "LinuxSysLogFiles",
        "/var/log/syslog",
        "var/log/syslog",
        None,
    ),
    (
        "LinuxAuditLogs",
        "/var/log/audit/audit.log",
        "var/log/audit/audit.log",
        None,
    ),
    ("LinuxWtmp", "/var/log/wtmp*", "var/log/wtmp", None),
    (
        "LinuxLastlogFile",
        "/var/log/lastlog",
        "var/log/lastlog",
        None,
    ),
    ("UnixUtmpFile", "/var/run/utmp", "var/run/utmp", None),
    (
        "GKEDockerContainerLogs",
        "/var/lib/docker/containers/*/*-json.log*",
        "var/lib/docker/containers/abc123/abc123-json.log",
        Some("var/lib/docker/containers/abc123/config.v2.json"),
    ),
    (
        "DockerContainerConfig",
        "/var/lib/docker/containers/*/config.v2.json",
        "var/lib/docker/containers/abc123/config.v2.json",
        Some("var/lib/docker/containers/abc123/hostconfig.json"),
    ),
    (
        "KubernetesKubeletPodLogs",
        "/var/log/pods/*/*/*.log",
        "var/log/pods/default_myapp-xyz_0123/myapp/0.log",
        None,
    ),
    (
        "BashShellHistoryFile",
        "/home/*/.bash_history",
        "home/alice/.bash_history",
        None,
    ),
    (
        "ZShellHistoryFile",
        "/home/*/.zsh_history",
        "home/alice/.zsh_history",
        None,
    ),
    (
        "FishShellHistoryFile",
        "/home/*/.local/share/fish/fish_history",
        "home/alice/.local/share/fish/fish_history",
        None,
    ),
    (
        "PythonHistoryFile",
        "/home/*/.python_history",
        "home/alice/.python_history",
        None,
    ),
    (
        "LessHistoryFile",
        "/home/*/.lesshst",
        "home/alice/.lesshst",
        None,
    ),
    ("UnixPasswdFile", "/etc/passwd", "etc/passwd", None),
    ("UnixShadowFile", "/etc/shadow", "etc/shadow", None),
    ("UnixGroupsFile", "/etc/group", "etc/group", None),
    (
        "UnixSudoersConfigurationFile",
        "/etc/sudoers",
        "etc/sudoers",
        None,
    ),
    (
        "SSHAuthorizedKeysFiles",
        "/home/*/.ssh/authorized_keys",
        "home/alice/.ssh/authorized_keys",
        None,
    ),
    (
        "SSHKnownHostsFiles",
        "/etc/ssh/known_hosts",
        "etc/ssh/known_hosts",
        None,
    ),
    (
        "DebianPackagesLogFiles",
        "/var/log/dpkg.log*",
        "var/log/dpkg.log",
        None,
    ),
    (
        "DebianPackagesStatus",
        "/var/lib/dpkg/status",
        "var/lib/dpkg/status",
        None,
    ),
    (
        "APTSources",
        "/etc/apt/sources.list",
        "etc/apt/sources.list",
        None,
    ),
    (
        "YumSources",
        "/etc/yum.repos.d/*.repo",
        "etc/yum.repos.d/base.repo",
        None,
    ),
    (
        "AptitudeLogFiles",
        "/var/log/aptitude",
        "var/log/aptitude",
        None,
    ),
    ("LinuxCronTabs", "/etc/crontab", "etc/crontab", None),
    ("LinuxAtJobs", "/var/spool/at/*", "var/spool/at/a0001", None),
    ("AnacronFiles", "/etc/anacrontab", "etc/anacrontab", None),
    (
        "LinuxSystemdTimers",
        "/etc/systemd/system/*.timer",
        "etc/systemd/system/x.timer",
        None,
    ),
    (
        "CronAtAllowDenyFiles",
        "/etc/cron.allow",
        "etc/cron.allow",
        None,
    ),
    (
        "LinuxSystemdServices",
        "/etc/systemd/system/*.service",
        "etc/systemd/system/x.service",
        None,
    ),
    ("LinuxLSBInit", "/etc/init.d/*", "etc/init.d/ssh", None),
    ("LinuxSysVInit", "/etc/rc.local", "etc/rc.local", None),
    ("LinuxXinetd", "/etc/xinetd.conf", "etc/xinetd.conf", None),
    (
        "LinuxSystemdOSRelease",
        "/etc/os-release",
        "etc/os-release",
        None,
    ),
    (
        "LinuxDistributionRelease",
        "/etc/redhat-release",
        "etc/redhat-release",
        None,
    ),
    ("LinuxHostnameFile", "/etc/hostname", "etc/hostname", None),
    ("LinuxTimezoneFile", "/etc/timezone", "etc/timezone", None),
    ("LinuxFstab", "/etc/fstab", "etc/fstab", None),
    ("LinuxLocalTime", "/etc/localtime", "etc/localtime", None),
    (
        "LinuxSystemdJournalLogs",
        "/var/log/journal/*/*.journal",
        "var/log/journal/0123/system.journal",
        None,
    ),
];

// The selector's low six bits pick the slot.
const _: () = assert!(SLOTS.len() + UAC_SLOTS.len() <= 64);

/// `(file of a UAC collection the input is written to, companion file)`; the companion lets the
/// join logic (ps files merged by pid, lsof joined to /proc/net) see a second file.
const UAC_SLOTS: &[(&str, Option<&str>)] = &[
    ("bodyfile/bodyfile.txt", None),
    (
        "live_response/process/ps_-axo_pid_user_lstart_args.txt",
        Some("live_response/process/ps_-ef.txt"),
    ),
    (
        "live_response/process/ps_-axo_pid_user_etime_args.txt",
        Some("live_response/process/running_processes_full_paths.txt"),
    ),
    ("live_response/process/ps_auxwww.txt", None),
    (
        "live_response/process/ps_-efl.txt",
        Some("live_response/process/ps.txt"),
    ),
    ("live_response/network/ss_-anp.txt", None),
    ("live_response/network/ss_-tanp.txt", None),
    ("live_response/network/ss_-uanp.txt", None),
    (
        "live_response/network/lsof_-nPli.txt",
        Some("live_response/network/proc_net_tcp.txt"),
    ),
    (
        "live_response/network/proc_net_tcp6.txt",
        Some("live_response/network/proc_net_udp.txt"),
    ),
    ("live_response/network/proc_net_udp6.txt", None),
    ("hash_executables/hash_executables.md5", None),
    ("hash_executables/hash_executables.sha1", None),
    ("live_response/process/hash_running_processes.md5", None),
    ("live_response/process/hash_running_processes.sha1", None),
];

fn catalog() -> Arc<dyn ArtifactCatalog> {
    static CATALOG: OnceLock<Arc<dyn ArtifactCatalog>> = OnceLock::new();
    CATALOG
        .get_or_init(|| {
            let defs = SLOTS
                .iter()
                .map(|(name, glob, _, _)| ArtifactDefinition {
                    name: Cow::Borrowed(name),
                    aliases: Cow::Borrowed(&[]),
                    doc: Cow::Borrowed(""),
                    sources: Cow::Owned(vec![SourceEntry {
                        source: ArtifactSource::File {
                            paths: Cow::Owned(vec![Text::Borrowed(glob)]),
                            separator: Separator::Slash,
                        },
                        supported_os: Cow::Borrowed(&[]),
                    }]),
                    supported_os: Cow::Borrowed(&[Os::Linux]),
                    urls: Cow::Borrowed(&[]),
                })
                .collect();
            Arc::new(SliceCatalog::new(defs).expect("the fuzz catalog is valid"))
        })
        .clone()
}

/// Counts and drops what a `Push` parser emits: nothing is kept, so memory is the parser's own.
struct Drain(usize);

impl ParserOutput for Drain {
    fn emit(&mut self, record: ForensicResult<ForensicData>) -> OutputFlow {
        drop(record);
        self.0 += 1;
        if self.0 > MAX_CALLS {
            panic!("the parser emitted more than {MAX_CALLS} records");
        }
        OutputFlow::Continue
    }
}

fuzz_target!(|data: &[u8]| {
    let Some((&selector, body)) = data.split_first() else {
        return;
    };
    // Bits 0-5 pick the slot; bit 6 makes `uac.log` state `Time zone: UTC` and bit 7 (when bit 6
    // is clear) writes `live_response/system/date.txt` printing UTC, so `linux.processes` reaches its
    // `lstart` -> timestamp branch; with neither the host's zone is unknown and no time is set.
    let pick = (selector & 0x3f) as usize % (SLOTS.len() + UAC_SLOTS.len());
    let (path, companion) = match SLOTS.get(pick) {
        Some((_, _, path, companion)) => (*path, *companion),
        None => UAC_SLOTS[pick - SLOTS.len()],
    };
    let mut vfs = InMemoryVirtualFileSystem::new();
    if pick >= SLOTS.len() {
        let mut log =
            b"2026-08-01 09:34:25 +0000 INF Unix-like Artifacts Collector 9.9.9\n".to_vec();
        if selector & 0x40 != 0 {
            log.extend_from_slice(b"2026-08-01 09:34:25 +0000 INF Time zone: UTC\n");
        } else if selector & 0x80 != 0 {
            vfs.add_file(
                "live_response/system/date.txt",
                b"Sat Aug  1 09:34:25 UTC 2026\n".to_vec(),
            );
        }
        vfs.add_file("uac.log", log);
        vfs.add_file("[root]/etc/os-release", b"ID=debian\n".to_vec());
    }
    match (companion, body.windows(2).position(|w| w == b"\0\xff")) {
        (Some(companion), Some(at)) => {
            vfs.add_file(path, body[..at].to_vec());
            vfs.add_file(companion, body[at + 2..].to_vec());
        }
        _ => vfs.add_file(path, body.to_vec()),
    }
    let sources = TriageSources::builder()
        .vfs(Arc::new(vfs))
        .acquisition(Acquisition::ImageRead)
        .catalog(catalog())
        .build();
    let triage = TriageContext::new("FUZZ-HOST", "default");
    let cancellation = CancellationToken::new();
    let ctx = ParseContext::new(&sources, &triage, &cancellation);

    for parser in frnsc_linux::standard_parsers()
        .into_iter()
        .chain(frnsc_linux::collector_parsers())
    {
        if !parser.can_parse(&ctx) {
            continue;
        }
        let Ok(run) = parser.open(&ctx) else {
            continue;
        };
        match run {
            ParserRun::Pull(stream) => {
                let mut calls = 0usize;
                for record in stream {
                    drop(record);
                    calls += 1;
                    if calls > MAX_CALLS {
                        panic!(
                            "{} streamed more than {MAX_CALLS} records",
                            parser.descriptor().id
                        );
                    }
                }
            }
            ParserRun::Push(drive) => {
                let _ = drive(&mut Drain(0));
            }
        }
    }
});
