//! Linux artifact parsers: utmp/wtmp/btmp/lastlog login records, journald, syslog and more.
//!
//! ## Status
//!
//! [`unix::utmp::UtmpParserFactory`] (`linux.utmp`), the text-log family —
//! [`log::syslog::SyslogParserFactory`] (`linux.syslog`), [`log::audit::AuditParserFactory`]
//! (`linux.audit`), [`shell::ShellHistoryParserFactory`] (`linux.shell_history`) and
//! [`packages::PackagesParserFactory`] (`linux.packages`) — and the config/state family —
//! [`unix::accounts::AccountsParserFactory`] (`linux.accounts`), [`unix::ssh::SshParserFactory`]
//! (`linux.ssh`), [`schedule::ScheduleParserFactory`] (`linux.schedule`),
//! [`units::UnitsParserFactory`] (`linux.units`),
//! [`identity::IdentityParserFactory`] (`linux.identity`), [`containers::ContainersParserFactory`]
//! (`linux.containers`, Docker `json-file`/containerd-CRI/Kubernetes symlinks) and, behind
//! `features = ["journal"]` (default on), [`journal::JournalParserFactory`] (`linux.journal`) —
//! are landed, resolved through the run's artifact catalog (no hardcoded paths) and returned by
//! [`standard_parsers`], to run on the Linux root. [`collector`]
//! (`linux.collector`) detects what kind of Linux collection a filesystem holds and where, and
//! [`bodyfile::BodyfileParserFactory`] (`linux.bodyfile`) streams its mactime bodyfile and
//! [`processes::ProcessesParserFactory`] (`linux.processes`) its ps process lists and
//! [`sockets::SocketsParserFactory`] (`linux.sockets`) its `ss`, `lsof` and `/proc/net` socket lists and
//! [`hashes::HashesParserFactory`] (`linux.hashes`) its executable and running-process hash lists;
//! these five are returned by [`collector_parsers`], not [`standard_parsers`]. A caller (atisbo) runs
//! [`collector_parsers`] on the collection-root filesystem and [`standard_parsers`] on
//! [`collector::Layout::chroot`] of it: the chroot view would re-detect a generic root and contradict
//! the first `linux.collector` record, and a pipeline running `standard_parsers` on a plain image
//! must not get a stray `linux.collector` record.

pub mod bodyfile;
pub mod collector;
pub mod containers;
pub mod hashes;
pub mod identity;
mod ini;
#[cfg(feature = "journal")]
pub mod journal;
pub mod log;
pub mod packages;
pub mod processes;
pub mod schedule;
pub mod shell;
pub mod sockets;
mod text;
pub mod units;
pub mod unix;

use std::sync::Arc;

use forensic_rs::prelude::ArtifactParserFactory;

/// The five collection-level parsers: `linux.collector`, `linux.bodyfile`, `linux.processes`,
/// `linux.sockets` and `linux.hashes`. They are **not** in [`standard_parsers`]: they read a
/// collection's own layout (UAC's `uac.log`, bodyfile, ps/ss/hash lists), so the caller runs them on
/// the filesystem of the collection root, while it runs [`standard_parsers`] on
/// [`collector::Layout::chroot`] of it. Registered with the standard ones, a pipeline on a plain Linux
/// image would emit a stray `linux.collector` record, and on the chrooted view `detect` would find a
/// generic root and contradict the first `linux.collector` record.
pub fn collector_parsers() -> Vec<Arc<dyn ArtifactParserFactory>> {
    vec![
        Arc::new(collector::CollectorParserFactory::new()),
        Arc::new(bodyfile::BodyfileParserFactory::new()),
        Arc::new(processes::ProcessesParserFactory::new()),
        Arc::new(sockets::SocketsParserFactory::new()),
        Arc::new(hashes::HashesParserFactory::new()),
    ]
}

/// Every `frnsc-linux` parser factory that reads the Linux tree through the artifact catalog, in the
/// order `frnsc-pipeline::catalog::Catalog::standard` should register them. The collection-level
/// parsers are in [`collector_parsers`], not here.
pub fn standard_parsers() -> Vec<Arc<dyn ArtifactParserFactory>> {
    #[allow(unused_mut)]
    let mut parsers: Vec<Arc<dyn ArtifactParserFactory>> = vec![
        Arc::new(unix::utmp::UtmpParserFactory::new()),
        Arc::new(unix::accounts::AccountsParserFactory::new()),
        Arc::new(unix::ssh::SshParserFactory::new()),
        Arc::new(log::syslog::SyslogParserFactory::new()),
        Arc::new(log::audit::AuditParserFactory::new()),
        Arc::new(shell::ShellHistoryParserFactory::new()),
        Arc::new(packages::PackagesParserFactory::new()),
        Arc::new(schedule::ScheduleParserFactory::new()),
        Arc::new(units::UnitsParserFactory::new()),
        Arc::new(identity::IdentityParserFactory::new()),
        Arc::new(containers::ContainersParserFactory::new()),
    ];
    #[cfg(feature = "journal")]
    parsers.push(Arc::new(journal::JournalParserFactory::new()));
    parsers
}
