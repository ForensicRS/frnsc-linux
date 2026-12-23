# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Fuzzing for the collector layer: the `artifact_parsers` target gains slots for the bodyfile, ps, ss/lsof//proc/net and hash-list parsers (with companion files for the join logic), and a new `collector_detect` target drives `collector::detect` and the `linux.collector` parser over hostile trees and `uac.log` bodies. `tests/uac_sample.rs` runs the five collector parsers over a real UAC collection when `FRNSC_LINUX_UAC_SAMPLE` names one (counts and peak memory only; skipped when unset).
- New public builder hooks on the collector parsers' factories for bounding a run: `with_max_records` (bodyfile, processes, sockets, hashes), `with_max_line` (hashes), `with_max_pids` (processes), `with_max_holders` and `with_max_keys` (sockets).
- `frnsc_linux::collector_parsers()` returns `linux.collector`, `linux.bodyfile`, `linux.processes`, `linux.sockets` and `linux.hashes`; they are no longer part of `standard_parsers()` (a pipeline on a plain image would get a stray `linux.collector` record, and the chrooted view re-detects a generic root). Run `collector_parsers()` on the collection-root filesystem and `standard_parsers()` on `Layout::chroot(fs)`.
- `linux.sockets` accepts an lsof NODE word only from the protocols lsof prints for internet files (`TCP`, `UDP`, `UDPLITE`, `SCTP`, `DCCP`, `RAW`, `ICMP`, `ICMPV6`, `IGMP`); any other word is not an internet socket and the row is skipped, so a hostile NODE word never reaches the duplicate set.
- `linux.bodyfile` strips a trailing `\r` (a CRLF bodyfile keeps its birth time and its blank lines are skipped). `collector::Layout`, `processes::PsUser`, `LocalTime` and `ExeLink` are `#[non_exhaustive]`.
- The join maps of `linux.processes` and `linux.sockets` are bounded in bytes as well as entries: a 64 MiB budget (`processes::MAX_JOIN_BYTES`, `sockets::MAX_JOIN_BYTES`; `with_max_join_bytes` lowers it) on the pid map's strings (and each `Join`, about 150-180 bytes) and on the lsof holders map, with the losses counted in the existing "not joined" error; `processes::MAX_PIDS` is now 262,144. An lsof USER word over 256 bytes is flagged (`user` in `linux.sockets.bad_fields`) instead of kept; an `ss` process name holding a quote is flagged `program_quote` (a name over 4096 bytes stays `program`).
- `linux.hashes` reads the hash lists of a collection (UAC's `hash_executables/hash_executables.{md5,sha1}` and `live_response/process/hash_running_processes.{md5,sha1}`): `md5sum`-style lines (`<hex>  <path>`, `<hex> *<path>`, GNU-escaped names), the algorithm taken from the digest length (32/40/64 hex digits; any other length, a non-hex digit, no separator, an empty path or `-` is an error line and the file goes on), hex lowercased. One record per line with `file.path`, `file.hash.md5`/`file.hash.sha1`/`file.hash.sha256` (the names `linux.bodyfile` uses) and `linux.hashes.source` (the list's file name, which tells the executables list from the running-process one), `linux.hashes.line_number`; no time and no merge of the MD5 and SHA-1 lists, so nothing is held across lines. Lines are cut at 16 MiB (`linux.hashes.truncated`; a cut inside the digest is an error), files are read to 512 MiB, and after 10,000,000 records the rest is counted in one error. `hashes::parse_hash_line` is the line parser.
- `linux.sockets` reads the socket lists of a collection (UAC's `live_response/network/`): `ss` (`ss_-anp.txt`, `ss_-tanp.txt`, `ss_-uanp.txt`; IPv6, `*`, `%scope` ids and a `users:((...))` list, one record per pid; the transport of a Netid-less file comes from its flags), `lsof -nPli` and the `/proc/net/{tcp,tcp6,udp,udp6}` hex dumps. Records carry `network.transport`, `network.state`, `source.ip`/`source.port`, `destination.ip`/`destination.port` (absent for a listener), `process.pid`, `process.name`, `user.name` or `user.id`, `linux.sockets.inode`, `linux.sockets.source` and `linux.sockets.line_number`; they have no time. `ss` is authoritative; `lsof` and `/proc/net` are read only when it gave nothing, and `lsof` then gives the `/proc/net` rows their pid, name and user by inode (`linux.sockets.joined`). A socket seen twice is emitted once (a set of at most 500,000; past it records are flagged `linux.sockets.undeduped`). Lines are cut at 16 MiB (`linux.sockets.truncated`), a line gives at most 10,000 records (`linux.sockets.users_cut`), files are read to 512 MiB, and after 10,000,000 records the rest is counted in one error. Two sockets with every address in common (reuseport) stay two records (the inode is part of the duplicate key); an inode keeps at most 64 lsof holders; an address that is an IPv4-mapped IPv6 one sets `linux.sockets.v4_mapped`; `/proc/net` hex is strict; the common imitation of the end of an `ss` tuple by a process name is handled (the real closing tuple gives the pid and the quote is flagged; a crafted name can still add a row). `sockets::parse_ss_line`, `parse_ss_rows`, `parse_lsof_line` and `parse_proc_net_line` are the line parsers.
- `linux.processes` reads the ps lists of a collection (UAC's `live_response/process/`) with the header on
  their first line deciding the columns (`PID USER STARTED COMMAND`, `PID USER ELAPSED COMMAND`, `ps aux`,
  `ps -ef`/`-efl`, plain `ps`; UAC's `ps_-ef.txt` and `ps_-efl.txt` give `process.parent.pid` to the other files' rows): `process.pid`, `process.parent.pid`, `user.name` (`user.id` for a numeric
  user), `process.command_line` (a command in brackets sets `linux.processes.bracketed`, never a kernel-thread claim; spaces, tabs and UTF-8 kept; invalid bytes set
  `linux.processes.command_lossy`) and `linux.processes.source`. `process.start` and the record's time are set
  only for an `lstart` column and a host the collection states to be UTC (`Time zone:` of `uac.log`, else the word `UTC` in
  `date.txt`; a bare `+0000` is not enough), otherwise the text is `linux.processes.start_raw` and there is no time; `etime` is
  `process.uptime` in seconds. The first ps file is primary; the others and `running_processes_full_paths.txt` only
  add missing fields by pid (`linux.processes.joined`; `process.executable`, `linux.processes.exe_deleted`)
  through a map of at most 1,000,000 pids. Lines are cut at 16 MiB (`linux.processes.truncated`), files read to
  512 MiB, and after 10,000,000 lines the rest is counted in one error. `processes::parse_ps_line` and
  `parse_exe_line` are the line parsers; `collector::utc_offset_seconds` gives the host's UTC offset when known.
- `linux.bodyfile` streams the mactime bodyfile of a collection (UAC's `bodyfile/bodyfile.txt`, found through
  `collector::detect`) as one record per file: `file.path`, `file.inode`, `file.mode`, `file.uid`,
  `file.gid`, `file.size`, the four times (`file.accessed`, `file.mtime`, `file.ctime`, `file.created`), `file.hash.md5` and `linux.bodyfile.line_number`. The name
  is split from both ends so a `|` in it is kept; a `name -> target` suffix also sets
  `linux.bodyfile.link_target`. Times `0`, `-1` and empty are unknown and the record's time is its
  mtime, else ctime, else none. `bodyfile::parse_line` is the line parser. A line is cut at 16 MiB
  (the record gets `linux.bodyfile.truncated`), the file is read to 512 MiB, and after 10,000,000
  records the rest is counted in one trailing error. A column that does not parse is left out and
  named in `linux.bodyfile.bad_fields`.
- `collector::detect` finds a Linux collection in a filesystem (a folder, zip or chrooted view): a
  UAC collection (`uac.log` beside `[root]`) or a generic Linux root (`etc/os-release`, or
  `etc/passwd` and `var`), at the root or up to three levels down, reading at most 2,000
  directory entries and never following a symbolic link. The `Layout` it returns names the Linux
  root, the collector and the UAC text outputs that exist (bodyfile, process, socket and hash
  lists); `Layout::chroot` roots a filesystem at the Linux root.
- `linux.collector` emits that layout as one record per host, and for UAC the collector version,
  command line, host name, time zone and architecture from the first 4,000 lines of `uac.log`;
  the record's time is the first log line's, and absent when that line has none. A `uac.log` line
  cut at the size caps sets `linux.collector.truncated` and lists the cut fields in
  `linux.collector.truncated_keys`.
- `linux.units` reports a systemd unit linked to `/dev/null` as masked (one record,
  `linux.units.systemd.masked = true`), instead of an error that the file was not found: masking
  is how a service is silenced. Every unit file that is a symlink carries its stored target in
  `linux.units.link_target`; a link to a file the evidence does not hold is an error naming the
  target. Needs forensic-rs `FileSystem::read_link`.
- `linux.syslog` reads the RFC 3339 layout rsyslog writes by default on current distributions
  (`2026-01-02T03:04:05.123456+00:00 host prog[pid]: msg`), as `linux.syslog.format = rfc3339`.
- Rotated logs compressed with gzip (`auth.log.2.gz`, `dpkg.log.3.gz`) are read by `linux.syslog`
  and `linux.packages`, with `*.compression = gzip` on each record. Output is capped at 512 MiB
  per file; a corrupt or cut stream keeps the lines decoded so far and adds an error. On by
  default through the `gzip` feature; without it a gzip file is one `unsupported` error.

### Fixed

- `linux.shell_history` read nothing on a Linux or macOS source when the definition also lists Windows (for WSL), as the real `BashShellHistoryFile`, `BourneShellHistoryFile`, `ZShellHistoryFile` and `ShellHistoryFile` do: `forensic-rs` expands such a definition for Windows by default, and no error said so. Each definition is now searched for Linux, macOS and Windows.

- `linux.journal` (and `JournalFile::read_all`) no longer lets a hostile journal resolve to far
  more memory than the file holds. Every item of an entry can point at the same large `DATA`
  object, and every listing of an entry array at the same entry, so a 4 MiB file could ask for
  half a terabyte of field values (R6). What one read resolves is now budgeted (64 times the file
  size, at least twice the per-field decompression cap); running out is a `LimitExceeded` error
  at the entry where reading stopped. An entry listed more than once in the entry arrays is read
  once, and the repeats are one error.
- `linux.journal` no longer panics (or, without overflow checks, scans from a wrapped offset) on
  a header whose `header_size` is close to `u64::MAX`: the recovery scan's bound check
  overflowed. Found by fuzzing.
- A gzip-compressed log that decompresses past the 512 MiB cap no longer reserves 1 GiB on the
  way: the decompression buffer grows in bounded steps and stops at the cap.
- `linux.containers` no longer panics (with overflow checks on) on a Docker or CRI timestamp with a
  byte below `'0'` where a digit belongs: the digit was converted before it was checked. Found by
  fuzzing.
- `linux.units` no longer reports an `IsADirectory` error for each `/etc/rcN.d`: the KB's
  `LinuxSysVInit` lists `/etc/rc*.d` beside `/etc/rc*.d/*`, and a target that is a directory is
  now skipped (its scripts are read as their own targets).
