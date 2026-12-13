# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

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

- `linux.units` no longer reports an `IsADirectory` error for each `/etc/rcN.d`: the KB's
  `LinuxSysVInit` lists `/etc/rc*.d` beside `/etc/rc*.d/*`, and a target that is a directory is
  now skipped (its scripts are read as their own targets).
