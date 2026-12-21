# frnsc-linux

Linux artifact parsers: utmp/wtmp/btmp/lastlog login records, journald, syslog and more

Part of the [ForensicRS](https://github.com/ForensicRS) ecosystem, built on
[`forensic-rs`](https://github.com/ForensicRS/forensic-rs).

## Collections from other collectors

`collector::detect(&dyn FileSystem)` finds a Linux collection in a folder, zip or chrooted view: the
root (`/`, a folder one to three levels down, or UAC's `[root]`), the collector (UAC or a plain
tree) and the collector's text outputs (bodyfile, process lists, socket lists, hash lists) that the
`Layout` names for the parsers that read them. It reads at most 2,000 directory entries and never
follows a symbolic link. `Layout::chroot` gives the filesystem the catalog parsers expect. The
`linux.collector` parser emits the layout as one record (for UAC, with the version, command line,
host, time zone and start time from `uac.log`). `linux.bodyfile` streams the collection's mactime
bodyfile (one record per file with `file.mtime`/`file.ctime` and the other times, none invented for a `0`, `-1` or empty one). `linux.processes` reads the collection's `ps` lists (header-driven: `lstart`, `etime`,
`aux`, `-ef` shapes) with pid, parent, user and command line; `process.start` only when the collection says the
host was UTC (else the raw text, no time), `process.uptime` for `etime`, and `process.executable` from
`running_processes_full_paths.txt` by pid. `linux.sockets` reads the collection's `ss`, `lsof -nPli` and `/proc/net` dumps (IPv4/IPv6, scope ids, one record per pid holding a socket, deduplicated; `ss` first, the others only when it gave nothing), with `source.*`, `destination.*`, `network.*`, `process.*` and `user.*` fields and no time. `linux.hashes` reads the `md5sum`/`sha1sum` lists of executables and running processes (`<hex>  <path>` or `<hex> *<path>`; the algorithm comes from the digest length; one record per line with `file.path`, `file.hash.md5`/`sha1`/`sha256` and `linux.hashes.source`, no time, no merge across lists).

These five parsers are returned by `collector_parsers()`, not by `standard_parsers()`: run `collector_parsers()` on the collection-root filesystem and `standard_parsers()` on `Layout::chroot(fs)`. On the chrooted view `detect` would find a generic root and contradict the first `linux.collector` record, and a pipeline that registers `standard_parsers()` on a plain Linux image must not get a stray `linux.collector` record.

## Development

This crate is meant to be developed inside the ForensicRS workspace
(`forensic-bootstrap`), which builds it against your local `forensic-rs` checkout:

```sh
cargo test -p frnsc-linux
../forensic-testenv/tools/fetch.py --crate frnsc-linux   # real-world samples for the integration tests
```

### Fuzzing

`fuzz/` holds cargo-fuzz targets, one per family of evidence parsers. Every input is hostile: a
crash, a timeout or an out-of-memory report from libFuzzer is a finding, and each fix keeps a
regression unit test built from a minimal synthetic input.

| Target | Entry point |
|---|---|
| `journal_file` | `journal::JournalFile::parse` + `read_all` (indexed walk and recovery scan, every field resolved and decompressed), then `JournalEventLogReader::query` streamed to the end |
| `journal_decompress` | `journal::compress::decompress`, every codec (`xz`, `lz4`, `zstd`); output must stay under the cap |
| `utmp_records` | `unix::utmp::scan_records`, `scan_lastlog_records`, `parse_record` (both layouts), `parse_lastlog_record` |
| `text_lines` | `log::text::scan_lines`, then each line through `log::syslog::parse_line` (+ `YearTracker`) and `log::audit::parse_line` |
| `gzip_text` | `log::text::read_text_file`; asserts the result never passes `MAX_DECOMPRESSED_BYTES` (512 MiB) |
| `artifact_parsers` | every `standard_parsers()` and `collector_parsers()` factory over an in-memory filesystem: the first byte picks the artifact (`SLOTS`, then `UAC_SLOTS`), the rest is the file. Covers audit event grouping, Docker/CRI line reassembly, shell histories, accounts, SSH, schedules, units, identity, packages, utmp, journal, and the UAC text outputs (`linux.bodyfile`, `linux.processes`, `linux.sockets`, `linux.hashes`, written into a synthetic UAC tree) |
| `collector_detect` | `collector::detect`, `utc_offset_seconds`, `Layout::chroot` and the `linux.collector` parser over a hostile tree (a list of paths) with a hostile `uac.log` |

Two budgets keep `journal` bounded, never bypass them: `compress::MAX_DECOMPRESSED_SIZE` per field
and the per-read `resolution_budget` in `journal/reader.rs` (a `DATA` object can be referenced by
any number of items). Seeds are synthetic only: forensic-testenv's generators (`journal.sh`,
`utmp.py`, `textlogs/`; journals shrunk by dropping the hash tables, which the reader does not
use) and hand-written lines. Never seed from a host's own logs or case evidence: crash inputs
carry the seed's bytes.

```sh
cargo +nightly fuzz run journal_file fuzz/corpus/journal_file -- -max_total_time=600 -timeout=10 \
  -malloc_limit_mb=2048 -rss_limit_mb=2048 -max_len=16384
cargo +nightly fuzz run gzip_text fuzz/corpus/gzip_text -- -max_total_time=600 -timeout=10 \
  -malloc_limit_mb=2048 -rss_limit_mb=2048
```

## Coverage and limitations

- `unix::utmp` — byte-level `utmp`/`wtmp`/`btmp` fixed-size record layout (both the 384-byte
  32-bit-compatible and the 400-byte genuine-64-bit on-disk layouts). Not yet wired into an
  `ArtifactParserFactory`: that needs an additive upstream `forensic-rs` change (a new
  `LinuxArtifacts::Utmp` variant and several `dictionary` ECS constants) that has not landed.
  See the workspace `FINDINGS.md` for the tracking issue. `lastlog`'s simpler fixed-size record
  is not covered yet.
- Everything else in the design (`journal`, `log`, `containers`, `shell`, `schedule`, `units`,
  `packages`, `identity`) is not started. See `docs/artifact-catalog-roadmap.md` and the linked
  design document for the phased plan.
