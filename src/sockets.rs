//! The socket lists a collector writes next to the Linux root (UAC's `live_response/network/`),
//! parsed by [`SocketsParserFactory`] (`linux.sockets`).
//!
//! # Formats
//!
//! * `ss` (`ss_-anp.txt`, `ss_-tanp.txt`, `ss_-uanp.txt`): `[Netid] State Recv-Q Send-Q Local:Port
//!   Peer:Port [Process]`. The Netid column is there only when `ss` lists several families; without
//!   it the transport comes from the flags in the file name (`t` is tcp, `u` is udp, both or neither is
//!   unknown). Addresses are `192.0.2.1:22`, `[2001:db8::1]:22`, `[::ffff:192.0.2.1]:22`, `*:80`,
//!   `192.0.2.53%lo:53` (scope id) and `[fe80::1]%eth0:546`. A peer of `*`, `*:*`, `0.0.0.0:*` or
//!   `[::]:*` means no remote. The process column is `users:(("name",pid=1,fd=2),("name",pid=3,fd=2))`:
//!   one record per pid. Unix, netlink, packet and vsock rows are not internet sockets and are skipped
//!   without an error and without a count (nothing in the output says how many), as
//!   are the header and the `bpf filter` continuation lines.
//! * `lsof -nPli`: `COMMAND PID USER FD TYPE DEVICE SIZE/OFF NODE NAME [(STATE)]`. `-l` makes USER a
//!   number (`user.id`); a name is `user.name`. DEVICE is the socket inode. `lsof` cuts COMMAND to nine
//!   characters, so `process.name` from this file can be short.
//! * `/proc/net/{tcp,tcp6,udp,udp6}`: little-endian hex words (an IPv4 address is one word, an IPv6 address
//!   four), a big-endian hex port, a hex state (`0A` LISTEN, `01` ESTABLISHED, `07` closed or, for UDP,
//!   unconnected), decimal uid and inode (0 is no inode). The word layout assumes the capture host was
//!   little-endian (as x86 and arm64 Linux are); a dump from a big-endian host would show wrong addresses.
//!
//! States are normalised to `ESTABLISHED`, `LISTEN`, `UNCONN`, `SYN_SENT`, `SYN_RECV`, `FIN_WAIT1`,
//! `FIN_WAIT2`, `TIME_WAIT`, `CLOSE`, `CLOSE_WAIT`, `LAST_ACK`, `CLOSING`, `NEW_SYN_RECV`; a socket
//! `lsof` prints without a state (UDP) has none. A v4-mapped IPv6 address is kept as printed and the record has `linux.sockets.v4_mapped` so a reader can unmap it.
//!
//! # Which file is read
//!
//! The `ss` files are authoritative. `lsof` and the `/proc/net` dumps are read only when the `ss` files
//! produced no record; then the `/proc/net` rows are the base and `lsof` gives their `process.pid`,
//! `process.name` (and a missing user) by socket inode (`linux.sockets.joined` names each field taken from
//! `lsof`; one record per pid that holds the socket). If the `/proc/net` dumps give nothing either, the
//! `lsof` rows are the base. The files of a collection are captured one after another, so a join across
//! them can attach a process that no longer owned the socket. An inode keeps at most [`MAX_HOLDERS_PER_INODE`]
//! holders; the rest are counted in one error. The lsof files are read once for the join (their problems are
//! reported then) and, only if the `/proc/net` dumps gave nothing, once more as the base (not reported again). A socket seen twice (the same protocol,
//! addresses and pid, in the same or another file) is emitted once, through a set of at most [`MAX_KEYS`]
//! keys; past it a record is still emitted and flagged `linux.sockets.undeduped`, and one error counts them.
//!
//! A port the file prints as a service name (`ss` without `-n`) is not a number: that line is an error.
//!
//! These records have no time and none is invented.
//!
//! # Bounds
//!
//! Files are streamed: at most [`MAX_FILE_BYTES`] are read, a line is kept to [`MAX_LINE_BYTES`] (a longer
//! one is cut and its records have `linux.sockets.truncated`), a line gives at most
//! [`MAX_USERS_PER_LINE`] records (`linux.sockets.users_cut`), a process name over 4096 bytes is dropped
//! and named in `linux.sockets.bad_fields` (`program`; a name holding a quote is kept and flagged
//! `program_quote`; an lsof USER word over 256 bytes is dropped and flagged `user`), and after [`MAX_RECORDS`] records (or lines) in a file the rest
//! is only counted, in one trailing error. The lsof-by-inode map holds at most [`MAX_KEYS`] entries and about
//! [`MAX_JOIN_BYTES`] bytes (an estimate of its entries and strings; the hash table's own overhead is not
//! charged, so its peak can reach about twice that).

use std::collections::{HashMap, HashSet};
use std::io::Read;
use std::net::IpAddr;

use forensic_rs::prelude::*;

use crate::collector::{detect, Extra};
use crate::processes::{drive, parse_u32, Item, Limits};

/// Registration id of [`SocketsParserFactory`].
pub const PARSER_ID: &str = "linux.sockets";

/// Most bytes read from one file.
pub const MAX_FILE_BYTES: u64 = crate::log::text::MAX_DECOMPRESSED_BYTES;
/// Longest line kept; the rest of a longer line is dropped and the records flagged.
pub const MAX_LINE_BYTES: usize = 16 * 1024 * 1024;
/// Most records (or lines) taken from one file.
pub const MAX_RECORDS: u64 = 10_000_000;
/// Most sockets the duplicate set, and most inodes the lsof join map, hold.
pub const MAX_KEYS: usize = 500_000;
/// Most records one `ss` line gives (one per pid in its `users:` list).
pub const MAX_USERS_PER_LINE: usize = 10_000;
/// Most pids one socket inode keeps in the lsof join; a record is made for each.
pub const MAX_HOLDERS_PER_INODE: usize = 64;
/// Longest process name kept.
const MAX_NAME: usize = 4096;
/// Longest lsof USER word kept (the same cap `linux.processes` puts on a word).
const MAX_USER: usize = 256;
/// Most bytes the lsof holders map may hold (entries and their strings); past it a holder is counted
/// in the "not joined" error.
pub const MAX_JOIN_BYTES: usize = 64 * 1024 * 1024;
/// Longest scope id kept.
const MAX_SCOPE: usize = 64;

/// Why a line is not usable.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SocketError {
    /// The line has fewer words than the format needs.
    TooFewColumns { found: usize, need: usize },
    /// The state word is not one the format has.
    BadState,
    /// An address or port is not valid; names which one.
    BadEndpoint(&'static str),
    /// The pid is not a number.
    BadPid,
    /// A hex word of a `/proc/net` row is malformed.
    BadHex,
    /// The first word is neither an ss state nor a known Netid.
    UnknownNetid,
    /// A unix, netlink, packet or vsock socket: no address to report.
    NotInternet,
    /// Not a row of `lsof` output (its header, or no node column).
    NotLsofLine,
    /// Not a row of a `/proc/net` dump.
    NotProcNetLine,
    /// The line was cut at the line cap and what was left is not a whole row.
    LineTooLong { kept: usize },
}

impl std::fmt::Display for SocketError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SocketError::TooFewColumns { found, need } => {
                write!(f, "{found} word(s) where the format needs {need}")
            }
            SocketError::BadState => write!(f, "the state is not one the format has"),
            SocketError::BadEndpoint(which) => write!(f, "the {which} is not valid"),
            SocketError::BadPid => write!(f, "the pid is not a number"),
            SocketError::BadHex => write!(f, "a hex field is malformed"),
            SocketError::UnknownNetid => write!(f, "the first word is neither a state nor a netid"),
            SocketError::NotInternet => write!(f, "not an internet socket"),
            SocketError::NotLsofLine => write!(f, "not an lsof row"),
            SocketError::NotProcNetLine => write!(f, "not a /proc/net row"),
            SocketError::LineTooLong { kept } => write!(
                f,
                "the line is longer than the {kept}-byte cap and what was kept is not a whole row"
            ),
        }
    }
}

impl std::error::Error for SocketError {}

/// One end of a socket. `ip` is `None` for `*` (any address, or no remote), `port` is `None` for `*`.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default)]
pub struct Endpoint {
    pub ip: Option<IpAddr>,
    pub port: Option<u16>,
    /// The scope id (`%lo`, `%eth0`) of the address, when it has one.
    pub scope: Option<String>,
}

/// One socket (one holder of it, when the source names several).
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SocketRow {
    /// `tcp`, `udp`, `raw`, ...; empty when the source does not say.
    pub proto: String,
    pub state: Option<String>,
    pub local: Endpoint,
    /// Empty (no ip, no port) for a listener or an unconnected socket.
    pub remote: Endpoint,
    pub pid: Option<u32>,
    pub program: Option<String>,
    /// A user name (never a number).
    pub user: Option<String>,
    pub uid: Option<u32>,
    pub inode: Option<u64>,
    /// Columns that held something that is not a value of their type.
    pub bad_fields: Vec<&'static str>,
}

/// What one `ss` line gives.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SsLine {
    /// One row per pid of the `users:` list (one row when it has none).
    pub rows: Vec<SocketRow>,
    /// The `users:` list had more than [`MAX_USERS_PER_LINE`] pids; the rest is not in `rows`.
    pub users_cut: bool,
}

fn next_word<'a>(rest: &mut &'a str) -> Option<&'a str> {
    let text = rest.trim_start_matches(|c: char| c.is_ascii_whitespace());
    if text.is_empty() {
        *rest = text;
        return None;
    }
    let end = text
        .find(|c: char| c.is_ascii_whitespace())
        .unwrap_or(text.len());
    let (word, after) = text.split_at(end);
    *rest = after;
    Some(word)
}

fn parse_decimal_u64(word: &str) -> Option<u64> {
    if word.is_empty() || word.len() > 20 || !word.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    word.parse().ok()
}

fn parse_port(word: &str) -> Option<u16> {
    if word.is_empty() || word.len() > 5 || !word.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    word.parse().ok()
}

/// A listener or an unconnected socket has no remote: `*`, `*:*`, `0.0.0.0:*`, `[::]:*`, `0.0.0.0:0`.
fn none_if_empty(end: Endpoint) -> Endpoint {
    let any_ip = end.ip.is_none_or(|ip| ip.is_unspecified());
    if any_ip && matches!(end.port, None | Some(0)) {
        Endpoint::default()
    } else {
        end
    }
}

/// `ADDR:PORT` as `ss` and `lsof -nP` print it.
fn parse_endpoint(text: &str) -> Result<Endpoint, SocketError> {
    if text == "*" {
        return Ok(Endpoint::default());
    }
    let bad = SocketError::BadEndpoint("address");
    let (host, port) = text.rsplit_once(':').ok_or(bad.clone())?;
    let port = match port {
        "*" => None,
        p => Some(parse_port(p).ok_or(SocketError::BadEndpoint("port"))?),
    };
    let (inner, tail) = match host.strip_prefix('[') {
        Some(rest) => {
            let close = rest.find(']').ok_or(bad.clone())?;
            (
                rest.get(..close).ok_or(bad.clone())?,
                rest.get(close + 1..).unwrap_or(""),
            )
        }
        None => (host, ""),
    };
    let (addr, mut scope) = match inner.split_once('%') {
        Some((a, s)) => (a, Some(s)),
        None => (inner, None),
    };
    if !tail.is_empty() {
        scope = Some(tail.strip_prefix('%').ok_or(bad.clone())?);
    }
    if let Some(s) = scope {
        if s.is_empty() || s.len() > MAX_SCOPE || s.bytes().any(|b| b.is_ascii_whitespace()) {
            return Err(SocketError::BadEndpoint("scope id"));
        }
    }
    let ip = if addr == "*" {
        None
    } else {
        Some(addr.parse::<IpAddr>().map_err(|_| bad)?)
    };
    Ok(Endpoint {
        ip,
        port,
        scope: scope.map(str::to_string),
    })
}

const SS_STATES: [&str; 12] = [
    "ESTAB",
    "SYN-SENT",
    "SYN-RECV",
    "FIN-WAIT-1",
    "FIN-WAIT-2",
    "TIME-WAIT",
    "UNCONN",
    "CLOSE-WAIT",
    "LAST-ACK",
    "LISTEN",
    "CLOSING",
    "CLOSE",
];

fn ss_state(word: &str) -> Option<String> {
    if !SS_STATES.contains(&word) {
        return None;
    }
    Some(match word {
        "ESTAB" => "ESTABLISHED".to_string(),
        "FIN-WAIT-1" => "FIN_WAIT1".to_string(),
        "FIN-WAIT-2" => "FIN_WAIT2".to_string(),
        other => other.replace('-', "_"),
    })
}

const INET_NETIDS: [&str; 11] = [
    "tcp", "udp", "raw", "icmp", "icmp6", "mptcp", "sctp", "dccp", "udplite", "tcp6", "udp6",
];

fn normal_proto(word: &str) -> String {
    match word {
        "tcp6" => "tcp".to_string(),
        "udp6" => "udp".to_string(),
        other => other.to_ascii_lowercase(),
    }
}

/// The `users:((...),...)` list, from just after `users:(`.
struct Users {
    /// `(pid, name, suspect)`: `suspect` names the `bad_fields` entry of a name that is over
    /// [`MAX_NAME`] (`program`, not kept) or holds a quote (`program_quote`, kept).
    list: Vec<(u32, Option<String>, Option<&'static str>)>,
    cut: bool,
    bad: bool,
    rest: String,
}

/// One `("name",pid=N,fd=M)` tuple at the start of `s`: the name, the pid and what follows the closing
/// parenthesis. A name may hold `",pid=`, so a split is accepted only when what follows is the next tuple
/// or the end of the list; the first split that is accepted wins (at most 16 are tried).
fn parse_tuple(s: &str) -> Option<(&str, u32, &str)> {
    let after = s.strip_prefix("(\"")?;
    for (end, _) in after.match_indices("\",pid=").take(16) {
        let name = after.get(..end)?;
        let r = after.get(end + 6..)?;
        let digits = r.bytes().take_while(u8::is_ascii_digit).count();
        let Some(pid) = r.get(..digits).and_then(parse_u32) else {
            continue;
        };
        let mut r = r.get(digits..).unwrap_or("");
        if let Some(fd) = r.strip_prefix(",fd=") {
            let n = fd.bytes().take_while(u8::is_ascii_digit).count();
            r = fd.get(n..).unwrap_or("");
        }
        let Some(r) = r.strip_prefix(')') else {
            continue;
        };
        if r.is_empty() || r.starts_with(",(\"") || r.starts_with(')') {
            return Some((name, pid, r));
        }
    }
    None
}

fn parse_users(mut s: &str) -> Users {
    let mut out = Users {
        list: Vec::new(),
        cut: false,
        bad: false,
        rest: String::new(),
    };
    loop {
        s = s.trim_start_matches(' ');
        if let Some(after) = s.strip_prefix(')') {
            s = after;
            break;
        }
        let Some((name, pid, r)) = parse_tuple(s) else {
            out.bad = true;
            break;
        };
        if out.list.len() >= MAX_USERS_PER_LINE {
            out.cut = true;
            break;
        }
        // A quote in a name is how a hostile process imitates the end of a tuple: kept, but flagged.
        let too_long = name.len() > MAX_NAME;
        let suspect = if too_long {
            Some("program")
        } else if name.contains('"') {
            Some("program_quote")
        } else {
            None
        };
        out.list
            .push((pid, (!too_long).then(|| name.to_string()), suspect));
        match r.strip_prefix(',') {
            Some(more) => s = more,
            None => {
                s = r;
                continue;
            }
        }
    }
    out.rest = s.chars().take(256).collect();
    out
}

fn token_u64(text: &str, key: &str) -> Option<u64> {
    text.split_ascii_whitespace()
        .find_map(|w| w.strip_prefix(key))
        .and_then(parse_decimal_u64)
}

/// Parses one `ss` row into one [`SocketRow`] per pid. `default_proto` names the transport when the
/// file has no Netid column (`""` when unknown).
pub fn parse_ss_rows(line: &str, default_proto: &str) -> Result<SsLine, SocketError> {
    let mut rest = line;
    let first = next_word(&mut rest).ok_or(SocketError::TooFewColumns { found: 0, need: 6 })?;
    let (proto, state) = if let Some(state) = ss_state(first) {
        (default_proto.to_string(), state)
    } else if INET_NETIDS.contains(&first) {
        let word = next_word(&mut rest).ok_or(SocketError::TooFewColumns { found: 1, need: 6 })?;
        (
            normal_proto(first),
            ss_state(word).ok_or(SocketError::BadState)?,
        )
    } else if first.starts_with("u_")
        || first.starts_with("p_")
        || first.starts_with("v_")
        || matches!(first, "nl" | "xdp" | "vsock")
    {
        return Err(SocketError::NotInternet);
    } else {
        return Err(SocketError::UnknownNetid);
    };
    let mut words = [""; 4];
    for (found, slot) in words.iter_mut().enumerate() {
        *slot = next_word(&mut rest).ok_or(SocketError::TooFewColumns { found, need: 6 })?;
    }
    let [_recv_q, _send_q, local, peer] = words;
    let local = parse_endpoint(local).map_err(|e| match e {
        SocketError::BadEndpoint(w) => SocketError::BadEndpoint(if w == "port" {
            "local port"
        } else {
            "local address"
        }),
        other => other,
    })?;
    let remote = none_if_empty(parse_endpoint(peer).map_err(|e| match e {
        SocketError::BadEndpoint(w) => SocketError::BadEndpoint(if w == "port" {
            "peer port"
        } else {
            "peer address"
        }),
        other => other,
    })?);
    let mut base = SocketRow {
        proto,
        state: Some(state),
        local,
        remote,
        ..SocketRow::default()
    };
    let tail = rest.trim_start_matches(|c: char| c.is_ascii_whitespace());
    let mut extra = tail;
    let mut users = None;
    if let Some(at) = tail.find("users:(") {
        let parsed = parse_users(tail.get(at + 7..).unwrap_or(""));
        extra = tail.get(..at).unwrap_or("");
        users = Some(parsed);
    }
    base.inode = token_u64(extra, "ino:");
    base.uid = token_u64(extra, "uid:").and_then(|v| u32::try_from(v).ok());
    let Some(users) = users else {
        return Ok(SsLine {
            rows: vec![base],
            users_cut: false,
        });
    };
    if users.rest.contains("ino:") && base.inode.is_none() {
        base.inode = token_u64(&users.rest, "ino:");
    }
    if users.list.is_empty() {
        base.bad_fields.push("users");
        return Ok(SsLine {
            rows: vec![base],
            users_cut: users.cut,
        });
    }
    let rows = users
        .list
        .into_iter()
        .map(|(pid, name, suspect)| {
            let mut row = base.clone();
            row.pid = Some(pid);
            row.program = name;
            if let Some(field) = suspect {
                row.bad_fields.push(field);
            }
            if users.bad {
                row.bad_fields.push("users");
            }
            row
        })
        .collect();
    Ok(SsLine {
        rows,
        users_cut: users.cut,
    })
}

/// Parses one `ss` row; with several pids, the first. See [`parse_ss_rows`].
pub fn parse_ss_line(line: &str) -> Result<SocketRow, SocketError> {
    parse_ss_rows(line, "")?
        .rows
        .into_iter()
        .next()
        .ok_or(SocketError::TooFewColumns { found: 0, need: 6 })
}

/// The NODE words lsof prints for an internet file (IPv4/IPv6 TYPE).
const LSOF_PROTOCOLS: [&str; 9] = [
    "TCP", "UDP", "UDPLITE", "SCTP", "DCCP", "RAW", "ICMP", "ICMPV6", "IGMP",
];

/// Parses one row of `lsof -nPli`.
pub fn parse_lsof_line(line: &str) -> Result<SocketRow, SocketError> {
    let mut rest = line;
    let mut w = [""; 8];
    for (found, slot) in w.iter_mut().enumerate() {
        *slot = next_word(&mut rest).ok_or(SocketError::TooFewColumns { found, need: 9 })?;
    }
    let [command, pid, user, _fd, kind, device, _size, node] = w;
    if command == "COMMAND" {
        return Err(SocketError::NotLsofLine);
    }
    let pid = parse_u32(pid).ok_or(SocketError::BadPid)?;
    if !matches!(kind, "IPv4" | "IPv6") {
        return Err(SocketError::NotInternet);
    }
    if node.is_empty() {
        return Err(SocketError::NotLsofLine);
    }
    // Only the protocols lsof prints for internet files; any other word (a hostile one can be
    // megabytes long and would be copied into every dedup key) is not an internet socket.
    if !LSOF_PROTOCOLS.contains(&node) {
        return Err(SocketError::NotInternet);
    }
    let mut name = rest.trim();
    if name.is_empty() {
        return Err(SocketError::TooFewColumns { found: 8, need: 9 });
    }
    let mut state = None;
    if let Some(inner) = name.strip_suffix(')') {
        if let Some(at) = inner.rfind(" (") {
            let s = inner.get(at + 2..).unwrap_or("");
            if s.is_empty()
                || s.len() > 32
                || !s
                    .bytes()
                    .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
            {
                return Err(SocketError::BadState);
            }
            state = Some(s.to_string());
            name = inner.get(..at).unwrap_or("").trim_end();
        }
    }
    let (local, remote) = match name.split_once("->") {
        Some((l, r)) => (l, Some(r)),
        None => (name, None),
    };
    let local = parse_endpoint(local)?;
    let remote = match remote {
        Some(r) => none_if_empty(parse_endpoint(r)?),
        None => Endpoint::default(),
    };
    let mut row = SocketRow {
        proto: node.to_ascii_lowercase(),
        state,
        local,
        remote,
        pid: Some(pid),
        inode: parse_decimal_u64(device),
        ..SocketRow::default()
    };
    if row.inode.is_none() {
        row.bad_fields.push("inode");
    }
    if command.len() > MAX_NAME {
        row.bad_fields.push("program");
    } else {
        row.program = Some(command.to_string());
    }
    match parse_u32(user) {
        Some(uid) => row.uid = Some(uid),
        // A user name is at most 256 bytes on any system: a longer word is flagged, never cut.
        None if user.len() > MAX_USER => row.bad_fields.push("user"),
        None => row.user = Some(user.to_string()),
    }
    Ok(row)
}

fn hex_word_ip(word: &str) -> Option<IpAddr> {
    let words = |n: usize| -> Option<Vec<u32>> {
        (0..n)
            .map(|i| {
                word.get(i * 8..i * 8 + 8)
                    .and_then(|w| u32::from_str_radix(w, 16).ok())
            })
            .collect()
    };
    if !word.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    match word.len() {
        8 => {
            let v = words(1)?;
            Some(IpAddr::from(std::net::Ipv4Addr::from(
                v.first()?.to_le_bytes(),
            )))
        }
        32 => {
            let mut bytes = [0u8; 16];
            for (i, v) in words(4)?.iter().enumerate() {
                bytes
                    .get_mut(i * 4..i * 4 + 4)?
                    .copy_from_slice(&v.to_le_bytes());
            }
            Some(IpAddr::from(std::net::Ipv6Addr::from(bytes)))
        }
        _ => None,
    }
}

fn hex_endpoint(text: &str) -> Result<Endpoint, SocketError> {
    let (addr, port) = text.split_once(':').ok_or(SocketError::BadHex)?;
    let ip = hex_word_ip(addr).ok_or(SocketError::BadHex)?;
    if port.len() != 4 || !port.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(SocketError::BadHex);
    }
    let port = u16::from_str_radix(port, 16).map_err(|_| SocketError::BadHex)?;
    Ok(Endpoint {
        ip: Some(ip),
        port: Some(port),
        scope: None,
    })
}

fn proc_net_state(transport: &str, word: &str) -> Option<&'static str> {
    if word.len() != 2 || !word.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let datagram = matches!(transport, "udp" | "udplite" | "raw");
    Some(match u8::from_str_radix(word, 16).ok()? {
        0x01 => "ESTABLISHED",
        0x02 => "SYN_SENT",
        0x03 => "SYN_RECV",
        0x04 => "FIN_WAIT1",
        0x05 => "FIN_WAIT2",
        0x06 => "TIME_WAIT",
        0x07 if datagram => "UNCONN",
        0x07 => "CLOSE",
        0x08 => "CLOSE_WAIT",
        0x09 => "LAST_ACK",
        0x0A => "LISTEN",
        0x0B => "CLOSING",
        0x0C => "NEW_SYN_RECV",
        _ => return None,
    })
}

/// Parses one row of `/proc/net/{tcp,tcp6,udp,udp6,...}`; `proto` is the file's name (`tcp6` is `tcp`).
pub fn parse_proc_net_line(proto: &str, line: &str) -> Result<SocketRow, SocketError> {
    let mut rest = line;
    let mut w = [""; 10];
    for (found, slot) in w.iter_mut().enumerate() {
        *slot = next_word(&mut rest).ok_or(SocketError::TooFewColumns { found, need: 10 })?;
    }
    let [slot, local, remote, state, _queues, _timer, _retransmit, uid, _timeout, inode] = w;
    if !slot.ends_with(':') {
        return Err(SocketError::NotProcNetLine);
    }
    let transport = normal_proto(proto.trim_end_matches('6'));
    let state = proc_net_state(&transport, state).ok_or(SocketError::BadState)?;
    let inode = parse_decimal_u64(inode).ok_or(SocketError::BadHex)?;
    Ok(SocketRow {
        proto: transport,
        state: Some(state.to_string()),
        local: hex_endpoint(local)?,
        remote: none_if_empty(hex_endpoint(remote)?),
        uid: Some(parse_u32(uid).ok_or(SocketError::BadHex)?),
        inode: (inode != 0).then_some(inode),
        ..SocketRow::default()
    })
}

const LIMITS: Limits = Limits {
    max_bytes: MAX_FILE_BYTES,
    max_line: MAX_LINE_BYTES,
    max_records: MAX_RECORDS,
    max_pids: MAX_KEYS,
    max_join_bytes: MAX_JOIN_BYTES,
};

/// What a scan found, in file order.
enum Seen {
    Rows {
        number: u64,
        rows: Vec<SocketRow>,
        cut: bool,
        lossy: bool,
        users_cut: bool,
    },
    Bad {
        number: u64,
        error: SocketError,
    },
    Skipped(u64),
    TooLarge,
    Failed(std::io::Error),
}

enum Outcome {
    Rows(Vec<SocketRow>, bool),
    Ignore,
    Bad(SocketError),
}

fn scan<R: Read>(
    reader: R,
    limits: &Limits,
    cancelled: &dyn Fn() -> bool,
    parse: &mut dyn FnMut(&str) -> Outcome,
    sink: &mut dyn FnMut(Seen) -> bool,
) {
    drive(reader, limits, cancelled, &mut |item| match item {
        Item::Line { number, bytes, cut } => {
            let text = String::from_utf8_lossy(bytes);
            let lossy = matches!(text, std::borrow::Cow::Owned(_));
            match parse(&text) {
                Outcome::Rows(rows, users_cut) => sink(Seen::Rows {
                    number,
                    rows,
                    cut,
                    lossy,
                    users_cut,
                }),
                Outcome::Ignore => true,
                Outcome::Bad(_) if cut => sink(Seen::Bad {
                    number,
                    error: SocketError::LineTooLong { kept: bytes.len() },
                }),
                Outcome::Bad(error) => sink(Seen::Bad { number, error }),
            }
        }
        Item::Skipped(n) => sink(Seen::Skipped(n)),
        Item::TooLarge => sink(Seen::TooLarge),
        Item::Failed(e) => sink(Seen::Failed(e)),
    });
}

fn first_word_is(line: &str, words: &[&str]) -> bool {
    line.split_ascii_whitespace()
        .next()
        .is_some_and(|w| words.contains(&w))
}

fn ss_outcome(line: &str, hint: &str) -> Outcome {
    if line.starts_with('\t') || first_word_is(line, &["Netid", "State"]) {
        return Outcome::Ignore;
    }
    match parse_ss_rows(line, hint) {
        Ok(parsed) => Outcome::Rows(parsed.rows, parsed.users_cut),
        Err(SocketError::NotInternet) => Outcome::Ignore,
        Err(e) => Outcome::Bad(e),
    }
}

fn lsof_outcome(line: &str) -> Outcome {
    if first_word_is(line, &["COMMAND"]) {
        return Outcome::Ignore;
    }
    match parse_lsof_line(line) {
        Ok(row) => Outcome::Rows(vec![row], false),
        Err(SocketError::NotInternet) => Outcome::Ignore,
        Err(e) => Outcome::Bad(e),
    }
}

fn proc_net_outcome(proto: &str, line: &str) -> Outcome {
    if first_word_is(line, &["sl"]) {
        return Outcome::Ignore;
    }
    match parse_proc_net_line(proto, line) {
        Ok(row) => Outcome::Rows(vec![row], false),
        Err(e) => Outcome::Bad(e),
    }
}

/// The transport an `ss_-<flags>.txt` file lists when it has no Netid column.
fn ss_hint(name: &str) -> &'static str {
    let flags = name
        .strip_prefix("ss_")
        .unwrap_or(name)
        .trim_start_matches('-');
    let flags = flags.split('.').next().unwrap_or("");
    match (flags.contains('t'), flags.contains('u')) {
        (true, false) => "tcp",
        (false, true) => "udp",
        _ => "",
    }
}

#[derive(Clone)]
enum Kind {
    Ss(&'static str),
    Lsof,
    ProcNet(String),
}

struct SockFile {
    path: FPathBuf,
    name: String,
    kind: Kind,
    source: SourceHandle,
}

/// The error an entry other than a row stands for.
fn problem(path: &FPath, limits: &Limits, seen: Seen) -> Option<ForensicError> {
    Some(match seen {
        Seen::Rows { .. } => return None,
        Seen::Bad { number, error } => ForensicError::invalid_format(
            "socket list",
            format!("{PARSER_ID}: line {number}: {error}"),
        )
        .with_path(path.to_owned()),
        Seen::Skipped(n) => ForensicError::other(
            PARSER_ID,
            format!(
                "{path}: {n} line(s) after the first {} lines were skipped",
                limits.max_records
            ),
        ),
        Seen::TooLarge => ForensicError::limit_exceeded(
            "reading a socket list: only the lines before the limit were read",
            forensic_rs::core::limits::LimitExceeded::ExpandedBytes {
                would_total: MAX_FILE_BYTES + 1,
                max: MAX_FILE_BYTES,
            },
        )
        .with_path(path.to_owned()),
        Seen::Failed(e) => {
            ForensicError::io_error_with_source(e, format!("{PARSER_ID}: reading {path}"))
        }
    })
}

/// A holder of a socket named by an lsof row.
#[derive(Clone)]
struct Holder {
    pid: u32,
    program: Option<String>,
    uid: Option<u32>,
    user: Option<String>,
}

type JoinMap = HashMap<u64, Vec<Holder>>;

#[derive(Hash, PartialEq, Eq)]
struct Key {
    proto: String,
    local: Endpoint,
    remote: Endpoint,
    pid: Option<u32>,
    /// Two sockets can share every address (SO_REUSEPORT); the inode tells them apart.
    inode: Option<u64>,
}

/// Where a record came from.
struct Origin<'a> {
    file: &'a SockFile,
    number: u64,
    cut: bool,
    lossy: bool,
    users_cut: bool,
    undeduped: bool,
    joined: Vec<Text>,
}

fn to_ip(ip: IpAddr) -> Ip {
    match ip {
        IpAddr::V4(v) => Ip::V4(u32::from(v)),
        IpAddr::V6(v) => Ip::V6(u128::from(v)),
    }
}

fn record_data(
    host: &str,
    acquisition: Acquisition,
    origin: Origin<'_>,
    row: SocketRow,
) -> ForensicData {
    let mut data = ForensicData::new(
        host,
        Artifact::from(LinuxArtifacts::Other("sockets".to_string())),
        origin.file.source.mint(acquisition, Recovery::Allocated),
    );
    data.set(ARTIFACT_PATH, origin.file.path.as_str().to_string());
    data.set("linux.sockets.line_number", origin.number);
    data.set("linux.sockets.source", origin.file.name.clone());
    if origin.cut {
        data.set("linux.sockets.truncated", true);
    }
    if origin.lossy {
        data.set("linux.sockets.lossy", true);
    }
    if origin.users_cut {
        data.set("linux.sockets.users_cut", true);
    }
    if origin.undeduped {
        data.set("linux.sockets.undeduped", true);
    }
    if !row.bad_fields.is_empty() {
        let names: Vec<Text> = row
            .bad_fields
            .iter()
            .map(|n| Text::from(n.to_string()))
            .collect();
        data.set("linux.sockets.bad_fields", names);
    }
    if !origin.joined.is_empty() {
        data.set("linux.sockets.joined", origin.joined);
    }
    let mapped = |e: &Endpoint| matches!(e.ip, Some(IpAddr::V6(v)) if v.to_ipv4_mapped().is_some());
    if mapped(&row.local) || mapped(&row.remote) {
        data.set("linux.sockets.v4_mapped", true);
    }
    if !row.proto.is_empty() {
        data.set(NETWORK_TRANSPORT, row.proto);
    }
    if let Some(state) = row.state {
        data.set("network.state", state);
    }
    if let Some(ip) = row.local.ip {
        data.set(SOURCE_IP, to_ip(ip));
    }
    if let Some(port) = row.local.port {
        data.set(SOURCE_PORT, u64::from(port));
    }
    if let Some(scope) = row.local.scope {
        data.set("linux.sockets.source_scope", scope);
    }
    if let Some(ip) = row.remote.ip {
        data.set(DESTINATION_IP, to_ip(ip));
    }
    if let Some(port) = row.remote.port {
        data.set(DESTINATION_PORT, u64::from(port));
    }
    if let Some(scope) = row.remote.scope {
        data.set("linux.sockets.destination_scope", scope);
    }
    if let Some(pid) = row.pid {
        data.set(PROCESS_PID, pid);
    }
    if let Some(name) = row.program {
        data.set(PROCESS_NAME, name);
    }
    if let Some(user) = row.user {
        data.set(USER_NAME, user);
    }
    if let Some(uid) = row.uid {
        data.set(USER_ID, uid);
    }
    if let Some(inode) = row.inode {
        data.set("linux.sockets.inode", inode);
    }
    data
}

/// Parses the socket lists of a collection (`linux.sockets`); see the module docs.
pub struct SocketsParserFactory {
    descriptor: ParserDescriptor,
    limits: Limits,
    max_holders: usize,
}

impl Default for SocketsParserFactory {
    fn default() -> Self {
        Self {
            limits: LIMITS,
            max_holders: MAX_HOLDERS_PER_INODE,
            descriptor: ParserDescriptor::new(
                PARSER_ID,
                "Collector socket lists (ss, lsof, /proc/net)",
                "Streams the socket lists a collection carries (UAC's live_response/network): one \
                 record per socket and holding pid with its transport, state, local and remote \
                 address and port, process, user and inode; ss is authoritative, lsof and the \
                 /proc/net dumps are read only when it gave nothing; nothing for a collection \
                 that has none",
                env!("CARGO_PKG_VERSION"),
            )
            .with_artifacts(vec![Artifact::from(LinuxArtifacts::Other(
                "sockets".to_string(),
            ))]),
        }
    }
}

impl SocketsParserFactory {
    pub fn new() -> Self {
        Self::default()
    }

    /// Lowers the per-file record cap (default [`MAX_RECORDS`]); for tests and callers that want fewer.
    pub fn with_max_records(mut self, max: u64) -> Self {
        self.limits.max_records = max.min(MAX_RECORDS);
        self
    }

    /// Lowers the lsof holders map's byte budget (default [`MAX_JOIN_BYTES`]).
    pub fn with_max_join_bytes(mut self, max: usize) -> Self {
        self.limits.max_join_bytes = max.min(MAX_JOIN_BYTES);
        self
    }

    /// Lowers the most holders one inode keeps in the lsof join (default [`MAX_HOLDERS_PER_INODE`]).
    pub fn with_max_holders(mut self, max: usize) -> Self {
        self.max_holders = max.min(MAX_HOLDERS_PER_INODE);
        self
    }

    /// Lowers the duplicate set's and the join map's cap (default [`MAX_KEYS`]).
    pub fn with_max_keys(mut self, max: usize) -> Self {
        self.limits.max_pids = max.min(MAX_KEYS);
        self
    }
}

struct Run<'a> {
    out: &'a mut dyn ParserOutput,
    host: &'a str,
    acquisition: Acquisition,
    limits: Limits,
    max_holders: usize,
    cancelled: &'a dyn Fn() -> bool,
    fs: &'a dyn FileSystem,
    seen: HashSet<Key>,
    /// Records emitted over every file.
    records: u64,
    /// Rows that could not be checked for duplicates.
    undeduped: u64,
    stopped: bool,
}

impl Run<'_> {
    fn emit(&mut self, item: ForensicResult<ForensicData>) -> bool {
        if self.out.emit(item).is_stop() {
            self.stopped = true;
            return false;
        }
        true
    }

    /// Scans one file; rows of a ps-like source go through the join (when given) and the duplicate set.
    fn file(&mut self, file: &SockFile, join: Option<(&JoinMap, &str)>, report: bool) {
        let reader = match self.fs.open(&file.path) {
            Ok(r) => r,
            Err(e) => {
                // Reported once: the lsof fallback pass passes `report: false` after the join pass said it.
                if report {
                    self.emit(Err(e.with_path(file.path.clone())));
                }
                return;
            }
        };
        let limits = self.limits;
        let cancelled = self.cancelled;
        let mut drive_skipped = 0u64;
        let mut row_skipped = 0u64;
        let mut produced = 0u64;
        let mut parse = |line: &str| match &file.kind {
            Kind::Ss(hint) => ss_outcome(line, hint),
            Kind::Lsof => lsof_outcome(line),
            Kind::ProcNet(proto) => proc_net_outcome(proto, line),
        };
        scan(
            reader,
            &limits,
            cancelled,
            &mut parse,
            &mut |seen| match seen {
                Seen::Skipped(n) => {
                    drive_skipped += n;
                    true
                }
                Seen::Rows {
                    number,
                    rows,
                    cut,
                    lossy,
                    users_cut,
                } => {
                    let lsof_name = join.map_or("", |(_, name)| name);
                    for row in rows {
                        let holders: &[Holder] = match (join, row.pid, row.inode) {
                            (Some((map, _)), None, Some(inode)) => {
                                map.get(&inode).map_or(&[][..], Vec::as_slice)
                            }
                            _ => &[],
                        };
                        let n = holders.len().max(1);
                        for i in 0..n {
                            // The caps and the duplicate set are checked before a row is cloned.
                            if produced >= limits.max_records {
                                row_skipped += (n - i) as u64;
                                break;
                            }
                            let holder = holders.get(i);
                            let key = Key {
                                proto: row.proto.clone(),
                                local: row.local.clone(),
                                remote: row.remote.clone(),
                                pid: holder.map(|h| h.pid).or(row.pid),
                                inode: row.inode,
                            };
                            let mut undeduped = false;
                            if self.seen.contains(&key) {
                                continue;
                            }
                            if self.seen.len() < limits.max_pids {
                                self.seen.insert(key);
                            } else {
                                undeduped = true;
                                self.undeduped += 1;
                            }
                            produced += 1;
                            self.records += 1;
                            let (row, joined) = with_holder(&row, holder, lsof_name);
                            let data = record_data(
                                self.host,
                                self.acquisition,
                                Origin {
                                    file,
                                    number,
                                    cut,
                                    lossy,
                                    users_cut,
                                    undeduped,
                                    joined,
                                },
                                row,
                            );
                            if !self.emit(Ok(data)) {
                                return false;
                            }
                        }
                    }
                    true
                }
                _ if !report => true,
                other => match problem(&file.path, &limits, other) {
                    Some(e) => self.emit(Err(e)),
                    None => true,
                },
            },
        );
        if self.stopped {
            return;
        }
        let skipped = drive_skipped + row_skipped;
        if skipped > 0 && report {
            self.emit(Err(ForensicError::other(
                PARSER_ID,
                format!(
                    "{}: {skipped} line(s) or record(s) after the first {} were skipped",
                    file.path, limits.max_records
                ),
            )));
        }
    }

    /// Reads the lsof files into a map of socket inode to holders.
    fn lsof_map(&mut self, files: &[&SockFile]) -> JoinMap {
        let mut map = JoinMap::new();
        let mut lost = 0u64;
        let mut entries = 0usize;
        let mut held = 0usize;
        for file in files {
            let reader = match self.fs.open(&file.path) {
                Ok(r) => r,
                Err(e) => {
                    self.emit(Err(e.with_path(file.path.clone())));
                    continue;
                }
            };
            let limits = self.limits;
            let max_holders = self.max_holders;
            let cancelled = self.cancelled;
            scan(
                reader,
                &limits,
                cancelled,
                &mut lsof_outcome,
                &mut |seen| match seen {
                    Seen::Rows { rows, .. } => {
                        for row in rows {
                            let (Some(inode), Some(pid)) = (row.inode, row.pid) else {
                                continue;
                            };
                            let holders = map.entry(inode).or_default();
                            if holders.iter().any(|h| h.pid == pid) {
                                continue;
                            }
                            if entries >= limits.max_pids || holders.len() >= max_holders {
                                lost += 1;
                                if holders.is_empty() {
                                    map.remove(&inode);
                                }
                                continue;
                            }
                            let cost = std::mem::size_of::<Holder>()
                                + row.program.as_ref().map_or(0, String::len)
                                + row.user.as_ref().map_or(0, String::len)
                                + if holders.is_empty() { 64 } else { 0 };
                            if held.saturating_add(cost) > limits.max_join_bytes {
                                lost += 1;
                                if holders.is_empty() {
                                    map.remove(&inode);
                                }
                                continue;
                            }
                            held += cost;
                            entries += 1;
                            holders.push(Holder {
                                pid,
                                program: row.program,
                                uid: row.uid,
                                user: row.user,
                            });
                        }
                        true
                    }
                    other => match problem(&file.path, &limits, other) {
                        Some(e) => self.emit(Err(e)),
                        None => true,
                    },
                },
            );
            if self.stopped {
                break;
            }
        }
        if lost > 0 {
            self.emit(Err(ForensicError::other(
                PARSER_ID,
                format!(
                    "{lost} lsof row(s) past the {}-entry join map, the {}-holder cap of an inode or the {}-byte join budget were not joined",
                    self.limits.max_pids, self.max_holders, self.limits.max_join_bytes
                ),
            )));
        }
        map
    }
}

/// The row a holder of the socket makes: the /proc/net-like row with the pid, name and (when it has none)
/// user the lsof row gave, each field named in the second value. No holder: the row as it is.
fn with_holder(
    row: &SocketRow,
    holder: Option<&Holder>,
    lsof_name: &str,
) -> (SocketRow, Vec<Text>) {
    let mut r = row.clone();
    let Some(h) = holder else {
        return (r, Vec::new());
    };
    let mut joined = vec![Text::from(format!("pid<-{lsof_name}"))];
    r.pid = Some(h.pid);
    if h.program.is_some() {
        r.program = h.program.clone();
        joined.push(Text::from(format!("program<-{lsof_name}")));
    }
    if r.uid.is_none() && r.user.is_none() && (h.uid.is_some() || h.user.is_some()) {
        r.uid = h.uid;
        r.user = h.user.clone();
        joined.push(Text::from(format!("user<-{lsof_name}")));
    }
    (r, joined)
}

fn classify(path: &FPath) -> Option<(String, Kind)> {
    let name = path.file_name()?.to_string();
    let kind = if name.starts_with("ss_") {
        Kind::Ss(ss_hint(&name))
    } else if name.starts_with("lsof_") {
        Kind::Lsof
    } else {
        let rest = name.strip_prefix("proc_net_")?;
        Kind::ProcNet(rest.split('.').next().unwrap_or("").to_string())
    };
    Some((name, kind))
}

impl ArtifactParserFactory for SocketsParserFactory {
    fn descriptor(&self) -> &ParserDescriptor {
        &self.descriptor
    }

    fn can_parse(&self, ctx: &ParseContext<'_>) -> bool {
        ctx.vfs().is_some()
    }

    fn open(&self, ctx: &ParseContext<'_>) -> ForensicResult<ParserRun> {
        let fs = ctx.vfs().cloned().ok_or_else(|| {
            ForensicError::missing_data(
                "FileSystem source required",
                CompactString::const_new(PARSER_ID),
            )
        })?;
        let host = ctx.host().to_string();
        let acquisition = ctx.acquisition();
        let cancellation = ctx.cancellation().clone();
        let limits = self.limits;
        let max_holders = self.max_holders;
        let layout = match detect(fs.as_ref()) {
            Ok(Some(layout)) => layout,
            Ok(None) => return Ok(ParserRun::push(|_| Ok(()))),
            Err(e) => {
                return Ok(ParserRun::push(move |out| {
                    let _ = out.emit(Err(e));
                    Ok(())
                }))
            }
        };
        let files: Vec<SockFile> = layout
            .extras_of(Extra::Sockets)
            .filter_map(|path| {
                let (name, kind) = classify(path)?;
                Some(SockFile {
                    path: path.to_owned(),
                    name,
                    kind,
                    source: ctx.register_source(SourceKey::Path(path.as_str().to_string())),
                })
            })
            .collect();
        if files.is_empty() {
            return Ok(ParserRun::push(|_| Ok(())));
        }
        Ok(ParserRun::push(move |out| {
            let cancelled = || cancellation.is_cancelled();
            let mut run = Run {
                out,
                host: &host,
                acquisition,
                limits,
                max_holders,
                cancelled: &cancelled,
                fs: fs.as_ref(),
                seen: HashSet::new(),
                records: 0,
                undeduped: 0,
                stopped: false,
            };
            let of = |want: fn(&Kind) -> bool| -> Vec<&SockFile> {
                files.iter().filter(|f| want(&f.kind)).collect()
            };
            let ss = of(|k| matches!(k, Kind::Ss(_)));
            let proc_net = of(|k| matches!(k, Kind::ProcNet(_)));
            let lsof = of(|k| matches!(k, Kind::Lsof));
            for file in &ss {
                run.file(file, None, true);
                if run.stopped {
                    return Ok(());
                }
            }
            // The lsof files are read once for the join (their problems are reported then) and, only
            // when /proc/net gave nothing, once more as the base (their problems are not repeated).
            let mut lsof_reported = false;
            if run.records == 0 && !proc_net.is_empty() {
                lsof_reported = true;
                let map = run.lsof_map(&lsof);
                let lsof_name = lsof.first().map(|f| f.name.as_str()).unwrap_or("");
                for file in &proc_net {
                    run.file(file, Some((&map, lsof_name)), true);
                    if run.stopped {
                        return Ok(());
                    }
                }
            }
            if run.records == 0 {
                for file in &lsof {
                    run.file(file, None, !lsof_reported);
                    if run.stopped {
                        return Ok(());
                    }
                }
            }
            if run.undeduped > 0 {
                let n = run.undeduped;
                run.emit(Err(ForensicError::other(
                    PARSER_ID,
                    format!(
                        "{n} socket(s) past the {}-socket duplicate set were emitted unchecked (linux.sockets.undeduped)",
                        limits.max_pids
                    ),
                )));
            }
            Ok(())
        }))
    }
}
