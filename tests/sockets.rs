//! The `linux.sockets` parser on synthetic in-memory collections.

use std::net::IpAddr;
use std::sync::Arc;

use forensic_rs::prelude::testing::{collect_run, InMemoryVirtualFileSystem};
use forensic_rs::prelude::*;
use frnsc_linux::sockets::{
    parse_lsof_line, parse_proc_net_line, parse_ss_line, parse_ss_rows, SocketError,
    SocketsParserFactory, MAX_LINE_BYTES, MAX_USERS_PER_LINE,
};

const SS_ANP: &str = "live_response/network/ss_-anp.txt";
const SS_TANP: &str = "live_response/network/ss_-tanp.txt";
const SS_UANP: &str = "live_response/network/ss_-uanp.txt";
const LSOF: &str = "live_response/network/lsof_-nPli.txt";
const TCP: &str = "live_response/network/proc_net_tcp.txt";
const TCP6: &str = "live_response/network/proc_net_tcp6.txt";
const UDP: &str = "live_response/network/proc_net_udp.txt";

const LOG: &str = "2026-08-01 09:34:25 +0000 INF Unix-like Artifacts Collector 9.9.9\n";

fn uac(files: &[(&str, &str)]) -> InMemoryVirtualFileSystem {
    let mut vfs = InMemoryVirtualFileSystem::new()
        .with_file("uac.log", LOG.to_string())
        .with_file("[root]/etc/os-release", "ID=debian\n");
    for (name, body) in files {
        vfs = vfs.with_file(*name, body.to_string());
    }
    vfs
}

fn run_with(
    vfs: impl FileSystem + 'static,
    parser: SocketsParserFactory,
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
    run_with(vfs, SocketsParserFactory::new())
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

fn ip(text: &str) -> Option<IpAddr> {
    Some(text.parse().unwrap())
}

fn ip_field(r: &ForensicData, name: &str) -> Option<String> {
    r.field_as_ip(name).map(|i| i.to_string())
}

#[test]
fn the_names_are_the_dictionary_ones() {
    assert_eq!(SOURCE_IP, "source.ip");
    assert_eq!(SOURCE_PORT, "source.port");
    assert_eq!(DESTINATION_IP, "destination.ip");
    assert_eq!(DESTINATION_PORT, "destination.port");
    assert_eq!(NETWORK_TRANSPORT, "network.transport");
    assert_eq!(PROCESS_PID, "process.pid");
    assert_eq!(PROCESS_NAME, "process.name");
    assert_eq!(USER_NAME, "user.name");
    assert_eq!(USER_ID, "user.id");
}

#[test]
fn ss_ipv4_listener_and_connection() {
    let row = parse_ss_line(
        "tcp   LISTEN 0      128      192.0.2.10:22      0.0.0.0:*  users:((\"sshd\",pid=812,fd=3))",
    )
    .unwrap();
    assert_eq!(row.proto, "tcp");
    assert_eq!(row.state.as_deref(), Some("LISTEN"));
    assert_eq!((row.local.ip, row.local.port), (ip("192.0.2.10"), Some(22)));
    // 0.0.0.0:* is no remote at all.
    assert_eq!((row.remote.ip, row.remote.port), (None, None));
    assert_eq!((row.pid, row.program.as_deref()), (Some(812), Some("sshd")));

    let row = parse_ss_line(
        "tcp   ESTAB  0      0        192.0.2.10:22   198.51.100.7:50000  users:((\"sshd\",pid=900,fd=4))",
    )
    .unwrap();
    assert_eq!(row.state.as_deref(), Some("ESTABLISHED"));
    assert_eq!(
        (row.remote.ip, row.remote.port),
        (ip("198.51.100.7"), Some(50000))
    );
}

#[test]
fn ss_ipv6_star_mapped_and_scoped_addresses() {
    let r =
        parse_ss_line("tcp LISTEN 0 4096 [::]:22 [::]:* users:((\"sshd\",pid=1,fd=5))").unwrap();
    assert_eq!((r.local.ip, r.local.port), (ip("::"), Some(22)));
    assert_eq!((r.remote.ip, r.remote.port), (None, None));

    let r = parse_ss_line("tcp LISTEN 0 511 *:80 *:*").unwrap();
    assert_eq!((r.local.ip, r.local.port), (None, Some(80)));
    assert_eq!((r.remote.ip, r.remote.port), (None, None));
    assert!(r.pid.is_none() && r.program.is_none());

    let r =
        parse_ss_line("tcp ESTAB 0 0 [::ffff:192.0.2.1]:22 [::ffff:198.51.100.2]:4000").unwrap();
    assert_eq!(r.local.ip, ip("::ffff:192.0.2.1"));
    assert_eq!(r.remote.port, Some(4000));

    let r = parse_ss_line("udp UNCONN 0 0 192.0.2.53%lo:53 0.0.0.0:*").unwrap();
    assert_eq!(r.local.ip, ip("192.0.2.53"));
    assert_eq!(r.local.scope.as_deref(), Some("lo"));

    let r = parse_ss_line("udp UNCONN 0 0 [fe80::1]%eth0:546 [::]:*").unwrap();
    assert_eq!((r.local.ip, r.local.port), (ip("fe80::1"), Some(546)));
    assert_eq!(r.local.scope.as_deref(), Some("eth0"));
    let r = parse_ss_line("udp UNCONN 0 0 fe80::1%eth0:546 *:*").unwrap();
    assert_eq!(r.local.scope.as_deref(), Some("eth0"));

    let r = parse_ss_line("icmp6 UNCONN 0 0 *%eth0:58 *:*").unwrap();
    assert_eq!((r.local.ip, r.local.port), (None, Some(58)));
    assert_eq!(r.local.scope.as_deref(), Some("eth0"));
}

#[test]
fn ss_several_users_are_one_row_each() {
    let line = "tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:((\"sshd\",pid=812,fd=3),(\"sshd\",pid=900,fd=3))";
    let parsed = parse_ss_rows(line, "").unwrap();
    assert!(!parsed.users_cut);
    let pids: Vec<_> = parsed.rows.iter().map(|r| r.pid).collect();
    assert_eq!(pids, vec![Some(812), Some(900)]);
    assert!(parsed.rows.iter().all(|r| r.local.port == Some(22)));
    // parse_ss_line is the first of them.
    assert_eq!(parse_ss_line(line).unwrap().pid, Some(812));
    // A name with a space and a comma.
    let r = parse_ss_line(
        "tcp ESTAB 0 0 192.0.2.1:1 192.0.2.2:2 users:((\"Web Content,x\",pid=7,fd=9))",
    )
    .unwrap();
    assert_eq!(r.program.as_deref(), Some("Web Content,x"));
}

#[test]
fn ss_without_a_process_column_or_a_netid_column() {
    let r = parse_ss_line("tcp ESTAB 0 0 192.0.2.1:1 192.0.2.2:2").unwrap();
    assert!(r.pid.is_none() && r.program.is_none() && r.bad_fields.is_empty());
    // "ss -t" prints no Netid column: the file name's flags say the transport.
    let p = parse_ss_rows(
        "ESTAB 0 0 192.0.2.1:1 192.0.2.2:2 users:((\"a\",pid=3,fd=1))",
        "tcp",
    )
    .unwrap();
    assert_eq!(p.rows[0].proto, "tcp");
    assert_eq!(p.rows[0].pid, Some(3));
    let p = parse_ss_rows("ESTAB 0 0 192.0.2.1:1 192.0.2.2:2", "").unwrap();
    assert_eq!(p.rows[0].proto, "");
    // A users list that does not parse is named, not guessed at.
    let r = parse_ss_line("tcp ESTAB 0 0 192.0.2.1:1 192.0.2.2:2 users:((\"a\",pid=x").unwrap();
    assert_eq!(r.bad_fields, vec!["users"]);
}

#[test]
fn ss_rows_that_are_not_internet_sockets_or_not_rows() {
    for line in [
        "u_str ESTAB 0 0 /run/x.sock 12345 * 12346 users:((\"a\",pid=1,fd=2))",
        "nl UNCONN 0 0 rtnl:a/1 *",
        "p_raw UNCONN 0 0 LLDP:eth0 *",
        "v_str ESTAB 0 0 3:1234 4:5",
    ] {
        assert_eq!(parse_ss_line(line), Err(SocketError::NotInternet), "{line}");
    }
    assert_eq!(
        parse_ss_line("what is this"),
        Err(SocketError::UnknownNetid)
    );
    assert!(matches!(
        parse_ss_line("tcp ESTAB 0 0 192.0.2.1:ssh 192.0.2.2:2"),
        Err(SocketError::BadEndpoint(_))
    ));
    assert!(matches!(
        parse_ss_line("tcp ESTAB 0 0 999.1.1.1:5 192.0.2.2:2"),
        Err(SocketError::BadEndpoint(_))
    ));
    assert_eq!(
        parse_ss_line("tcp BOGUS 0 0 192.0.2.1:1 192.0.2.2:2"),
        Err(SocketError::BadState)
    );
    assert!(matches!(
        parse_ss_line("tcp ESTAB 0 0 192.0.2.1:1"),
        Err(SocketError::TooFewColumns { .. })
    ));
}

#[test]
fn lsof_tcp_udp_and_ipv6_rows() {
    let r =
        parse_lsof_line("sshd       812        0    3u  IPv4  15003      0t0  TCP *:22 (LISTEN)")
            .unwrap();
    assert_eq!(r.proto, "tcp");
    assert_eq!(r.state.as_deref(), Some("LISTEN"));
    assert_eq!((r.local.ip, r.local.port), (None, Some(22)));
    assert_eq!((r.remote.ip, r.remote.port), (None, None));
    assert_eq!((r.pid, r.program.as_deref()), (Some(812), Some("sshd")));
    // -l: the user is a number.
    assert_eq!((r.uid, r.user.as_deref()), (Some(0), None));
    assert_eq!(r.inode, Some(15003));

    let r = parse_lsof_line(
        "agent    1541       33    7u  IPv4  19334      0t0  TCP 192.0.2.10:60410->198.51.100.7:443 (ESTABLISHED)",
    )
    .unwrap();
    assert_eq!(r.state.as_deref(), Some("ESTABLISHED"));
    assert_eq!(
        (r.remote.ip, r.remote.port),
        (ip("198.51.100.7"), Some(443))
    );
    assert_eq!(r.uid, Some(33));

    let r = parse_lsof_line("dnsd 649 bob 14u IPv6 14159 0t0 UDP [2001:db8::1]:53").unwrap();
    assert_eq!(r.proto, "udp");
    assert_eq!(r.state, None);
    assert_eq!(r.local.ip, ip("2001:db8::1"));
    assert_eq!(r.user.as_deref(), Some("bob"));
    assert_eq!(r.uid, None);

    assert!(parse_lsof_line("COMMAND PID USER FD TYPE DEVICE SIZE/OFF NODE NAME").is_err());
    assert_eq!(
        parse_lsof_line("x 1 0 3u unix 0xffff8b82 0t0 1 /run/x type=STREAM"),
        Err(SocketError::NotInternet)
    );
    assert!(parse_lsof_line("short line").is_err());
}

#[test]
fn proc_net_hex_ipv4_ipv6_states_and_uid() {
    let listen = "   0: 0A0200C0:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 15003 1 ffff8b820477b780 100 0 0 10 0";
    let r = parse_proc_net_line("tcp", listen).unwrap();
    assert_eq!(r.proto, "tcp");
    assert_eq!(r.state.as_deref(), Some("LISTEN"));
    assert_eq!((r.local.ip, r.local.port), (ip("192.0.2.10"), Some(22)));
    assert_eq!((r.remote.ip, r.remote.port), (None, None));
    assert_eq!((r.uid, r.inode), (Some(0), Some(15003)));
    assert!(r.pid.is_none());

    let est = "  15: 0A0200C0:0016 076433C6:C350 01 00000000:00000000 02:00000057 00000000  1000        0 19344 2 ffff8b8206f5a500 20 4 30 10 -1";
    let r = parse_proc_net_line("tcp", est).unwrap();
    assert_eq!(r.state.as_deref(), Some("ESTABLISHED"));
    assert_eq!(
        (r.remote.ip, r.remote.port),
        (ip("198.51.100.7"), Some(50000))
    );
    assert_eq!(r.uid, Some(1000));

    let v6 = "   1: B80D0120000000000000000001000000:01BB 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000   110        0 17596 1 ffff8b8204238000 100 0 0 10 0";
    let r = parse_proc_net_line("tcp6", v6).unwrap();
    assert_eq!(r.proto, "tcp");
    assert_eq!((r.local.ip, r.local.port), (ip("2001:db8::1"), Some(443)));
    assert_eq!(r.remote.ip, None);

    // UDP: 07 is "unconnected"; a socket whose inode is 0 has none.
    let udp = "  964: 3500007F:0035 00000000:0000 07 00000000:00000000 00:00000000 00000000   992        0 0 2 ffff8b8204799680 0";
    let r = parse_proc_net_line("udp", udp).unwrap();
    assert_eq!(r.state.as_deref(), Some("UNCONN"));
    assert_eq!(r.inode, None);

    for bad in [
        "   0: 0A0200:0016 00000000:0000 0A 0:0 0:0 0 0 0 1",
        "   0: 0A0200C0:00ZZ 00000000:0000 0A 0:0 0:0 0 0 0 1",
        "   0: 0A0200C0:0016 00000000:0000 0A 0:0",
        "   0: 0A0200C0:0016 00000000:0000 XX 0:0 0:0 0 0 0 1",
    ] {
        assert!(parse_proc_net_line("tcp", bad).is_err(), "{bad}");
    }
}

#[test]
fn ss_records_carry_the_dictionary_fields_and_no_time() {
    let ss = "Netid State  Recv-Q Send-Q Local Address:Port Peer Address:Port Process\n\
tcp   LISTEN 0      128    192.0.2.10:22     0.0.0.0:*     users:((\"sshd\",pid=812,fd=3),(\"sshd\",pid=900,fd=3))\n\
tcp   ESTAB  0      0      192.0.2.10:22     198.51.100.7:50000 users:((\"sshd\",pid=901,fd=4))\n\
udp   UNCONN 0      0      192.0.2.53%lo:53  0.0.0.0:*\n\
u_str ESTAB  0      0      /run/x.sock 12345 * 12346 users:((\"a\",pid=1,fd=2))\n\
nl    UNCONN 0      0      rtnl:a/1 *\n";
    let items = run(uac(&[(SS_ANP, ss)]));
    assert_eq!(errors(&items), Vec::<String>::new());
    let rs = records(&items);
    assert_eq!(rs.len(), 4);
    assert_eq!(
        rs[0].artifact(),
        &Artifact::from(LinuxArtifacts::Other("sockets".to_string()))
    );
    assert_eq!(rs[0].field_as_str(NETWORK_TRANSPORT), Some("tcp"));
    assert_eq!(rs[0].field_as_str("network.state"), Some("LISTEN"));
    assert_eq!(ip_field(rs[0], SOURCE_IP).as_deref(), Some("192.0.2.10"));
    assert_eq!(rs[0].field_as_u64(SOURCE_PORT), Some(22));
    // A listener has no destination.
    assert!(rs[0].field(DESTINATION_IP).is_none() && rs[0].field(DESTINATION_PORT).is_none());
    assert_eq!(rs[0].field_as_u64(PROCESS_PID), Some(812));
    assert_eq!(rs[0].field_as_str(PROCESS_NAME), Some("sshd"));
    assert_eq!(rs[1].field_as_u64(PROCESS_PID), Some(900));
    assert_eq!(
        ip_field(rs[2], DESTINATION_IP).as_deref(),
        Some("198.51.100.7")
    );
    assert_eq!(rs[2].field_as_u64(DESTINATION_PORT), Some(50000));
    assert_eq!(rs[3].field_as_str("linux.sockets.source_scope"), Some("lo"));
    assert!(rs[3].field(PROCESS_PID).is_none());
    for r in &rs {
        assert!(r.field(TIMESTAMP).is_none());
        assert_eq!(r.field_as_str("linux.sockets.source"), Some("ss_-anp.txt"));
        assert!(r.field("linux.sockets.truncated").is_none());
    }
    assert_eq!(rs[0].field_as_u64("linux.sockets.line_number"), Some(2));
}

#[test]
fn a_socket_in_several_ss_files_is_emitted_once() {
    let anp = "Netid State Recv-Q Send-Q Local Address:Port Peer Address:Port Process\n\
tcp LISTEN 0 128 192.0.2.10:22 0.0.0.0:* users:((\"sshd\",pid=812,fd=3))\n\
udp UNCONN 0 0 192.0.2.53:53 0.0.0.0:* users:((\"dnsd\",pid=5,fd=4))\n";
    let tanp = "State Recv-Q Send-Q Local Address:Port Peer Address:Port Process\n\
LISTEN 0 128 192.0.2.10:22 0.0.0.0:* users:((\"sshd\",pid=812,fd=3))\n\
LISTEN 0 128 192.0.2.10:2222 0.0.0.0:* users:((\"sshd\",pid=812,fd=9))\n";
    let uanp = "State Recv-Q Send-Q Local Address:Port Peer Address:Port Process\n\
UNCONN 0 0 192.0.2.53:53 0.0.0.0:* users:((\"dnsd\",pid=5,fd=4))\n";
    let items = run(uac(&[(SS_ANP, anp), (SS_TANP, tanp), (SS_UANP, uanp)]));
    let rs = records(&items);
    assert_eq!(rs.len(), 3, "{:?}", errors(&items));
    // The netid-less files take their transport from the file name.
    assert_eq!(rs[2].field_as_u64(SOURCE_PORT), Some(2222));
    assert_eq!(rs[2].field_as_str(NETWORK_TRANSPORT), Some("tcp"));
}

#[test]
fn ss_is_authoritative_and_the_other_dumps_are_not_read_when_it_has_rows() {
    let ss = "Netid State Recv-Q Send-Q Local Address:Port Peer Address:Port Process\n\
tcp LISTEN 0 128 192.0.2.10:22 0.0.0.0:* users:((\"sshd\",pid=812,fd=3))\n";
    let lsof = "COMMAND PID USER FD TYPE DEVICE SIZE/OFF NODE NAME\n\
nginx 5 0 3u IPv4 999 0t0 TCP *:8080 (LISTEN)\n";
    let tcp = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n\
   0: 0A0200C0:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 999 1 ffff 100 0 0 10 0\n";
    let items = run(uac(&[(SS_ANP, ss), (LSOF, lsof), (TCP, tcp)]));
    let rs = records(&items);
    assert_eq!(rs.len(), 1);
    assert_eq!(rs[0].field_as_u64(SOURCE_PORT), Some(22));
}

#[test]
fn an_ss_file_with_only_unix_sockets_does_not_count_as_having_rows() {
    let ss = "Netid State Recv-Q Send-Q Local Address:Port Peer Address:Port Process\n\
u_str ESTAB 0 0 /run/x.sock 12345 * 12346 users:((\"a\",pid=1,fd=2))\n";
    let lsof = "COMMAND PID USER FD TYPE DEVICE SIZE/OFF NODE NAME\n\
nginx 5 33 3u IPv4 999 0t0 TCP *:8080 (LISTEN)\n";
    let items = run(uac(&[(SS_ANP, ss), (LSOF, lsof)]));
    let rs = records(&items);
    assert_eq!(rs.len(), 1);
    assert_eq!(
        rs[0].field_as_str("linux.sockets.source"),
        Some("lsof_-nPli.txt")
    );
    assert_eq!(rs[0].field_as_str(PROCESS_NAME), Some("nginx"));
    assert_eq!(rs[0].field_as_u64(USER_ID), Some(33));
    assert!(rs[0].field(USER_NAME).is_none());
}

#[test]
fn proc_net_rows_get_program_pid_and_user_from_lsof_by_inode() {
    let tcp = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n\
   0: 0A0200C0:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 15003 1 ffff 100 0 0 10 0\n\
   1: 0A0200C0:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000    33        0 17596 1 ffff 100 0 0 10 0\n\
   2: 0A0200C0:2328 00000000:0000 0A 00000000:00000000 00:00000000 00000000    33        0 777 1 ffff 100 0 0 10 0\n";
    let tcp6 = "  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n\
   0: 00000000000000000000000000000000:0050 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 18000 1 ffff 100 0 0 10 0\n";
    let udp = "   sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops\n\
  964: 3500007F:0035 00000000:0000 07 00000000:00000000 00:00000000 00000000   992        0 14159 2 ffff 0\n";
    let lsof = "COMMAND PID USER FD TYPE DEVICE SIZE/OFF NODE NAME\n\
sshd 812 0 3u IPv4 15003 0t0 TCP 192.0.2.10:22 (LISTEN)\n\
apache2 1371 33 4u IPv6 18000 0t0 TCP *:80 (LISTEN)\n\
apache2 1376 33 4u IPv6 18000 0t0 TCP *:80 (LISTEN)\n";
    let items = run(uac(&[(TCP, tcp), (TCP6, tcp6), (UDP, udp), (LSOF, lsof)]));
    let rs = records(&items);
    assert_eq!(errors(&items), Vec::<String>::new());
    // tcp: ssh (1, joined), 8080 (no lsof row), 9000 (none); tcp6: apache2 x2; udp: one.
    let key = |r: &&ForensicData| (r.field_as_u64(SOURCE_PORT), r.field_as_u64(PROCESS_PID));
    let got: Vec<_> = rs.iter().map(key).collect();
    assert_eq!(
        got,
        vec![
            (Some(22), Some(812)),
            (Some(8080), None),
            (Some(9000), None),
            (Some(80), Some(1371)),
            (Some(80), Some(1376)),
            (Some(53), None),
        ]
    );
    assert_eq!(rs[0].field_as_str(PROCESS_NAME), Some("sshd"));
    assert_eq!(rs[0].field_as_u64("linux.sockets.inode"), Some(15003));
    assert_eq!(rs[0].field_as_u64(USER_ID), Some(0));
    let joined = |r: &ForensicData| -> Vec<String> {
        match r.field("linux.sockets.joined") {
            Some(Field::Array(a)) => a.iter().map(|t| t.to_string()).collect(),
            _ => vec![],
        }
    };
    assert_eq!(
        joined(rs[0]),
        vec!["pid<-lsof_-nPli.txt", "program<-lsof_-nPli.txt"]
    );
    assert!(joined(rs[1]).is_empty());
    assert_eq!(
        rs[0].field_as_str("linux.sockets.source"),
        Some("proc_net_tcp.txt")
    );
    assert_eq!(rs[5].field_as_str("network.state"), Some("UNCONN"));
}

#[test]
fn lsof_alone_gives_rows_and_the_same_socket_twice_once() {
    let lsof = "COMMAND PID USER FD TYPE DEVICE SIZE/OFF NODE NAME\n\
sshd 812 0 3u IPv4 15003 0t0 TCP *:22 (LISTEN)\n\
sshd 812 0 4u IPv4 15003 0t0 TCP *:22 (LISTEN)\n\
sshd 900 0 3u IPv4 15003 0t0 TCP *:22 (LISTEN)\n\
bad line\n";
    let items = run(uac(&[(LSOF, lsof)]));
    assert_eq!(records(&items).len(), 2);
    let errs = errors(&items);
    assert_eq!(errs.len(), 1, "{errs:?}");
    assert!(errs[0].contains("line 5"), "{}", errs[0]);
}

#[test]
fn a_bad_line_is_an_error_and_the_file_goes_on() {
    let ss = "Netid State Recv-Q Send-Q Local Address:Port Peer Address:Port Process\n\
tcp LISTEN 0 128 192.0.2.10:22 0.0.0.0:*\n\
\n\
tcp LISTEN 0 128 not-an-address 0.0.0.0:*\n\
\tbpf filter (12):  0x20 0 0 0\n\
tcp LISTEN 0 128 192.0.2.10:23 0.0.0.0:*\n";
    let items = run(uac(&[(SS_ANP, ss)]));
    assert_eq!(records(&items).len(), 2);
    let errs = errors(&items);
    assert_eq!(errs.len(), 1, "{errs:?}");
    assert!(errs[0].contains("line 4"), "{}", errs[0]);
}

#[test]
fn a_collection_without_socket_files_or_a_plain_tree_gives_nothing() {
    assert!(run(uac(&[])).is_empty());
    let plain = InMemoryVirtualFileSystem::new().with_file("etc/os-release", "ID=debian\n");
    assert!(run(plain).is_empty());
}

#[test]
fn a_one_megabyte_line_is_one_record_with_the_oversized_name_named() {
    let name = "a".repeat(1_000_000);
    let ss = format!(
        "tcp LISTEN 0 128 192.0.2.10:22 0.0.0.0:* users:((\"{name}\",pid=812,fd=3))\n\
tcp LISTEN 0 128 192.0.2.10:23 0.0.0.0:*\n"
    );
    let items = run(uac(&[(SS_ANP, &ss)]));
    let rs = records(&items);
    assert_eq!(rs.len(), 2, "{:?}", errors(&items));
    assert_eq!(rs[0].field_as_u64(PROCESS_PID), Some(812));
    assert!(rs[0].field(PROCESS_NAME).is_none());
    assert!(rs[0].field("linux.sockets.bad_fields").is_some());
    assert!(rs[0].field("linux.sockets.truncated").is_none());
}

#[test]
fn a_line_cut_at_the_cap_is_flagged_in_its_records() {
    let mut ss =
        String::from("tcp LISTEN 0 128 192.0.2.10:22 0.0.0.0:* users:((\"sshd\",pid=812,fd=3)");
    while ss.len() <= MAX_LINE_BYTES + 10 {
        ss.push_str(",(\"sshd\",pid=812,fd=3)");
    }
    ss.push_str(")\ntcp LISTEN 0 128 192.0.2.10:23 0.0.0.0:*\n");
    let items = run(uac(&[(SS_ANP, &ss)]));
    let rs = records(&items);
    // The cut line still gives its rows (at most the per-line user cap), then the next line.
    assert!(
        rs.len() >= 2 && rs.len() <= MAX_USERS_PER_LINE + 1,
        "{}",
        rs.len()
    );
    let first = rs[0];
    assert_eq!(first.field_as_bool("linux.sockets.truncated"), Some(true));
    // The last record is the next, uncut line.
    let last = rs[rs.len() - 1];
    assert_eq!(last.field_as_u64(SOURCE_PORT), Some(23));
    assert!(last.field("linux.sockets.truncated").is_none());
}

#[test]
fn users_past_the_per_line_cap_are_flagged() {
    let mut line = String::from("tcp LISTEN 0 128 192.0.2.10:22 0.0.0.0:* users:(");
    for i in 0..MAX_USERS_PER_LINE + 5 {
        if i > 0 {
            line.push(',');
        }
        line.push_str(&format!("(\"w\",pid={},fd=3)", i + 1));
    }
    line.push(')');
    let parsed = parse_ss_rows(&line, "").unwrap();
    assert_eq!(parsed.rows.len(), MAX_USERS_PER_LINE);
    assert!(parsed.users_cut);
}

#[test]
fn records_past_the_cap_are_counted_in_one_error() {
    let mut ss = String::new();
    for port in 1..=5 {
        ss.push_str(&format!("tcp LISTEN 0 128 192.0.2.10:{port} 0.0.0.0:*\n"));
    }
    let items = run_with(
        uac(&[(SS_ANP, &ss)]),
        SocketsParserFactory::new().with_max_records(2),
    );
    assert_eq!(records(&items).len(), 2);
    let errs = errors(&items);
    assert_eq!(errs.len(), 1, "{errs:?}");
    assert!(errs[0].contains("3 "), "{}", errs[0]);
}

#[test]
fn sockets_past_the_dedup_cap_are_emitted_flagged_not_dropped() {
    let ss = "tcp LISTEN 0 128 192.0.2.10:1 0.0.0.0:*\n\
tcp LISTEN 0 128 192.0.2.10:2 0.0.0.0:*\n\
tcp LISTEN 0 128 192.0.2.10:1 0.0.0.0:*\n\
tcp LISTEN 0 128 192.0.2.10:2 0.0.0.0:*\n";
    let items = run_with(
        uac(&[(SS_ANP, ss)]),
        SocketsParserFactory::new().with_max_keys(1),
    );
    let rs = records(&items);
    // :1 fills the set; :1 again is a duplicate; :2 (twice) cannot be remembered, so both are kept.
    assert_eq!(rs.len(), 3);
    assert!(rs[0].field("linux.sockets.undeduped").is_none());
    assert_eq!(rs[1].field_as_bool("linux.sockets.undeduped"), Some(true));
    assert_eq!(rs[2].field_as_bool("linux.sockets.undeduped"), Some(true));
    assert_eq!(errors(&items).len(), 1);
}

#[test]
fn invalid_utf8_in_a_name_is_flagged_lossy() {
    let mut bytes = b"tcp LISTEN 0 128 192.0.2.10:22 0.0.0.0:* users:((\"ss".to_vec();
    bytes.push(0xff);
    bytes.extend_from_slice(b"h\",pid=812,fd=3))\n");
    let vfs = InMemoryVirtualFileSystem::new()
        .with_file("uac.log", LOG.to_string())
        .with_file("[root]/etc/os-release", "ID=debian\n")
        .with_file(SS_ANP, bytes);
    let items = run(vfs);
    let rs = records(&items);
    assert_eq!(rs.len(), 1);
    assert_eq!(rs[0].field_as_bool("linux.sockets.lossy"), Some(true));
}

#[test]
fn it_is_registered_with_the_collector_parsers_not_the_standard_ones() {
    let standard: Vec<String> = frnsc_linux::standard_parsers()
        .iter()
        .map(|p| p.descriptor().id.to_string())
        .collect();
    assert!(
        !standard.iter().any(|i| i == "linux.sockets"),
        "{standard:?}"
    );
    let ids: Vec<String> = frnsc_linux::collector_parsers()
        .iter()
        .map(|p| p.descriptor().id.to_string())
        .collect();
    assert!(ids.iter().any(|i| i == "linux.sockets"), "{ids:?}");
}

/// Counts only; nothing of the sample is printed or stored. Set `FRNSC_LINUX_UAC_SAMPLE` to a UAC folder.
#[test]
fn real_uac_socket_lists_parse_without_errors() {
    let Ok(root) = std::env::var("FRNSC_LINUX_UAC_SAMPLE") else {
        eprintln!("skipped: FRNSC_LINUX_UAC_SAMPLE unset");
        return;
    };
    let dir = std::path::Path::new(&root).join("live_response/network");
    // Internet rows of ss_-anp.txt: lines whose first word is a tcp/udp-like netid.
    let anp = std::fs::read_to_string(dir.join("ss_-anp.txt")).unwrap_or_default();
    let inet_lines = anp
        .lines()
        .filter(|l| {
            l.split_whitespace()
                .next()
                .is_some_and(|w| matches!(w, "tcp" | "udp" | "raw" | "icmp6" | "mptcp"))
        })
        .count();
    if !anp.is_empty() {
        assert!(inet_lines > 0, "the sample has no ss internet rows");
    }
    let vfs = ChRootFileSystem::new(root.clone(), Arc::new(StdVirtualFS::new()));
    let items = run(vfs);
    let rs = records(&items);
    assert!(
        errors(&items).is_empty(),
        "{} error(s)",
        errors(&items).len()
    );
    let mut per_source = std::collections::BTreeMap::new();
    for r in &rs {
        *per_source
            .entry(
                r.field_as_str("linux.sockets.source")
                    .unwrap_or("")
                    .to_string(),
            )
            .or_insert(0usize) += 1;
    }
    let mut keys = std::collections::HashSet::new();
    for r in &rs {
        let key = (
            r.field_as_str(NETWORK_TRANSPORT).map(str::to_string),
            r.field_as_ip(SOURCE_IP).map(|i| i.to_string()),
            r.field_as_u64(SOURCE_PORT),
            r.field_as_ip(DESTINATION_IP).map(|i| i.to_string()),
            r.field_as_u64(DESTINATION_PORT),
            r.field_as_u64(PROCESS_PID),
        );
        assert!(keys.insert(key), "a socket was emitted twice");
        assert!(r.field(TIMESTAMP).is_none());
    }
    let with_pid = rs.iter().filter(|r| r.field(PROCESS_PID).is_some()).count();
    eprintln!(
        "ss_inet_lines={inet_lines} records={} unique={} with_pid={with_pid} per_source={per_source:?}",
        rs.len(),
        keys.len()
    );
    assert!(!rs.is_empty());
}

const HEADER_TCP: &str = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n";

fn tcp_row(local: &str, remote: &str, state: &str, uid: u32, inode: u64) -> String {
    format!("   0: {local} {remote} {state} 00000000:00000000 00:00000000 00000000 {uid:5}        0 {inode} 1 ffff 100 0 0 10 0\n")
}

#[test]
fn identical_tuples_with_different_inodes_are_two_sockets() {
    // SO_REUSEPORT: two listeners, same address, no holder known.
    let tcp = format!(
        "{HEADER_TCP}{}{}",
        tcp_row("0A0200C0:1F90", "00000000:0000", "0A", 0, 111),
        tcp_row("0A0200C0:1F90", "00000000:0000", "0A", 0, 222)
    );
    let items = run(uac(&[(TCP, &tcp)]));
    let rs = records(&items);
    assert_eq!(rs.len(), 2, "{:?}", errors(&items));
    assert_eq!(rs[0].field_as_u64("linux.sockets.inode"), Some(111));
    assert_eq!(rs[1].field_as_u64("linux.sockets.inode"), Some(222));
    // The same socket (same inode) repeated within one file is still one.
    let twice = format!(
        "{tcp}{}",
        tcp_row("0A0200C0:1F90", "00000000:0000", "0A", 0, 111)
    );
    assert_eq!(records(&run(uac(&[(TCP, &twice)]))).len(), 2);
    // ss -e rows carry ino: and the same socket across ss files dedups.
    let anp = "tcp LISTEN 0 128 192.0.2.10:22 0.0.0.0:* users:((\"sshd\",pid=1,fd=3)) ino:15\n";
    let tanp = "LISTEN 0 128 192.0.2.10:22 0.0.0.0:* users:((\"sshd\",pid=1,fd=3)) ino:15\n";
    assert_eq!(
        records(&run(uac(&[(SS_ANP, anp), (SS_TANP, tanp)]))).len(),
        1
    );
}

#[test]
fn the_common_comm_imitating_a_tuple_end_does_not_set_the_pid() {
    let r = parse_ss_line(
        "tcp ESTAB 0 0 192.0.2.1:1 192.0.2.2:2 users:((\"x\",pid=1,fd=3)\",pid=7,fd=3))",
    )
    .unwrap();
    // The common imitation is handled: the tuple that closes the list is the real one and the quote
    // in the name is flagged. (A crafted name can still add a row to the list.)
    assert_eq!(r.pid, Some(7));
    assert_eq!(r.program.as_deref(), Some("x\",pid=1,fd=3)"));
    assert!(r.bad_fields.contains(&"program_quote"));
    // A list that never closes cleanly is flagged, not trusted.
    let r = parse_ss_line("tcp ESTAB 0 0 192.0.2.1:1 192.0.2.2:2 users:((\"x\",pid=1,fd=3)junk")
        .unwrap();
    assert!(r.bad_fields.contains(&"users"));
}

#[test]
fn hex_fields_are_strict() {
    for bad in [
        "   0: 0A0200C0:+123 00000000:0000 0A 0:0 0:0 0 0 0 1",
        "   0: 0A0200C0:0016 00000000:0000 +A 0:0 0:0 0 0 0 1",
        "   0: +A0200C0:0016 00000000:0000 0A 0:0 0:0 0 0 0 1",
    ] {
        assert!(parse_proc_net_line("tcp", bad).is_err(), "{bad}");
    }
}

#[test]
fn v4_mapped_addresses_are_flagged_and_kept_as_printed() {
    let ss = "tcp ESTAB 0 0 [::ffff:192.0.2.1]:22 [::ffff:198.51.100.2]:4000\n\
tcp ESTAB 0 0 [2001:db8::1]:22 198.51.100.2:4000\n";
    let items = run(uac(&[(SS_ANP, ss)]));
    let rs = records(&items);
    assert_eq!(rs.len(), 2);
    assert_eq!(rs[0].field_as_bool("linux.sockets.v4_mapped"), Some(true));
    assert_eq!(
        ip_field(rs[0], SOURCE_IP).as_deref(),
        Some("::ffff:192.0.2.1")
    );
    assert!(rs[1].field("linux.sockets.v4_mapped").is_none());
    // /proc/net/tcp6: ::ffff:192.0.2.10 is mapped; the same tail with a non-zero middle word is not.
    let tcp6 = format!(
        "{HEADER_TCP}{}{}",
        tcp_row(
            "0000000000000000FFFF00000A0200C0:0016",
            "00000000000000000000000000000000:0000",
            "0A",
            0,
            5
        ),
        tcp_row(
            "0000000001000000FFFF00000A0200C0:0017",
            "00000000000000000000000000000000:0000",
            "0A",
            0,
            6
        )
    );
    let items = run(uac(&[(TCP6, &tcp6)]));
    let rs = records(&items);
    assert_eq!(rs.len(), 2, "{:?}", errors(&items));
    assert_eq!(rs[0].field_as_bool("linux.sockets.v4_mapped"), Some(true));
    assert!(rs[1].field("linux.sockets.v4_mapped").is_none());
}

#[test]
fn ports_zero_and_out_of_range() {
    assert_eq!(
        parse_ss_line("tcp LISTEN 0 0 192.0.2.1:0 0.0.0.0:*")
            .unwrap()
            .local
            .port,
        Some(0)
    );
    assert!(matches!(
        parse_ss_line("tcp LISTEN 0 0 192.0.2.1:70000 0.0.0.0:*"),
        Err(SocketError::BadEndpoint(_))
    ));
    assert!(matches!(
        parse_lsof_line("x 1 0 3u IPv4 5 0t0 TCP 192.0.2.1:65536 (LISTEN)"),
        Err(SocketError::BadEndpoint(_))
    ));
    let row = "   0: 0A0200C0:0000 00000000:0000 0A 0:0 0:0 0 0 0 1";
    assert_eq!(parse_proc_net_line("tcp", row).unwrap().local.port, Some(0));
}

#[test]
fn an_lsof_device_that_is_not_an_inode_is_flagged() {
    let r = parse_lsof_line("sshd 812 0 3u IPv4 0xffff8b82 0t0 TCP *:22 (LISTEN)").unwrap();
    assert_eq!(r.inode, None);
    assert!(r.bad_fields.contains(&"inode"));
    let ok = parse_lsof_line("sshd 812 0 3u IPv4 15003 0t0 TCP *:22 (LISTEN)").unwrap();
    assert!(ok.bad_fields.is_empty());
}

#[test]
fn an_ss_file_without_netid_or_transport_flags_has_no_transport() {
    let anp = "State Recv-Q Send-Q Local Address:Port Peer Address:Port\n\
LISTEN 0 128 192.0.2.10:22 0.0.0.0:*\n";
    let tanp = "State Recv-Q Send-Q Local Address:Port Peer Address:Port\n\
LISTEN 0 128 192.0.2.10:22 0.0.0.0:*\n";
    let items = run(uac(&[(SS_ANP, anp), (SS_TANP, tanp)]));
    let rs = records(&items);
    // -anp says nothing about the transport; -tanp says tcp: they are not the same socket row.
    assert_eq!(rs.len(), 2);
    assert!(rs[0].field(NETWORK_TRANSPORT).is_none());
    assert_eq!(rs[1].field_as_str(NETWORK_TRANSPORT), Some("tcp"));
}

#[test]
fn the_holders_of_one_inode_are_capped_and_the_loss_is_counted() {
    let tcp = format!(
        "{HEADER_TCP}{}",
        tcp_row("0A0200C0:0050", "00000000:0000", "0A", 0, 18000)
    );
    let mut lsof = String::from("COMMAND PID USER FD TYPE DEVICE SIZE/OFF NODE NAME\n");
    for pid in 1..=6 {
        lsof.push_str(&format!(
            "w {pid} 33 4u IPv4 18000 0t0 TCP 192.0.2.10:80 (LISTEN)\n"
        ));
    }
    let items = run_with(
        uac(&[(TCP, &tcp), (LSOF, &lsof)]),
        SocketsParserFactory::new().with_max_holders(2),
    );
    let rs = records(&items);
    assert_eq!(rs.len(), 2);
    let errs = errors(&items);
    assert_eq!(errs.len(), 1, "{errs:?}");
    assert!(errs[0].contains("4 lsof row(s)"), "{}", errs[0]);
}

#[test]
fn the_record_cap_is_checked_before_a_joined_row_is_expanded() {
    // Two /proc/net rows share an inode with three holders: six rows, a cap of five.
    let tcp = format!(
        "{HEADER_TCP}{}{}",
        tcp_row("0A0200C0:0050", "00000000:0000", "0A", 0, 18000),
        tcp_row("0A0200C0:0051", "00000000:0000", "0A", 0, 18000)
    );
    let mut lsof = String::from("COMMAND PID USER FD TYPE DEVICE SIZE/OFF NODE NAME\n");
    for pid in 1..=3 {
        lsof.push_str(&format!(
            "w {pid} 33 4u IPv4 18000 0t0 TCP 192.0.2.10:80 (LISTEN)\n"
        ));
    }
    lsof.push_str("w 9 33 4u IPv4 18001 0t0 TCP 192.0.2.10:81 (LISTEN)\n");
    let items = run_with(
        uac(&[(TCP, &tcp), (LSOF, &lsof)]),
        SocketsParserFactory::new().with_max_records(5),
    );
    assert_eq!(records(&items).len(), 5);
    let errs = errors(&items);
    assert!(
        errs.iter().any(|e| e.contains("1 line(s) or record(s)")),
        "{errs:?}"
    );
}

#[test]
fn lsof_errors_are_reported_once_whether_it_joins_or_is_the_base() {
    let lsof = "COMMAND PID USER FD TYPE DEVICE SIZE/OFF NODE NAME\n\
sshd 812 0 3u IPv4 15003 0t0 TCP *:22 (LISTEN)\n\
bad line\n";
    // /proc/net is the base: the lsof parse error is still reported.
    let tcp = format!(
        "{HEADER_TCP}{}",
        tcp_row("0A0200C0:0016", "00000000:0000", "0A", 0, 15003)
    );
    let items = run(uac(&[(TCP, &tcp), (LSOF, lsof)]));
    assert_eq!(records(&items).len(), 1);
    let errs = errors(&items);
    assert_eq!(errs.len(), 1, "{errs:?}");
    assert!(errs[0].contains("line 3"), "{}", errs[0]);
    // /proc/net has nothing: lsof becomes the base and its error is not repeated.
    let items = run(uac(&[(TCP, HEADER_TCP), (LSOF, lsof)]));
    assert_eq!(records(&items).len(), 1);
    assert_eq!(errors(&items).len(), 1, "{:?}", errors(&items));
}

#[test]
fn the_lsof_holders_map_has_a_byte_budget() {
    let tcp = format!(
        "{HEADER_TCP}{}",
        tcp_row("0A0200C0:0050", "00000000:0000", "0A", 0, 18000)
    );
    let lsof = "COMMAND PID USER FD TYPE DEVICE SIZE/OFF NODE NAME\n\
w 1 33 4u IPv4 18000 0t0 TCP 192.0.2.10:80 (LISTEN)\n";
    // A budget of one byte holds no holder: the row is not joined and one error counts it.
    let items = run_with(
        uac(&[(TCP, &tcp), (LSOF, lsof)]),
        SocketsParserFactory::new().with_max_join_bytes(1),
    );
    let rs = records(&items);
    assert_eq!(rs.len(), 1);
    assert!(rs[0].field("process.pid").is_none());
    let errs = errors(&items);
    assert_eq!(errs.len(), 1, "{errs:?}");
    assert!(errs[0].contains("byte"), "{errs:?}");
    // The default budget joins it.
    let items = run(uac(&[(TCP, &tcp), (LSOF, lsof)]));
    assert_eq!(records(&items)[0].field_as_u64("process.pid"), Some(1));
}

#[test]
fn an_lsof_user_word_over_256_bytes_is_flagged_not_cut() {
    let long = "u".repeat(300);
    let line = format!("w 1 {long} 4u IPv4 18000 0t0 TCP 192.0.2.10:80 (LISTEN)");
    let r = parse_lsof_line(&line).unwrap();
    assert!(r.user.is_none() && r.uid.is_none());
    assert!(r.bad_fields.contains(&"user"));
    let ok = parse_lsof_line("w 1 www 4u IPv4 18000 0t0 TCP 192.0.2.10:80 (LISTEN)").unwrap();
    assert_eq!(ok.user.as_deref(), Some("www"));
}

#[test]
fn an_lsof_node_word_that_is_not_a_known_protocol_is_not_an_internet_socket() {
    let huge = "T".repeat(1 << 20);
    let line = format!("w 1 33 4u IPv4 18000 0t0 {huge} 192.0.2.10:80 (LISTEN)");
    assert_eq!(parse_lsof_line(&line), Err(SocketError::NotInternet));
    // Through the parser: no record and no error, and the file goes on.
    let lsof = format!(
        "COMMAND PID USER FD TYPE DEVICE SIZE/OFF NODE NAME\n{line}\nw 2 33 4u IPv4 18001 0t0 TCP 192.0.2.10:81 (LISTEN)\n"
    );
    let items = run(uac(&[(LSOF, &lsof)]));
    assert_eq!(records(&items).len(), 1, "{:?}", errors(&items));
    assert!(errors(&items).is_empty());
    for known in ["TCP", "UDP", "UDPLITE", "SCTP", "DCCP", "RAW"] {
        let l = format!("w 1 33 4u IPv4 18000 0t0 {known} 192.0.2.10:80");
        assert_eq!(parse_lsof_line(&l).unwrap().proto, known.to_lowercase());
    }
}
