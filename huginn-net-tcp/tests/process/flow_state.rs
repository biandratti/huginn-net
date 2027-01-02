//! How a connection is followed: one case per rule of p0f (`flow_dispatch` in `process.c`). What is
//! expected is what p0f 3.09b reports for the same packets, or the difference is explained.
//!
//! What is expected is written for every feature, and only what the enabled ones report is compared.

use huginn_net_tcp::HostRole::{self, Client, Server};
use huginn_net_tcp::shared::link::{Frame, LinkType};
use huginn_net_tcp::shared::pool::{Outcome, Processor};
use huginn_net_tcp::shared::stats::FlowCounts;
use huginn_net_tcp::{TcpAnalysisResult, TcpPacketProcessor};
use std::time::{Duration, SystemTime};

const FIN_ACK: u8 = 0x11;
const RST_ACK: u8 = 0x14;
const SYN: u8 = 0x02;
const SYN_ACK: u8 = 0x12;
const ACK: u8 = 0x10;

/// One packet. The clock of both hosts ticks every millisecond.
#[derive(Clone, Copy)]
struct Packet {
    from: HostRole,
    at_ms: u32,
    flags: u8,
    /// From the initial sequence number.
    sequence: u32,
    mss: Option<u16>,
    data: &'static [u8],
    /// Bytes of data that the capture left out.
    cut: u16,
    client: u16,
    client_port: u16,
}

fn packet(from: HostRole, at_ms: u32, flags: u8, sequence: u32) -> Packet {
    let mss = (flags & SYN != 0).then_some(if from == Client { 1460 } else { 1400 });
    Packet {
        from,
        at_ms,
        flags,
        sequence,
        mss,
        data: &[],
        cut: 0,
        client: 1,
        client_port: 50_000,
    }
}

fn syn(at_ms: u32) -> Packet {
    packet(Client, at_ms, SYN, 0)
}

fn syn_ack(at_ms: u32) -> Packet {
    packet(Server, at_ms, SYN_ACK, 0)
}

/// The next packet of a side, if it has sent no data.
fn ack(from: HostRole, at_ms: u32) -> Packet {
    packet(from, at_ms, ACK, 1)
}

impl Packet {
    fn frame(&self) -> Frame {
        let [high, low] = self.client.to_be_bytes();
        let client = ([10, 0, high, low], self.client_port);
        let server = ([20, 0, 0, 1], 80u16);
        let (source, destination, first_sequence, clock) = match self.from {
            Client => (client, server, 1000u32, 1_000_000u32),
            Server => (server, client, 5000, 9_000_000),
        };
        let mut options = vec![1, 1, 8, 10];
        options.extend_from_slice(&clock.wrapping_add(self.at_ms).to_be_bytes());
        options.extend_from_slice(&[0; 4]);
        if let Some(mss) = self.mss {
            options.extend_from_slice(&[2, 4]);
            options.extend_from_slice(&mss.to_be_bytes());
        }
        let words = (options.len() / 4).saturating_add(5);

        let mut tcp = Vec::new();
        tcp.extend_from_slice(&source.1.to_be_bytes());
        tcp.extend_from_slice(&destination.1.to_be_bytes());
        tcp.extend_from_slice(&first_sequence.wrapping_add(self.sequence).to_be_bytes());
        tcp.extend_from_slice(&[0, 0, 0, 1, (words as u8) << 4, self.flags]);
        tcp.extend_from_slice(&[0xff, 0xff, 0, 0, 0, 0]);
        tcp.extend_from_slice(&options);
        tcp.extend_from_slice(self.data);

        let total = (tcp.len() as u16)
            .saturating_add(20)
            .saturating_add(self.cut);
        let mut ip = vec![0x45, 0];
        ip.extend_from_slice(&total.to_be_bytes());
        ip.extend_from_slice(&[0, 1, 0x40, 0, 64, 6, 0, 0]);
        ip.extend_from_slice(&source.0);
        ip.extend_from_slice(&destination.0);
        ip.extend_from_slice(&tcp);

        let mut frame = Frame::new(LinkType::RawIp, ip);
        frame.received = SystemTime::UNIX_EPOCH
            .checked_add(Duration::from_millis(u64::from(self.at_ms)))
            .unwrap_or_else(|| panic!("time out of range"));
        frame
    }
}

fn process(processor: &mut TcpPacketProcessor, packet: &Packet) -> Option<TcpAnalysisResult> {
    match processor.process(&packet.frame()) {
        Ok(Outcome::Result(result)) => Some(result),
        Ok(_) => None,
        Err(e) => panic!("packet failed: {e}"),
    }
}

/// What is reported for these packets, in order.
fn reported(packets: &[Packet]) -> Vec<String> {
    let mut processor = TcpPacketProcessor::new(1000, None, None);
    let mut reported = Vec::new();
    for packet in packets {
        let Some(result) = process(&mut processor, packet) else {
            continue;
        };
        #[cfg(feature = "syn")]
        reported.extend(result.syn.map(|_| "syn".to_string()));
        #[cfg(feature = "syn-ack")]
        reported.extend(result.syn_ack.map(|_| "syn+ack".to_string()));
        #[cfg(feature = "mtu")]
        for mtu in [result.client_mtu, result.server_mtu].into_iter().flatten() {
            reported.push(format!("{} mtu {}", mtu.role, mtu.mtu));
        }
        #[cfg(feature = "uptime")]
        for uptime in [result.client_uptime, result.server_uptime]
            .into_iter()
            .flatten()
        {
            reported.push(format!("{} uptime {}", uptime.role, uptime.freq));
        }
    }
    reported
}

/// Whether the enabled features report `line`.
fn is_enabled(line: &str) -> bool {
    match line {
        "syn" => cfg!(feature = "syn"),
        "syn+ack" => cfg!(feature = "syn-ack"),
        line if line.contains(" mtu ") => cfg!(feature = "mtu"),
        line if line.contains(" uptime ") => cfg!(feature = "uptime"),
        line => panic!("no feature reports {line}"),
    }
}

/// Checks everything that is reported for `packets`.
fn check_all(packets: &[Packet], expected: &[&str]) {
    let expected: Vec<&str> = expected
        .iter()
        .copied()
        .filter(|line| is_enabled(line))
        .collect();
    assert_eq!(reported(packets), expected);
}

const HANDSHAKE: [&str; 4] = ["syn", "client mtu 1500", "syn+ack", "server mtu 1440"];
const CLIENT_UPTIME: &str = "client uptime 1000";
const SERVER_UPTIME: &str = "server uptime 1000";

/// Checks what is reported after the SYN and the SYN+ACK of a connection.
fn check(packets: &[Packet], uptimes: &[&str]) {
    check_all(packets, &[&HANDSHAKE, uptimes].concat());
}

#[test]
fn test_a_connection_reports_everything_once() {
    check(
        &[
            syn(0),
            syn_ack(10),
            ack(Client, 11),
            ack(Client, 100),
            ack(Server, 200),
            ack(Client, 300),
            ack(Server, 400),
        ],
        &[CLIENT_UPTIME, SERVER_UPTIME],
    );
}

#[test]
fn test_a_syn_sent_again_is_ignored() {
    let packets = [syn(0), syn(1000), syn_ack(1010), ack(Client, 1100), ack(Server, 1200)];
    check(&packets, &[CLIENT_UPTIME, SERVER_UPTIME]);
}

#[test]
fn test_a_syn_ack_sent_again_is_ignored() {
    let packets = [syn(0), syn_ack(10), syn_ack(1010), ack(Client, 1100), ack(Server, 1200)];
    check(&packets, &[CLIENT_UPTIME, SERVER_UPTIME]);
}

#[test]
fn test_a_whole_handshake_sent_again_is_ignored() {
    let packets = [
        syn(0),
        syn_ack(10),
        syn(1000),
        syn_ack(1010),
        ack(Client, 1100),
        ack(Server, 1200),
    ];
    check(&packets, &[CLIENT_UPTIME, SERVER_UPTIME]);
}

/// Another sequence number is another connection on the same ports.
#[test]
fn test_a_new_syn_starts_a_new_connection() {
    let again = Packet { sequence: 70_000, ..syn(500) };
    let packets = [syn(0), syn_ack(10), again, syn_ack(510), ack(Server, 600)];
    check_all(&packets, &[&HANDSHAKE[..], &HANDSHAKE, &[SERVER_UPTIME]].concat());
}

#[test]
fn test_a_syn_ack_of_the_client_is_ignored() {
    let packets = [syn(0), packet(Client, 10, SYN_ACK, 0)];
    check_all(&packets, &["syn", "client mtu 1500"]);
}

/// p0f reports nothing: here the capture may only have the packets of the server.
#[test]
fn test_a_syn_ack_without_its_syn_is_reported_once_without_uptime() {
    let packets = [
        syn_ack(0),
        syn_ack(1000),
        ack(Client, 1100),
        ack(Server, 1200),
        ack(Server, 1300),
    ];
    check_all(&packets, &["syn+ack", "server mtu 1440"]);
}

#[test]
fn test_no_uptime_without_the_syn_ack() {
    let packets = [syn(0), ack(Client, 11), ack(Client, 100), ack(Client, 200)];
    check_all(&packets, &["syn", "client mtu 1500"]);
}

/// After a packet that is missing, that side is not measured. The other one is.
#[test]
fn test_no_uptime_after_a_missing_packet() {
    let packets = [
        syn(0),
        syn_ack(10),
        packet(Client, 100, ACK, 500),
        packet(Client, 150, ACK, 500),
        ack(Server, 200),
    ];
    check(&packets, &[SERVER_UPTIME]);
}

#[test]
fn test_data_sent_again_is_not_measured() {
    let data = |at_ms| Packet { data: b"1234", ..ack(Client, at_ms) };
    check(&[syn(0), syn_ack(10), data(11), data(100)], &[]);
    check(
        &[syn(0), syn_ack(10), data(11), data(100), packet(Client, 300, ACK, 5)],
        &[CLIENT_UPTIME],
    );
}

/// The sequence numbers count the data on the wire, not what the capture kept of it.
#[test]
fn test_uptime_after_data_cut_by_the_capture() {
    let data = Packet { data: b"1234", cut: 996, ..ack(Client, 11) };
    let packets = [syn(0), syn_ack(10), data, packet(Client, 100, ACK, 1001)];
    check(&packets, &[CLIENT_UPTIME]);
}

#[test]
fn test_a_fin_or_rst_ends_the_connection() {
    for flags in [FIN_ACK, RST_ACK] {
        let end = |from, at_ms| packet(from, at_ms, flags, 1);
        check(&[syn(0), syn_ack(10), end(Client, 20), ack(Server, 100), ack(Client, 110)], &[]);
        // It is measured before.
        check(&[syn(0), syn_ack(10), end(Client, 100), end(Server, 150)], &[CLIENT_UPTIME]);
    }
}

/// 30 s since the SYN, with the time of the capture.
#[test]
fn test_a_connection_is_followed_for_30_seconds() {
    check(&[syn(0), syn_ack(10), ack(Client, 30_000)], &[CLIENT_UPTIME]);
    check(&[syn(0), syn_ack(10), ack(Client, 30_001)], &[]);
    // By then it is another connection, even with the same sequence number.
    let packets = [syn(0), syn(30_001)];
    check_all(&packets, &["syn", "client mtu 1500", "syn", "client mtu 1500"]);
}

/// p0f stops when it has read the HTTP, or if the data is not HTTP.
#[test]
fn test_a_connection_is_followed_whatever_it_carries() {
    for data in [
        &b"\x16\x03\x01\x02\x00\x01\x00\x01\xfc\x03\x03\x00\x00\x00\x00\x00"[..],
        b"GET /",
    ] {
        let next = (data.len() as u32).saturating_add(1);
        let packets = [
            syn(0),
            syn_ack(10),
            Packet { data, ..ack(Client, 12) },
            packet(Client, 100, ACK, next),
            ack(Server, 200),
        ];
        check(&packets, &[CLIENT_UPTIME, SERVER_UPTIME]);
    }
}

/// p0f compares a SYN with the one before of the same host. The timestamps of current hosts start
/// at a random number in each connection (RFC 7323, 5.4), so it would not be a clock.
#[test]
fn test_connections_of_a_host_are_not_compared() {
    let other = Packet { client_port: 50_001, ..syn(1000) };
    check_all(&[syn(0), other], &["syn", "client mtu 1500", "syn", "client mtu 1500"]);
}

/// The limit counts connections, not sides.
#[cfg(feature = "uptime")]
#[test]
fn test_as_many_connections_as_the_limit() {
    let mut processor = TcpPacketProcessor::new(100, None, None);
    let mut uptimes = 0u32;
    for step in [syn(0), syn_ack(10), ack(Client, 100), ack(Server, 200)] {
        for client in 1..=100 {
            let result = process(&mut processor, &Packet { client, ..step });
            if result.is_some_and(|r| r.client_uptime.is_some() || r.server_uptime.is_some()) {
                uptimes = uptimes.saturating_add(1);
            }
        }
    }
    assert_eq!(uptimes, 200);
}

/// The MSS of the client, that can be the unit of the window of the server.
#[cfg(feature = "syn-ack")]
#[test]
fn test_the_syn_ack_gets_the_mss_of_the_syn() {
    for (mss, expected) in [(Some(1000), Some(1000)), (Some(0), None), (None, None)] {
        let mut processor = TcpPacketProcessor::new(10, None, None);
        process(&mut processor, &Packet { mss, ..syn(0) });
        let peer_mss = process(&mut processor, &syn_ack(10))
            .and_then(|result| result.syn_ack)
            .unwrap_or_else(|| panic!("no SYN+ACK"))
            .sig
            .p0f
            .peer_mss;
        assert_eq!(peer_mss, expected);
    }
}

fn clients(
    processor: &mut TcpPacketProcessor,
    clients: std::ops::RangeInclusive<u16>,
    step: Packet,
) {
    for client in clients {
        process(processor, &Packet { client, ..step });
    }
}

/// How many of `connections`, whose SYN+ACK did not arrive, had something left to report.
fn pending(connections: u64) -> u64 {
    if cfg!(any(feature = "syn-ack", feature = "mtu", feature = "uptime")) {
        connections
    } else {
        0
    }
}

fn take_counts(processor: &mut TcpPacketProcessor) -> FlowCounts {
    let [counts] = processor.take_counts();
    counts
}

#[test]
fn test_connections_forgotten_before_their_syn_ack_are_counted() {
    let mut processor = TcpPacketProcessor::new(100, None, None);
    clients(&mut processor, 1..=100, syn(0));
    assert_eq!(take_counts(&mut processor).evicted, 0, "there is room for 100");
    clients(&mut processor, 101..=150, syn(0));
    assert_eq!(take_counts(&mut processor).evicted, pending(50));
    assert_eq!(take_counts(&mut processor).evicted, 0, "counted once");
}

/// After the SYN+ACK only the uptimes are left.
#[test]
fn test_connections_forgotten_before_their_uptimes_are_counted() {
    let mut processor = TcpPacketProcessor::new(100, None, None);
    clients(&mut processor, 1..=100, syn(0));
    clients(&mut processor, 1..=100, syn_ack(10));
    clients(&mut processor, 101..=200, syn(20));
    let expected = if cfg!(feature = "uptime") { 100 } else { 0 };
    assert_eq!(take_counts(&mut processor).evicted, expected);
}

#[test]
fn test_connections_forgotten_after_their_uptimes_are_not_counted() {
    let mut processor = TcpPacketProcessor::new(100, None, None);
    for step in [syn(0), syn_ack(10), ack(Client, 100), ack(Server, 200)] {
        clients(&mut processor, 1..=100, step);
    }
    clients(&mut processor, 101..=200, syn(300));
    assert_eq!(take_counts(&mut processor).evicted, 0);
    clients(&mut processor, 201..=201, syn(300));
    assert_eq!(take_counts(&mut processor).evicted, pending(1));
}

/// The age is by capture time.
#[test]
fn test_connections_too_old_are_not_counted() {
    let mut processor = TcpPacketProcessor::new(100, None, None);
    clients(&mut processor, 1..=100, syn(0));
    clients(&mut processor, 101..=150, syn(30_001));
    assert_eq!(take_counts(&mut processor).evicted, 0);
    clients(&mut processor, 151..=250, syn(30_002));
    assert_eq!(
        take_counts(&mut processor).evicted,
        pending(50),
        "the ones that were not too old"
    );
}

#[test]
fn test_copies_of_a_handshake_are_counted() {
    let copies = |packets: &[Packet]| {
        let mut processor = TcpPacketProcessor::new(100, None, None);
        for packet in packets {
            process(&mut processor, packet);
        }
        let counts = take_counts(&mut processor);
        assert_eq!((counts.evicted, counts.incomplete), (0, 0));
        assert_eq!(take_counts(&mut processor).repeated, 0, "counted once");
        counts.repeated
    };
    let new_syn = Packet { sequence: 7, ..syn(20) };
    assert_eq!(copies(&[syn(0), syn_ack(10), ack(Client, 100), ack(Server, 200)]), 0);
    assert_eq!(copies(&[syn(0), syn(10), syn(20)]), 2);
    assert_eq!(copies(&[syn(0), syn_ack(10), syn_ack(20)]), 1);
    assert_eq!(copies(&[syn_ack(10), syn_ack(20)]), 1, "without the SYN");
    assert_eq!(copies(&[syn(0), new_syn]), 0, "another connection");
    assert_eq!(
        copies(&[syn(0), Packet { from: Client, ..syn_ack(10) }]),
        0,
        "not of the server"
    );
}
