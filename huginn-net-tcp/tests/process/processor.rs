use crate::packets::{ipv4_syn, ipv6_syn, with_data};
use huginn_net_tcp::HuginnNetTcpError;
use huginn_net_tcp::shared::link::{Capture, Frame, LinkType, Next, Source};
use huginn_net_tcp::shared::pool::{Outcome, Processor};
use huginn_net_tcp::{
    FilterConfig, HuginnNetTcp, PortFilter, TcpAnalysisResult, TcpPacketProcessor,
};
use std::sync::mpsc;
use std::time::UNIX_EPOCH;

/// One connection, with one result of each kind.
const SOURCE_PCAP: &str = "../pcap/macos_tcp_flags.pcap";
/// Whether a feature that reports something is enabled.
const REPORTS: bool =
    cfg!(any(feature = "syn", feature = "syn-ack", feature = "mtu", feature = "uptime"));

fn pcap_packets() -> Vec<Frame> {
    let mut capture = Capture::file(SOURCE_PCAP).unwrap_or_else(|e| panic!("open failed: {e}"));
    let mut packets = Vec::new();
    loop {
        match capture.next_frame() {
            Ok(Next::Packet(packet)) => packets.push(packet),
            Ok(Next::End) => return packets,
            Ok(_) => {}
            Err(e) => panic!("bad packet in {SOURCE_PCAP}: {e}"),
        }
    }
}

/// First packet of `SOURCE_PCAP`: the client SYN.
fn syn_packet() -> Frame {
    match pcap_packets().into_iter().next() {
        Some(packet) => packet,
        None => panic!("{SOURCE_PCAP} is empty"),
    }
}

/// The kinds of `result`, each one as many times as it has it.
fn kinds(result: &TcpAnalysisResult) -> Vec<&'static str> {
    TcpPacketProcessor::PROTOCOL
        .result_kinds
        .names()
        .zip(TcpPacketProcessor::PROTOCOL.result_kinds.count(result))
        .flat_map(|(kind, count)| (0..count).map(move |_| kind))
        .collect()
}

#[test]
fn test_result_kinds_are_the_ones_of_the_features() {
    assert_eq!(TcpPacketProcessor::PROTOCOL.name, "tcp");
    let expected: Vec<&str> = [
        ("syn", cfg!(feature = "syn")),
        ("syn_ack", cfg!(feature = "syn-ack")),
        ("client_mtu", cfg!(feature = "mtu")),
        ("server_mtu", cfg!(feature = "mtu")),
        ("client_uptime", cfg!(feature = "uptime")),
        ("server_uptime", cfg!(feature = "uptime")),
    ]
    .into_iter()
    .filter_map(|(kind, enabled)| enabled.then_some(kind))
    .collect();
    assert!(
        TcpPacketProcessor::PROTOCOL
            .result_kinds
            .names()
            .eq(expected)
    );
}

#[test]
fn test_syn_is_a_result_with_its_kinds() {
    let found = match TcpPacketProcessor::new(100, None, None).process(&syn_packet()) {
        Ok(Outcome::Result(result)) => kinds(&result),
        Ok(Outcome::Nothing) => Vec::new(),
        Ok(Outcome::Filtered) => panic!("SYN filtered without a filter"),
        Ok(Outcome::ResultAndError(_, e)) => panic!("packet failed: {e}"),
        Err(e) => panic!("SYN failed: {e}"),
    };
    let mut expected = vec!["syn", "client_mtu"];
    expected.retain(|kind| {
        TcpPacketProcessor::PROTOCOL
            .result_kinds
            .names()
            .any(|name| name == *kind)
    });
    assert_eq!(found, expected);
}

#[test]
fn test_filter_rejection_is_filtered() {
    let filter = FilterConfig::new().with_port_filter(PortFilter::new().destination(1));
    let mut processor = TcpPacketProcessor::new(100, None, Some(filter));
    assert!(matches!(processor.process(&syn_packet()), Ok(Outcome::Filtered)));
}

#[test]
fn test_non_ip_packet_is_nothing() {
    let mut arp = vec![0u8; 42];
    arp[12] = 0x08;
    arp[13] = 0x06;
    let mut processor = TcpPacketProcessor::new(100, None, None);
    assert!(matches!(
        processor.process(&Frame::new(LinkType::Ethernet, arp)),
        Ok(Outcome::Nothing)
    ));
}

#[test]
fn test_non_tcp_packet_is_nothing() {
    let mut udp = vec![0u8; 42];
    udp[12] = 0x08; // EtherType IPv4
    udp[14] = 0x45; // version 4, IHL 5
    udp[16..18].copy_from_slice(&28u16.to_be_bytes());
    udp[23] = 0x11; // protocol UDP
    let mut processor = TcpPacketProcessor::new(100, None, None);
    assert!(matches!(
        processor.process(&Frame::new(LinkType::Ethernet, udp)),
        Ok(Outcome::Nothing)
    ));
}

/// Every result carries at least one kind.
#[test]
fn test_only_fingerprints_are_results() {
    let mut processor = TcpPacketProcessor::new(100, None, None);
    let mut results = 0usize;
    let packets = pcap_packets();
    for packet in &packets {
        match processor.process(packet) {
            Ok(Outcome::Result(result)) => {
                assert!(!kinds(&result).is_empty(), "result without a kind: {result:?}");
                results = results.saturating_add(1);
            }
            Ok(Outcome::Nothing) => {}
            Ok(Outcome::Filtered) => panic!("filtered without a filter"),
            Ok(Outcome::ResultAndError(_, e)) => panic!("packet failed: {e}"),
            Err(e) => panic!("packet failed: {e}"),
        }
    }
    assert_eq!(results > 0, REPORTS, "{results} results");
    assert!(results < packets.len(), "every packet reported a result");
}

#[test]
fn test_sequential_analyzer_sends_no_empty_results() {
    let (sender, receiver) = mpsc::channel();
    HuginnNetTcp::new(100)
        .unwrap_or_else(|e| panic!("invalid analyzer: {e}"))
        .analyze_file(SOURCE_PCAP, sender, None)
        .unwrap_or_else(|e| panic!("analysis failed: {e}"));
    let results: Vec<TcpAnalysisResult> = receiver.try_iter().collect();
    assert_eq!(!results.is_empty(), REPORTS);
    // Every field is an `Option`.
    let is_empty = |result: &TcpAnalysisResult| !format!("{result:?}").contains("Some(");
    assert!(!results.iter().any(is_empty), "empty result sent");
}

/// As in IPv4: a fragment is an error. So are extension headers that `olen` cannot count.
#[test]
fn test_ipv6_syn_that_cannot_be_read_is_an_error() {
    let mut options = [0u8; 256];
    options[..2].copy_from_slice(&[6, 31]);
    for packet in [
        ipv6_syn(44, &[6, 0, 0, 1, 0, 0, 0, 1]),
        ipv6_syn(44, &[6, 0, 0, 8, 0, 0, 0, 1]),
        ipv6_syn(60, &options),
    ] {
        assert!(TcpPacketProcessor::accepts(&packet));
        assert!(
            TcpPacketProcessor::new(100, None, None)
                .process(&packet)
                .is_err()
        );
    }
}

/// The printed result of a raw IP packet, if it has one.
fn result(packet: &[u8]) -> Result<Option<String>, HuginnNetTcpError> {
    let frame = Frame { link: LinkType::RawIp, received: UNIX_EPOCH, data: packet.into() };
    TcpPacketProcessor::new(100, None, None)
        .process(&frame)
        .map(|outcome| match outcome {
            Outcome::Result(result) => Some(format!("{result:?}")),
            _ => None,
        })
}

/// With only some of its options, the signature would be the one of another system.
#[test]
fn test_syn_cut_by_the_capture_gives_the_same_or_nothing() {
    let data = b"data in the SYN";
    for syn in [ipv4_syn(&[2, 4, 5, 180, 1, 3, 3, 7]), ipv6_syn(6, &[])] {
        let packet = with_data(&syn, data);
        let whole = result(&packet).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(whole.is_some(), cfg!(any(feature = "syn", feature = "mtu")));
        let headers = syn.data.len();
        for len in 0..packet.len() {
            let cut = result(&packet[..len]);
            if len < headers {
                assert!(!matches!(cut, Ok(Some(_))), "{len} of {headers}: {cut:?}");
            } else {
                assert_eq!(cut.unwrap_or_else(|e| panic!("{e}")), whole, "{len} bytes");
            }
        }
    }
}

/// p0f drops them too (`process.c`).
#[test]
fn test_wrong_header_length_is_an_error() {
    let syn = with_data(&ipv4_syn(&[2, 4, 5, 180]), &[0; 40]);
    let whole = result(&syn).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(whole.is_some(), cfg!(any(feature = "syn", feature = "mtu")));
    let changed = |at: usize, value: u8| {
        let mut packet = syn.clone();
        packet[at] = value;
        packet
    };
    let cases = [
        ("TCP header of 16 bytes", changed(32, 4 << 4)),
        ("TCP header without length", changed(32, 0)),
        ("TCP header longer than the IP packet", changed(3, 40)),
        ("IPv4 header of 16 bytes", changed(0, 0x44)),
    ];
    for (name, packet) in cases {
        assert!(result(&packet).is_err(), "{name}: {:?}", result(&packet));
    }
}

/// p0f drops them too (`process.c`).
#[test]
fn test_flags_that_exclude_each_other_are_an_error() {
    const FIN: u8 = 0x01;
    const SYN: u8 = 0x02;
    const RST: u8 = 0x04;
    const PSH: u8 = 0x08;
    const ACK: u8 = 0x10;
    let with_flags = |flags: u8| {
        let mut packet = ipv4_syn(&[2, 4, 5, 180]).data.to_vec();
        packet[33] = flags;
        result(&packet)
    };
    for flags in [SYN | FIN, SYN | RST, SYN | FIN | ACK, FIN | RST, PSH, 0] {
        match with_flags(flags) {
            Err(HuginnNetTcpError::InvalidTcpFlags(invalid)) => assert_eq!(invalid, flags),
            other => panic!("flags {flags:#04x}: {other:?}"),
        }
    }
    for flags in [SYN, SYN | ACK, SYN | PSH, ACK, FIN | ACK, RST] {
        assert!(with_flags(flags).is_ok(), "flags {flags:#04x}");
    }
}
