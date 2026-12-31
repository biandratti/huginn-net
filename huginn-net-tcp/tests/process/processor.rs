use huginn_net_tcp::HuginnNetTcpError;
use huginn_net_tcp::shared::link::{Frame, LinkType};
use huginn_net_tcp::shared::pool::{Outcome, Processor};
use huginn_net_tcp::tcp::{Quirk, QuirkSet};
use huginn_net_tcp::{
    FilterConfig, HuginnNetTcp, Malformed, PortFilter, TcpAnalysisResult, TcpPacketProcessor,
};
use pcap_file::pcap::PcapReader;
use std::fs::File;
use std::sync::mpsc;
use std::time::UNIX_EPOCH;

const SOURCE_PCAP: &str = "../pcap/http-simple-get.pcap";

fn pcap_packets() -> Vec<Frame> {
    let file = File::open(SOURCE_PCAP).unwrap_or_else(|e| panic!("failed to open pcap: {e}"));
    let mut reader = PcapReader::new(file).unwrap_or_else(|e| panic!("failed to read pcap: {e}"));
    let mut packets = Vec::new();
    while let Some(packet) = reader.next_packet() {
        match packet {
            Ok(packet) => packets.push(Frame::new(LinkType::Ethernet, packet.data().to_vec())),
            Err(e) => panic!("bad packet in {SOURCE_PCAP}: {e}"),
        }
    }
    packets
}

/// First packet of `SOURCE_PCAP`: the client SYN.
fn syn_packet() -> Frame {
    match pcap_packets().into_iter().next() {
        Some(packet) => packet,
        None => panic!("{SOURCE_PCAP} is empty"),
    }
}

fn kinds(result: &TcpAnalysisResult) -> Vec<&'static str> {
    let mut kinds = Vec::new();
    TcpPacketProcessor::kinds(result, |index| {
        if let Some(kind) = TcpPacketProcessor::RESULT_KINDS.get(index) {
            kinds.push(*kind);
        }
    });
    kinds
}

fn has_fingerprint(result: &TcpAnalysisResult) -> bool {
    result.syn.is_some()
        || result.syn_ack.is_some()
        || result.client_mtu.is_some()
        || result.server_mtu.is_some()
        || result.client_uptime.is_some()
        || result.server_uptime.is_some()
}

#[test]
fn test_result_kinds_with_every_feature() {
    assert_eq!(TcpPacketProcessor::PROTOCOL, "tcp");
    assert_eq!(
        TcpPacketProcessor::RESULT_KINDS,
        &["syn", "syn_ack", "client_mtu", "server_mtu", "client_uptime", "server_uptime"]
    );
}

#[test]
fn test_syn_is_a_result_with_its_kinds() {
    let mut processor = TcpPacketProcessor::new(100, None, None);
    match processor.process(&syn_packet()) {
        Ok(Outcome::Result(result)) => {
            assert!(result.syn.is_some());
            let found = kinds(&result);
            assert_eq!(found, ["syn", "client_mtu"]);
        }
        Ok(Outcome::Nothing) => panic!("SYN reported nothing"),
        Ok(Outcome::Filtered) => panic!("SYN filtered without a filter"),
        Ok(Outcome::ResultAndError(_, e)) => panic!("packet failed: {e}"),
        Err(e) => panic!("SYN failed: {e}"),
    }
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
    assert!(results > 0, "no results");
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
    assert!(!results.is_empty());
    assert!(results.iter().all(has_fingerprint), "empty result sent");
}

/// A malformed option gives the quirk `bad`, as in p0f, and is kept as sent.
#[test]
fn test_malformed_tcp_option_is_a_quirk() {
    // IPv4 and TCP headers, and 4 bytes of options: an MSS of 1460.
    let mut syn = vec![0u8; 44];
    syn[0] = 0x45;
    syn[3] = 44; // total length
    syn[8] = 64; // TTL
    syn[9] = 6; // TCP
    syn[32] = 6 << 4; // data offset
    syn[33] = 0x02; // SYN
    syn[40..44].copy_from_slice(&[2, 4, 0x05, 0xb4]);
    let mut malformed = syn.clone();
    malformed[41] = 5; // the MSS option is always 4 bytes long

    let broken = Malformed { position: 0, content: vec![2, 5, 0x05, 0xb4] };
    for (packet, expected) in [(syn, vec![]), (malformed, vec![broken])] {
        let mut processor = TcpPacketProcessor::new(100, None, None);
        let sig = match processor.process(&Frame::new(LinkType::RawIp, packet)) {
            Ok(Outcome::Result(result)) => result.syn.map(|syn| syn.sig),
            _ => None,
        }
        .unwrap_or_else(|| panic!("no SYN fingerprint"));
        let signature = sig.to_string();
        assert_eq!(signature.contains("bad"), !expected.is_empty(), "{signature}");
        assert_eq!(sig.malformed, expected);
        assert!(signature.contains(":1460:"), "{signature}");
    }
}

/// IPv6 header, `extension` and a TCP SYN with an MSS of 1440.
fn ipv6_syn(next_header: u8, extension: &[u8]) -> Frame {
    let mut tcp = [0u8; 24];
    tcp[1] = 1; // source port
    tcp[3] = 80; // destination port
    tcp[12] = 6 << 4; // data offset
    tcp[13] = 0x02; // SYN
    tcp[20..24].copy_from_slice(&[2, 4, 0x05, 0xa0]);

    let mut packet = vec![0u8; 40];
    packet[0] = 0x60;
    packet[6] = next_header;
    packet[7] = 64; // hop limit
    packet.extend_from_slice(extension);
    packet.extend_from_slice(&tcp);
    let length = u16::try_from(packet.len().saturating_sub(40)).unwrap_or_else(|e| panic!("{e}"));
    packet[4..6].copy_from_slice(&length.to_be_bytes());
    Frame::new(LinkType::RawIp, packet)
}

#[test]
fn test_ipv6_syn_has_no_ip_options() {
    let packet = ipv6_syn(6, &[]);
    assert!(TcpPacketProcessor::accepts(&packet));

    let mut processor = TcpPacketProcessor::new(100, None, None);
    let syn = match processor.process(&packet) {
        Ok(Outcome::Result(result)) => result.syn,
        _ => None,
    }
    .unwrap_or_else(|| panic!("no SYN fingerprint"));
    assert_eq!(syn.sig.p0f.olen, 0);
    assert_eq!(syn.sig.p0f.mss, Some(1440));
}

/// `olen` is the length of the IPv6 extension headers, as p0f defines it.
#[test]
fn test_ipv6_syn_behind_an_extension_header() {
    // Fragment header of a packet that is whole, next header TCP.
    let packet = ipv6_syn(44, &[6, 0, 0, 0, 0, 0, 0, 1]);
    assert!(TcpPacketProcessor::accepts(&packet));
    assert_eq!(TcpPacketProcessor::route(&packet), TcpPacketProcessor::route(&ipv6_syn(6, &[])));

    let mut processor = TcpPacketProcessor::new(100, None, None);
    let syn = match processor.process(&packet) {
        Ok(Outcome::Result(result)) => result.syn,
        _ => None,
    }
    .unwrap_or_else(|| panic!("no SYN fingerprint"));
    assert_eq!(syn.sig.p0f.olen, 8);
    assert_eq!(syn.sig.p0f.mss, Some(1440));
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

/// An IPv4 SYN with a window of 5472, which is 4 * (1380 - 12).
fn ipv4_syn(options: &[u8]) -> Frame {
    let tcp_len = options.len().saturating_add(20);
    let mut packet = vec![0u8; 20];
    packet[0] = 0x45; // version 4, IHL 5
    packet[3] = tcp_len.saturating_add(20) as u8;
    packet[6] = 0x40; // do not fragment
    packet[8] = 64; // TTL
    packet[9] = 6; // protocol TCP
    packet[12..16].copy_from_slice(&[10, 0, 0, 1]);
    packet[16..20].copy_from_slice(&[192, 0, 2, 1]);
    packet.extend([0x9c, 0x40, 0x00, 0x50]); // ports 40000 and 80
    packet.extend([0, 0, 0, 1, 0, 0, 0, 0]); // sequence and acknowledgement
    packet.extend([((tcp_len / 4) << 4) as u8, 0x02]); // data offset, SYN
    packet.extend(5472u16.to_be_bytes());
    packet.extend([0; 4]); // checksum and urgent pointer
    packet.extend(options);
    Frame::new(LinkType::RawIp, packet)
}

/// The window is only compared with the MSS - 12 when the sender's timestamp, the last one of the
/// packet, was read and is not 0. The signatures are the ones p0f 3.09b prints for these packets.
#[test]
fn test_window_of_a_syn_with_an_odd_timestamp() {
    const MSS: [u8; 4] = [2, 4, 0x05, 0x64]; // 1380
    const ZERO: [u8; 10] = [8, 10, 0, 0, 0, 0, 0, 0, 0, 0];
    const NOT_ZERO: [u8; 10] = [8, 10, 0, 0, 0x30, 0x39, 0, 0, 0, 0];
    let cut = [&MSS[..], &[1, 1], &NOT_ZERO[..6]].concat();
    let zero_first = [&MSS[..], &ZERO, &NOT_ZERO].concat();
    let zero_last = [&MSS[..], &NOT_ZERO, &ZERO].concat();

    for (options, expected) in [
        (cut, "4:64+0:0:1380:5472,0:mss,nop,nop,ts:df,bad:0"),
        (zero_first, "4:64+0:0:1380:mss*4,0:mss,ts,ts:df,ts1-:0"),
        (zero_last, "4:64+0:0:1380:5472,0:mss,ts,ts:df,ts1-:0"),
    ] {
        let mut processor = TcpPacketProcessor::new(100, None, None);
        let signature = match processor.process(&ipv4_syn(&options)) {
            Ok(Outcome::Result(result)) => result.syn.map(|syn| syn.sig.to_string()),
            _ => None,
        };
        assert_eq!(signature.as_deref(), Some(expected));
    }
}

/// The quirks of a SYN over IPv4 (first 20 bytes) or IPv6 (first 40).
fn syn_quirks(ip: &[u8]) -> QuirkSet {
    let tcp = [0, 80, 0, 80, 0, 0, 0, 1, 0, 0, 0, 0, 0x50, 2, 1, 0, 0, 0, 0, 0];
    let frame = Frame::new(LinkType::RawIp, [ip, &tcp].concat());
    match TcpPacketProcessor::new(1, None, None).process(&frame) {
        Ok(Outcome::Result(TcpAnalysisResult { syn: Some(syn), .. })) => syn.sig.p0f.quirks,
        _ => panic!("no SYN"),
    }
}

#[test]
fn test_ecn_is_the_last_two_bits_of_the_type_of_service() {
    for (service, ecn) in [(0, false), (1, true), (2, true), (3, true), (4, false)] {
        let ipv4 = [&[0x45, service, 0, 40, 0, 1, 0, 0, 64, 6], [0; 10].as_slice()].concat();
        assert_eq!(syn_quirks(&ipv4).contains(Quirk::Ecn), ecn, "IPv4, {service}");
        let ipv6 = [&[0x60, service << 4, 0, 0, 0, 20, 6, 64], [0; 32].as_slice()].concat();
        assert_eq!(syn_quirks(&ipv6).contains(Quirk::Ecn), ecn, "IPv6, {service}");
    }
}

#[test]
fn test_the_flag_that_must_be_zero_is_the_first_one() {
    for (flags, must_be_zero) in [(0, false), (0x40, false), (0x80, true)] {
        let ipv4 = [&[0x45, 0, 0, 40, 0, 1, flags, 0, 64, 6], [0; 10].as_slice()].concat();
        assert_eq!(syn_quirks(&ipv4).contains(Quirk::MustBeZero), must_be_zero, "{flags}");
    }
}

/// `packet` with `data` after the TCP header, and its length in the IP header.
fn with_data(packet: &Frame, data: &[u8]) -> Vec<u8> {
    let mut packet = [&packet.data, data].concat();
    let is_ipv4 = packet[0] >> 4 == 4;
    // The one of IPv6 does not count its header.
    let length = packet.len().saturating_sub(if is_ipv4 { 0 } else { 40 }) as u16;
    let field = if is_ipv4 { 2..4 } else { 4..6 };
    packet[field].copy_from_slice(&length.to_be_bytes());
    packet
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
        assert!(whole.is_some());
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
    assert!(matches!(result(&syn), Ok(Some(_))));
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
