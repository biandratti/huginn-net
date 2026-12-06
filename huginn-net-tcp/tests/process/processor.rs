use huginn_net_tcp::packet_hash::hash_source_ip;
use huginn_net_tcp::shared::pool::{Outcome, Processor};
use huginn_net_tcp::{
    FilterConfig, HuginnNetTcp, PortFilter, TcpAnalysisResult, TcpPacketProcessor,
};
use pcap_file::pcap::PcapReader;
use std::fs::File;
use std::num::NonZeroUsize;
use std::sync::mpsc;

const SOURCE_PCAP: &str = "../pcap/http-simple-get.pcap";

fn pcap_packets() -> Vec<Vec<u8>> {
    let file = File::open(SOURCE_PCAP).unwrap_or_else(|e| panic!("failed to open pcap: {e}"));
    let mut reader = PcapReader::new(file).unwrap_or_else(|e| panic!("failed to read pcap: {e}"));
    let mut packets = Vec::new();
    while let Some(packet) = reader.next_packet() {
        match packet {
            Ok(packet) => packets.push(packet.data().to_vec()),
            Err(e) => panic!("bad packet in {SOURCE_PCAP}: {e}"),
        }
    }
    packets
}

/// The client SYN, the first packet of `SOURCE_PCAP` (Ethernet + IPv4, port 80).
fn syn_packet() -> Vec<u8> {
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
        || result.mtu.is_some()
        || result.client_uptime.is_some()
        || result.server_uptime.is_some()
}

#[test]
fn test_result_kinds_with_every_feature() {
    assert_eq!(TcpPacketProcessor::PROTOCOL, "tcp");
    assert_eq!(TcpPacketProcessor::RESULT_KINDS, &["syn", "syn_ack", "mtu", "uptime"]);
}

#[test]
fn test_syn_is_a_result_with_its_kinds() {
    let mut processor = TcpPacketProcessor::new(100, None, None);
    match processor.process(&syn_packet()) {
        Ok(Outcome::Result(result)) => {
            assert!(result.syn.is_some());
            let found = kinds(&result);
            assert!(found.contains(&"syn"), "kinds: {found:?}");
            assert_eq!(found.contains(&"mtu"), result.mtu.is_some(), "kinds: {found:?}");
        }
        Ok(Outcome::Nothing) => panic!("SYN reported nothing"),
        Ok(Outcome::Filtered) => panic!("SYN filtered without a filter"),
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
    assert!(matches!(processor.process(&arp), Ok(Outcome::Nothing)));
}

/// A packet that is not TCP has nothing for this analyzer; it is not a processing error.
#[test]
fn test_non_tcp_packet_is_nothing() {
    let mut udp = vec![0u8; 42];
    udp[12] = 0x08; // EtherType IPv4
    udp[14] = 0x45; // version 4, IHL 5
    udp[16..18].copy_from_slice(&28u16.to_be_bytes());
    udp[23] = 0x11; // protocol UDP
    let mut processor = TcpPacketProcessor::new(100, None, None);
    assert!(matches!(processor.process(&udp), Ok(Outcome::Nothing)));
}

/// Packets that carry no fingerprint report `Nothing`; whatever is a result carries at least
/// one kind.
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
            Err(e) => panic!("packet failed: {e}"),
        }
    }
    assert!(results > 0, "no results");
    assert!(results < packets.len(), "every packet reported a result");
}

#[test]
fn test_route_is_the_source_ip_hash() {
    let packet = syn_packet();
    let workers = NonZeroUsize::MIN;
    assert_eq!(TcpPacketProcessor::route(&packet, workers), hash_source_ip(&packet));
}

/// The analyzer sends only results that carry a fingerprint.
#[test]
fn test_sequential_analyzer_sends_no_empty_results() {
    let (sender, receiver) = mpsc::channel();
    HuginnNetTcp::new(100)
        .analyze_pcap(SOURCE_PCAP, sender, None)
        .unwrap_or_else(|e| panic!("analysis failed: {e}"));
    let results: Vec<TcpAnalysisResult> = receiver.try_iter().collect();
    assert!(!results.is_empty());
    assert!(results.iter().all(has_fingerprint), "empty result sent");
}
