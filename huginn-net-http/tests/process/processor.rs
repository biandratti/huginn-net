use huginn_net_http::HttpPacketProcessor;
use huginn_net_http::shared::pool::{Outcome, Processor};
use huginn_net_http::{FilterConfig, HttpAnalysisResult, PortFilter};
use pcap_file::pcap::PcapReader;
use std::fs::File;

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

fn kinds(result: &HttpAnalysisResult) -> Vec<&'static str> {
    let mut kinds = Vec::new();
    HttpPacketProcessor::kinds(result, |index| {
        if let Some(kind) = HttpPacketProcessor::RESULT_KINDS.get(index) {
            kinds.push(*kind);
        }
    });
    kinds
}

fn processor() -> HttpPacketProcessor {
    HttpPacketProcessor::new(100, None, None, None)
}

#[test]
fn test_result_kinds_with_every_feature() {
    assert_eq!(HttpPacketProcessor::PROTOCOL, "http");
    assert_eq!(HttpPacketProcessor::RESULT_KINDS, &["request", "response"]);
}

/// Only the packets that complete a request or a response are results, and each result
/// carries its kind.
#[test]
fn test_only_requests_and_responses_are_results() {
    let mut processor = processor();
    let mut found = Vec::new();
    let packets = pcap_packets();
    for packet in &packets {
        match processor.process(packet) {
            Ok(Outcome::Result(result)) => found.extend(kinds(&result)),
            Ok(Outcome::Nothing) => {}
            Ok(Outcome::Filtered) => panic!("filtered without a filter"),
            Err(e) => panic!("packet failed: {e}"),
        }
    }
    found.sort_unstable();
    assert_eq!(found, vec!["request", "response"]);
}

#[test]
fn test_filter_rejection_is_filtered() {
    let filter = FilterConfig::new().with_port_filter(PortFilter::new().destination(1));
    let mut processor = HttpPacketProcessor::new(100, None, None, Some(filter));
    for packet in pcap_packets() {
        assert!(matches!(processor.process(&packet), Ok(Outcome::Filtered)));
    }
}

#[test]
fn test_non_ip_packet_is_nothing() {
    let mut arp = vec![0u8; 42];
    arp[12] = 0x08;
    arp[13] = 0x06;
    assert!(matches!(processor().process(&arp), Ok(Outcome::Nothing)));
}

/// A packet that is not TCP has nothing for this analyzer; it is not a processing error.
#[test]
fn test_non_tcp_packet_is_nothing() {
    let mut udp = vec![0u8; 42];
    udp[12] = 0x08; // EtherType IPv4
    udp[14] = 0x45; // version 4, IHL 5
    udp[16..18].copy_from_slice(&28u16.to_be_bytes());
    udp[23] = 0x11; // protocol UDP
    assert!(matches!(processor().process(&udp), Ok(Outcome::Nothing)));
}
