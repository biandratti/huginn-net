use huginn_net_tls::TlsPacketProcessor;
use huginn_net_tls::shared::link::{Frame, LinkType};
use huginn_net_tls::shared::pool::{Outcome, Processor};
use huginn_net_tls::{FilterConfig, PortFilter};
use pcap_file::pcap::PcapReader;
use std::fs::File;
use std::sync::Arc;

const SOURCE_PCAP: &str = "../pcap/sigalg-grease.pcap";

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

fn processor(filter: Option<FilterConfig>) -> TlsPacketProcessor {
    TlsPacketProcessor::new(100, filter, Arc::from([]))
}

#[test]
fn test_result_kinds() {
    assert_eq!(TlsPacketProcessor::PROTOCOL.name, "tls");
    assert!(
        TlsPacketProcessor::PROTOCOL
            .result_kinds
            .names()
            .eq(["client_hello"])
    );
}

#[test]
fn test_only_the_client_hello_is_a_result() {
    let mut processor = processor(None);
    let mut results = 0usize;
    for packet in pcap_packets() {
        match processor.process(&packet) {
            Ok(Outcome::Result(output)) => {
                assert_eq!(TlsPacketProcessor::PROTOCOL.result_kinds.count(&output)[0], 1);
                results = results.saturating_add(1);
            }
            Ok(Outcome::Nothing) => {}
            Ok(Outcome::Filtered) => panic!("filtered without a filter"),
            Ok(Outcome::ResultAndError(_, e)) => panic!("packet failed: {e}"),
            Err(e) => panic!("packet failed: {e}"),
        }
    }
    assert_eq!(results, 1);
}

#[test]
fn test_filter_rejection_is_filtered() {
    let filter = FilterConfig::new().with_port_filter(PortFilter::new().destination(1));
    let mut processor = processor(Some(filter));
    for packet in pcap_packets() {
        assert!(matches!(processor.process(&packet), Ok(Outcome::Filtered)));
    }
}

#[test]
fn test_non_ip_packet_is_nothing() {
    let mut arp = vec![0u8; 42];
    arp[12] = 0x08;
    arp[13] = 0x06;
    assert!(matches!(
        processor(None).process(&Frame::new(LinkType::Ethernet, arp)),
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
    assert!(matches!(
        processor(None).process(&Frame::new(LinkType::Ethernet, udp)),
        Ok(Outcome::Nothing)
    ));
}
