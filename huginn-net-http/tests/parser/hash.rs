//! Worker routing of `HttpPacketProcessor`. `hash_connection` is tested in the shared code.

use huginn_net_http::HttpPacketProcessor;
use huginn_net_http::packet_hash::hash_connection;
use huginn_net_http::shared::link::{Frame, LinkType};
use huginn_net_http::shared::pool::Processor;
use std::num::NonZeroUsize;

/// Ethernet + IPv4 + TCP frame with only addresses and ports set.
fn ipv4(src: ([u8; 4], u16), dst: ([u8; 4], u16)) -> Frame {
    let mut packet = vec![0u8; 54];
    packet[12] = 0x08;
    packet[14] = 0x45;
    packet[17] = 40; // total length
    packet[23] = 6;
    packet[26..30].copy_from_slice(&src.0);
    packet[30..34].copy_from_slice(&dst.0);
    packet[34..36].copy_from_slice(&src.1.to_be_bytes());
    packet[36..38].copy_from_slice(&dst.1.to_be_bytes());
    Frame::new(LinkType::Ethernet, packet)
}

fn workers() -> NonZeroUsize {
    NonZeroUsize::new(4).unwrap_or(NonZeroUsize::MIN)
}

fn worker(packet: &Frame) -> usize {
    HttpPacketProcessor::route(packet, workers())
        .checked_rem(workers().get())
        .unwrap_or(0)
}

#[test]
fn test_route_is_the_connection_hash() {
    let packet = ipv4(([192, 168, 1, 1], 50000), ([10, 0, 0, 1], 443));
    assert_eq!(
        Some(HttpPacketProcessor::route(&packet, workers())),
        hash_connection(&packet.data, packet.link)
    );
}

#[test]
fn test_both_directions_of_a_connection_reach_the_same_worker() {
    let server = ([10, 0, 0, 1], 443);
    for port in 40000..40256u16 {
        let client = ([192, 168, 1, 1], port);
        assert_eq!(worker(&ipv4(client, server)), worker(&ipv4(server, client)));
    }
}

#[test]
fn test_packet_without_a_connection_goes_to_worker_0() {
    let mut arp = vec![0u8; 42];
    arp[12] = 0x08;
    arp[13] = 0x06;
    assert_eq!(HttpPacketProcessor::route(&Frame::new(LinkType::Ethernet, arp), workers()), 0);
}
