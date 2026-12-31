//! Worker routing of `HttpPacketProcessor`. `hash_connection` is tested in the shared code.

use huginn_net_http::HttpPacketProcessor;
use huginn_net_http::packet_hash::hash_connection;
use huginn_net_http::shared::link::{Frame, LinkType};
use huginn_net_http::shared::pool::Processor;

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

/// Worker index out of four.
fn worker(packet: &Frame) -> Option<usize> {
    HttpPacketProcessor::route(packet)?.checked_rem(4)
}

#[test]
fn test_route_is_the_connection_hash() {
    let packet = ipv4(([192, 168, 1, 1], 50000), ([10, 0, 0, 1], 443));
    assert_eq!(HttpPacketProcessor::route(&packet), hash_connection(&packet.data, packet.link));
}

#[test]
fn test_both_directions_of_a_connection_reach_the_same_worker() {
    let server = ([10, 0, 0, 1], 443);
    for port in 40000..40256u16 {
        let client = ([192, 168, 1, 1], port);
        assert_eq!(worker(&ipv4(client, server)), worker(&ipv4(server, client)));
    }
}

/// What is accepted has a route, and nothing else has one. A cut off IP header is not known to be
/// something else, so it is an error.
#[test]
fn test_only_tcp_is_accepted_and_routed() {
    let tcp = ipv4(([192, 168, 1, 1], 50000), ([10, 0, 0, 1], 443));
    let with = |change: fn(&mut Vec<u8>)| {
        let mut data = tcp.data.to_vec();
        change(&mut data);
        Frame::new(LinkType::Ethernet, data)
    };
    let cases = [
        ("TCP", with(|_| {}), true),
        ("TCP header cut off", with(|data| data.truncate(14 + 20 + 8)), true),
        ("UDP", with(|data| data[23] = 17), false),
        ("ARP", with(|data| data[13] = 0x06), false),
        ("IP header cut off", with(|data| data.truncate(14 + 8)), true),
        ("empty", with(Vec::clear), false),
    ];
    for (name, packet, expected) in cases {
        assert_eq!(HttpPacketProcessor::accepts(&packet), expected, "{name}");
        assert_eq!(HttpPacketProcessor::route(&packet).is_some(), expected, "{name}");
    }
}
