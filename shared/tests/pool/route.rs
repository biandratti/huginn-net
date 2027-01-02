//! `hash_connection` tests.

use crate::lib::shared::link::LinkType;
use crate::lib::shared::pool::hash_connection;

/// Hash of an Ethernet frame.
fn hash(frame: &[u8]) -> Option<usize> {
    hash_connection(frame, LinkType::Ethernet)
}

/// Ethernet + IPv4 + TCP (ports only matter).
fn ipv4(src: ([u8; 4], u16), dst: ([u8; 4], u16)) -> Vec<u8> {
    let mut packet = vec![0u8; 54];
    packet[12] = 0x08;
    packet[14] = 0x45;
    packet[17] = 40; // total length
    packet[23] = 6;
    packet[26..30].copy_from_slice(&src.0);
    packet[30..34].copy_from_slice(&dst.0);
    packet[34..36].copy_from_slice(&src.1.to_be_bytes());
    packet[36..38].copy_from_slice(&dst.1.to_be_bytes());
    packet
}

/// Ethernet + IPv6 + TCP (ports only matter).
fn ipv6(src: (u8, u16), dst: (u8, u16)) -> Vec<u8> {
    let mut packet = vec![0u8; 74];
    packet[12] = 0x86;
    packet[13] = 0xDD;
    packet[14] = 0x60;
    packet[19] = 20; // payload length
    packet[20] = 6;
    let prefix = [0x20, 0x01, 0x0d, 0xb8];
    packet[22..26].copy_from_slice(&prefix);
    packet[37] = src.0;
    packet[38..42].copy_from_slice(&prefix);
    packet[53] = dst.0;
    packet[54..56].copy_from_slice(&src.1.to_be_bytes());
    packet[56..58].copy_from_slice(&dst.1.to_be_bytes());
    packet
}

const CLIENT: ([u8; 4], u16) = ([192, 168, 1, 1], 50000);
const SERVER: ([u8; 4], u16) = ([10, 0, 0, 1], 443);

#[test]
fn test_both_directions_of_an_ipv4_connection_hash_the_same() {
    assert_eq!(hash(&ipv4(CLIENT, SERVER)), hash(&ipv4(SERVER, CLIENT)));
}

#[test]
fn test_both_directions_of_an_ipv6_connection_hash_the_same() {
    let (client, server) = ((1, 50000), (2, 443));
    assert_eq!(hash(&ipv6(client, server)), hash(&ipv6(server, client)));
}

#[test]
fn test_connections_of_one_client_spread_over_workers() {
    let mut connections = [0u32; 4];
    for port in 50000..51000u16 {
        let Some(hash) = hash(&ipv4((CLIENT.0, port), SERVER)) else {
            panic!("no connection");
        };
        connections[hash % 4] += 1;
    }
    // 250 each, if it were exact.
    assert!(
        connections
            .iter()
            .all(|worker| (200..=300).contains(worker)),
        "{connections:?}"
    );
}

#[test]
fn test_raw_ip_packet_hashes_like_the_ethernet_one() {
    let framed = ipv4(CLIENT, SERVER);
    assert_eq!(hash_connection(&framed[14..], LinkType::RawIp), hash(&framed));
}

#[test]
fn test_null_datalink_packet_hashes_like_the_ethernet_one() {
    // NULL datalink (macOS loopback and utun): 4-byte header, then IP.
    for framed in [ipv4(CLIENT, SERVER), ipv6((1, 50000), (2, 443))] {
        let mut null = vec![0x1e, 0x00, 0x00, 0x00];
        null.extend_from_slice(&framed[14..]);
        assert!(hash(&framed).is_some());
        assert_eq!(hash_connection(&null, LinkType::Null), hash(&framed));
    }
}

#[test]
fn test_cut_tcp_header_hashes_by_address() {
    let cut = |src, dst| {
        let mut packet = ipv4(src, dst);
        packet.truncate(53); // the last byte of the TCP header is missing
        hash(&packet)
    };
    assert!(cut(CLIENT, SERVER).is_some());
    assert_eq!(cut(CLIENT, SERVER), cut(SERVER, CLIENT));
    assert_ne!(cut(CLIENT, SERVER), cut(([192, 168, 1, 2], 50000), SERVER));
}

#[test]
fn test_packet_that_is_not_tcp_has_no_hash() {
    let mut udp = ipv4(CLIENT, SERVER);
    udp[23] = 17;
    assert_eq!(hash(&udp), None);

    let mut bad_version = ipv4(CLIENT, SERVER);
    bad_version[14] = 0x75;
    assert_eq!(hash(&bad_version), None);

    assert_eq!(hash(&[0u8; 10]), None);
}

/// Many connections, IPv4 and IPv6: none is split between two workers.
#[test]
fn test_no_connection_is_split_between_workers() {
    const WORKERS: usize = 4;
    let worker = |packet: &[u8]| {
        hash(packet)
            .unwrap_or_else(|| panic!("no connection"))
            .checked_rem(WORKERS)
    };
    for i in 0..1000u16 {
        let [hi, lo] = i.to_be_bytes();
        let client = ([192, 168, hi, lo], 40000u16.wrapping_add(i));
        assert_eq!(worker(&ipv4(client, SERVER)), worker(&ipv4(SERVER, client)));
        let client = (lo, 40000u16.wrapping_add(i));
        let server = (1, 443);
        assert_eq!(worker(&ipv6(client, server)), worker(&ipv6(server, client)));
    }
}
