//! `hash_connection`: both directions of a TCP connection hash the same; a packet without a
//! readable TCP connection has no hash.

use crate::lib::shared::route::hash_connection;

/// Ethernet + IPv4 + TCP (ports only matter).
fn ipv4(src: ([u8; 4], u16), dst: ([u8; 4], u16)) -> Vec<u8> {
    let mut packet = vec![0u8; 54];
    packet[12] = 0x08;
    packet[14] = 0x45;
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
    assert_eq!(hash_connection(&ipv4(CLIENT, SERVER)), hash_connection(&ipv4(SERVER, CLIENT)));
}

#[test]
fn test_both_directions_of_an_ipv6_connection_hash_the_same() {
    let (client, server) = ((1, 50000), (2, 443));
    assert_eq!(hash_connection(&ipv6(client, server)), hash_connection(&ipv6(server, client)));
}

#[test]
fn test_connections_of_one_client_spread_over_workers() {
    let workers = 4;
    let mut used = [false; 4];
    for port in 50000..50064u16 {
        let hash = hash_connection(&ipv4((CLIENT.0, port), SERVER));
        let worker = hash
            .unwrap_or_else(|| panic!("no connection"))
            .checked_rem(workers)
            .unwrap_or(0);
        used[worker] = true;
    }
    assert!(used.iter().filter(|&&u| u).count() > 1);
}

#[test]
fn test_raw_ip_packet_hashes_like_the_ethernet_one() {
    let framed = ipv4(CLIENT, SERVER);
    assert_eq!(hash_connection(&framed[14..]), hash_connection(&framed));
}

#[test]
fn test_null_datalink_packet_hashes_like_the_ethernet_one() {
    // NULL datalink (macOS loopback and utun): a 4-byte header, then the IP packet, as
    // `parse_packet` reads it.
    for framed in [ipv4(CLIENT, SERVER), ipv6((1, 50000), (2, 443))] {
        let mut null = vec![0x1e, 0x00, 0x00, 0x00];
        null.extend_from_slice(&framed[14..]);
        assert!(hash_connection(&framed).is_some());
        assert_eq!(hash_connection(&null), hash_connection(&framed));
    }
}

#[test]
fn test_packet_without_a_tcp_connection_has_no_hash() {
    let mut cut = ipv4(CLIENT, SERVER);
    cut.truncate(36); // TCP header cut off before the ports
    assert_eq!(hash_connection(&cut), None);

    let mut udp = ipv4(CLIENT, SERVER);
    udp[23] = 17;
    assert_eq!(hash_connection(&udp), None);

    let mut bad_version = ipv4(CLIENT, SERVER);
    bad_version[14] = 0x75;
    assert_eq!(hash_connection(&bad_version), None);

    assert_eq!(hash_connection(&[0u8; 10]), None);
}

/// Many connections, IPv4 and IPv6: none is split between two workers.
#[test]
fn test_no_connection_is_split_between_workers() {
    const WORKERS: usize = 4;
    let worker = |packet: &[u8]| {
        hash_connection(packet)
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
