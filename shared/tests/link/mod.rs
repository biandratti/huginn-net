//! Link layer tests: where each capture type places the IP packet.

use crate::lib::shared::link::{IpPacket, LinkType, LiveCapture, parse_packet};
use pcap_file::DataLink;
use std::io;

/// IPv4 + TCP ports, from `src`.
fn ipv4(src: [u8; 4]) -> Vec<u8> {
    let mut packet = vec![0u8; 40];
    packet[0] = 0x45;
    packet[9] = 6;
    packet[12..16].copy_from_slice(&src);
    packet
}

/// IPv6 + TCP ports.
fn ipv6() -> Vec<u8> {
    let mut packet = vec![0u8; 60];
    packet[0] = 0x60;
    packet[6] = 6;
    packet
}

/// The link header of a frame that carries `ethertype`.
fn header(link: LinkType, ethertype: [u8; 2]) -> Vec<u8> {
    let (len, at): (usize, usize) = match link {
        LinkType::Ethernet => (14, 12),
        LinkType::LinuxSll => (16, 14),
        LinkType::LinuxSll2 => (20, 0),
        other => panic!("{other:?} has no EtherType"),
    };
    let mut header = vec![0u8; len];
    header[at..at.saturating_add(2)].copy_from_slice(&ethertype);
    header
}

const WITH_ETHERTYPE: [LinkType; 3] = [LinkType::Ethernet, LinkType::LinuxSll, LinkType::LinuxSll2];

#[test]
fn test_link_types_of_a_pcap() {
    let known = [
        (0, LinkType::Null),
        (108, LinkType::Null),
        (1, LinkType::Ethernet),
        (101, LinkType::RawIp),
        (228, LinkType::RawIp),
        (229, LinkType::RawIp),
        (113, LinkType::LinuxSll),
        (276, LinkType::LinuxSll2),
    ];
    for (number, link) in known {
        assert_eq!(LinkType::from_pcap(DataLink::from(number)), Ok(link), "{number}");
    }
}

/// 802.11 with radiotap: an error, not a capture without results.
#[test]
fn test_unsupported_link_type_is_an_error() {
    match LinkType::from_pcap(DataLink::from(127)) {
        Err(e) => assert_eq!(e.to_string(), "unsupported pcap link type 127 (IEEE802_11_RADIOTAP)"),
        Ok(link) => panic!("read as {link:?}"),
    }
}

#[test]
fn test_live_capture_of_an_unknown_interface_is_an_error() {
    match LiveCapture::open("no-such-interface") {
        Err(e) => assert_eq!(e.kind(), io::ErrorKind::NotFound),
        Ok(_) => panic!("opened"),
    }
}

/// `pnet` cuts off what does not fit in its buffer, 4096 bytes by default.
#[test]
fn test_live_capture_reads_the_largest_ip_packet() {
    assert!(LiveCapture::config().read_buffer_size >= usize::from(u16::MAX));
}

#[test]
fn test_ip_packet_after_an_ethertype() {
    for link in WITH_ETHERTYPE {
        for (ethertype, ip) in [([0x08, 0x00], ipv4([10, 0, 0, 1])), ([0x86, 0xDD], ipv6())] {
            let frame = [header(link, ethertype), ip.clone()].concat();
            assert_eq!(link.ip_packet(&frame), Some(ip.as_slice()), "{link:?}");
        }
    }
}

/// The address family of IPv6 is 24, 28 or 30 depending on the system, and its byte order that of
/// the machine that captured.
#[test]
fn test_ip_packet_after_an_address_family() {
    let families = [[2, 0, 0, 0], [0, 0, 0, 2], [24, 0, 0, 0], [28, 0, 0, 0], [30, 0, 0, 0]];
    for family in families {
        for ip in [ipv4([10, 0, 0, 1]), ipv6()] {
            let frame = [family.to_vec(), ip.clone()].concat();
            assert_eq!(LinkType::Null.ip_packet(&frame), Some(ip.as_slice()), "{family:?}");
        }
    }
}

/// Bytes 12 and 13 of an IPv4 packet are the start of its source address: 8.0.x.x looks like the
/// EtherType of IPv4.
#[test]
fn test_raw_ip_from_8_0_is_not_read_as_ethernet() {
    let packet = ipv4([8, 0, 1, 1]);
    assert_eq!(LinkType::RawIp.ip_packet(&packet), Some(packet.as_slice()));
}

/// The first byte of an Ethernet frame is the destination MAC: 0x45 looks like an IPv4 header.
#[test]
fn test_ethernet_without_ip_is_not_read_as_raw_ip() {
    let mut arp = [header(LinkType::Ethernet, [0x08, 0x06]), vec![0u8; 46]].concat();
    arp[0] = 0x45;
    assert_eq!(LinkType::Ethernet.ip_packet(&arp), None);
    assert!(matches!(parse_packet(&arp, LinkType::Ethernet), IpPacket::None));
}

#[test]
fn test_cut_off_frames_have_no_ip_packet() {
    for link in WITH_ETHERTYPE {
        let header = header(link, [0x08, 0x00]);
        for len in 0..=header.len() {
            assert_eq!(link.ip_packet(&header[..len]), None, "{link:?}, {len} bytes");
        }
    }
    for link in [LinkType::RawIp, LinkType::Null] {
        assert_eq!(link.ip_packet(&[]), None);
    }
    // An IP header cut off: there is a packet, but it cannot be parsed.
    let cut = &ipv4([10, 0, 0, 1])[..19];
    assert!(matches!(parse_packet(cut, LinkType::RawIp), IpPacket::None));
}

#[test]
fn test_parse_packet_reads_both_versions() {
    let v4 = ipv4([10, 0, 0, 1]);
    assert!(matches!(parse_packet(&v4, LinkType::RawIp), IpPacket::Ipv4(_)));
    assert!(matches!(parse_packet(&ipv6(), LinkType::RawIp), IpPacket::Ipv6(_)));
}
