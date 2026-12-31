//! What IP packets carry: IPv6 extension headers, fragments and packets without a length.

use crate::lib::shared::link::{IpPacket, LinkType, parse_packet};

const TCP: u8 = 6;
const UDP: u8 = 17;
const HOP_BY_HOP: u8 = 0;
const ROUTING: u8 = 43;
const FRAGMENT: u8 = 44;
const AUTHENTICATION: u8 = 51;
const DESTINATION: u8 = 60;

/// An IPv6 packet: `next` is the first header after the IPv6 one, and `payload` what follows.
fn ipv6(next: u8, payload: &[u8]) -> Vec<u8> {
    let mut packet = vec![0u8; 40];
    packet[0] = 0x60;
    packet[5] = u8::try_from(payload.len()).unwrap_or_else(|e| panic!("too long: {e}"));
    packet[6] = next;
    [packet, payload.to_vec()].concat()
}

/// Protocol, bytes, length, size of the extensions, fragment, later fragment.
type Read = (u8, Vec<u8>, usize, usize, bool, bool);

fn read(packet: &[u8]) -> Read {
    let packet = parse_packet(packet, LinkType::RawIp);
    let payload = packet.payload().unwrap_or_else(|| panic!("not IP"));
    (
        payload.protocol.0,
        payload.data.to_vec(),
        payload.length,
        payload.extensions,
        payload.is_fragment,
        payload.is_later_fragment,
    )
}

#[test]
fn test_ipv6_without_extension_headers() {
    assert_eq!(read(&ipv6(TCP, b"segment")), (TCP, b"segment".to_vec(), 7, 0, false, false));
}

#[test]
fn test_each_ipv6_extension_header() {
    for (extension, header) in [
        (HOP_BY_HOP, vec![TCP, 0, 1, 4, 0, 0, 0, 0]),
        (ROUTING, [vec![TCP, 2], vec![0; 22]].concat()),
        (DESTINATION, [vec![TCP, 1], vec![0; 14]].concat()),
        (AUTHENTICATION, [vec![TCP, 4], vec![0; 22]].concat()),
    ] {
        let packet = ipv6(extension, &[&header, b"segment".as_slice()].concat());
        let expected = (TCP, b"segment".to_vec(), 7, header.len(), false, false);
        assert_eq!(read(&packet), expected, "{extension}");
    }
}

#[test]
fn test_several_ipv6_extension_headers() {
    let headers = [HOP_BY_HOP, DESTINATION, FRAGMENT, DESTINATION, UDP];
    let chain: Vec<u8> = headers[1..]
        .iter()
        .flat_map(|next| [*next, 0, 0, 0, 0, 0, 0, 0])
        .collect();
    let packet = ipv6(HOP_BY_HOP, &[&chain, b"datagram".as_slice()].concat());
    assert_eq!(read(&packet), (UDP, b"datagram".to_vec(), 8, 32, false, false));
}

/// Offset (13 bits), 2 reserved bits to ignore, and whether there are more (RFC 8200, 4.5).
#[test]
fn test_ipv6_fragments() {
    for (flags, is_fragment, is_later_fragment) in [
        ([0x00, 0x00], false, false),
        ([0x00, 0x06], false, false),
        ([0x00, 0x01], true, false),
        ([0x00, 0x08], true, true),
        ([0x05, 0xA9], true, true),
    ] {
        let header = [TCP, 0, flags[0], flags[1], 0, 0, 0, 1];
        let packet = ipv6(FRAGMENT, &[&header, b"segment".as_slice()].concat());
        let expected = (TCP, b"segment".to_vec(), 7, 8, is_fragment, is_later_fragment);
        assert_eq!(read(&packet), expected, "{flags:?}");
    }
}

/// What follows the header of a later fragment is data, not another header.
#[test]
fn test_later_ipv6_fragment_is_not_read_as_a_header() {
    let header = [DESTINATION, 0, 0x00, 0x08, 0, 0, 0, 1];
    let packet = ipv6(FRAGMENT, &[header, [TCP, 0, 0, 0, 0, 0, 0, 0]].concat());
    let (protocol, data, ..) = read(&packet);
    assert_eq!((protocol, data.len()), (DESTINATION, 8));
}

#[test]
fn test_cut_off_ipv6_extension_header_is_told_apart() {
    let packet = ipv6(HOP_BY_HOP, &[&[TCP, 1], [0; 14].as_slice()].concat());
    for len in 40..packet.len() {
        let cut = parse_packet(&packet[..len], LinkType::RawIp);
        assert!(matches!(cut, IpPacket::CutOff), "{len}: {cut:?}");
    }
    assert_eq!(read(&packet).0, TCP);
}

#[test]
fn test_ipv4_fragments_and_options() {
    let mut packet = vec![0u8; 24];
    packet[0] = 0x46;
    packet[3] = 31;
    packet[9] = TCP;
    packet.extend(b"segment");
    assert_eq!(read(&packet), (TCP, b"segment".to_vec(), 7, 0, false, false));
    for (flags, is_later_fragment) in [([0x20, 0x00], false), ([0x00, 0x01], true)] {
        packet[6..8].copy_from_slice(&flags);
        let expected = (TCP, b"segment".to_vec(), 7, 0, true, is_later_fragment);
        assert_eq!(read(&packet), expected, "{flags:?}");
    }
}

/// The bytes after the packet are padding, and those missing were not captured.
#[test]
fn test_the_length_is_the_one_of_the_packet() {
    let packet = ipv6(TCP, b"segment");
    assert_eq!(read(&[packet.as_slice(), &[0; 5]].concat()).1, b"segment");
    let (_, data, length, ..) = read(&packet[..43]);
    assert_eq!((data.as_slice(), length), (b"seg".as_slice(), 7));
}

#[test]
fn test_without_length_it_goes_up_to_the_end() {
    let mut v6 = ipv6(TCP, b"segment");
    v6[5] = 0;
    let mut v4 = vec![0u8; 24];
    v4[0] = 0x46;
    v4[9] = TCP;
    v4.extend(b"segment");
    for packet in [v6, v4] {
        assert_eq!(read(&packet), (TCP, b"segment".to_vec(), 7, 0, false, false));
    }
}

#[test]
fn test_cut_off_or_malformed_packets_do_not_panic() {
    let packet = ipv6(HOP_BY_HOP, &[TCP, 255, 0, 0, 0, 0, 0, 0]);
    for first in 0..=255 {
        for len in 0..packet.len() {
            let mut packet = packet[..len].to_vec();
            if let Some(byte) = packet.first_mut() {
                *byte = first;
            }
            if let IpPacket::Ipv4(_) | IpPacket::Ipv6(_) = parse_packet(&packet, LinkType::RawIp) {
                read(&packet);
            }
        }
    }
}

/// The length of the TCP header is in the upper 4 bits of its 13th byte, in units of 4 bytes.
#[test]
fn test_tcp_header_that_cannot_be_read() {
    let segment = |words: u8, size: usize| {
        let mut segment = vec![0; size];
        segment[12] = words << 4;
        segment
    };
    let is_read = |packet: &[u8]| {
        let packet = parse_packet(packet, LinkType::RawIp);
        packet
            .payload()
            .is_some_and(|payload| payload.tcp().is_some())
    };
    for (words, size, expected) in [
        (5, 20, true),
        (5, 30, true),
        (6, 24, true),
        (15, 60, true),
        (4, 20, false),
        (0, 20, false),
        (6, 23, false),
        (15, 59, false),
    ] {
        assert_eq!(is_read(&ipv6(TCP, &segment(words, size))), expected, "{words}, {size}");
    }
    let whole = ipv6(TCP, &segment(6, 24));
    assert!(!is_read(&whole[..whole.len() - 1]), "cut by the capture");
    assert!(!is_read(&ipv6(UDP, &segment(6, 24))), "not TCP");
}

/// 4 words are less than the IPv4 header has.
#[test]
fn test_wrong_ipv4_header_length_has_no_data() {
    let mut packet = vec![0u8; 40];
    packet[0] = 0x44;
    packet[9] = TCP;
    for length in [0, 40] {
        packet[3] = length;
        assert_eq!(read(&packet), (TCP, Vec::new(), 0, 0, false, false));
    }
}
