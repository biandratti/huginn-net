//! SYN packets that no capture has.

use huginn_net_tcp::shared::link::{Frame, LinkType};

/// IPv6 header, `extension` and a TCP SYN with an MSS of 1440.
pub(crate) fn ipv6_syn(next_header: u8, extension: &[u8]) -> Frame {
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

/// An IPv4 SYN with a window of 5472, which is 4 * (1380 - 12).
pub(crate) fn ipv4_syn(options: &[u8]) -> Frame {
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

/// `packet` with `data` after the TCP header, and its length in the IP header.
pub(crate) fn with_data(packet: &Frame, data: &[u8]) -> Vec<u8> {
    let mut packet = [&packet.data, data].concat();
    let is_ipv4 = packet[0] >> 4 == 4;
    // The one of IPv6 does not count its header.
    let length = packet.len().saturating_sub(if is_ipv4 { 0 } else { 40 }) as u16;
    let field = if is_ipv4 { 2..4 } else { 4..6 };
    packet[field].copy_from_slice(&length.to_be_bytes());
    packet
}
