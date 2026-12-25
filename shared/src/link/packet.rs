//! The IP packet of a frame.

use super::link_type::LinkType;
use pnet::packet::ipv4::Ipv4Packet;
use pnet::packet::ipv6::Ipv6Packet;

/// The IP packet of a frame.
#[derive(Debug)]
pub enum IpPacket<'a> {
    /// An IPv4 packet.
    Ipv4(Ipv4Packet<'a>),
    /// An IPv6 packet.
    Ipv6(Ipv6Packet<'a>),
    /// Not IP, or its header is cut off.
    None,
}

/// Reads the IP packet of `frame`, from a capture of type `link`.
#[inline]
pub fn parse_packet(frame: &[u8], link: LinkType) -> IpPacket<'_> {
    let Some(packet) = link.ip_packet(frame) else {
        return IpPacket::None;
    };
    let parsed = if packet.first().is_some_and(|byte| byte >> 4 == 4) {
        Ipv4Packet::new(packet).map(IpPacket::Ipv4)
    } else {
        Ipv6Packet::new(packet).map(IpPacket::Ipv6)
    };
    parsed.unwrap_or(IpPacket::None)
}
