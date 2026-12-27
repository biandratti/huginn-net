//! The IP packet of a frame.

use super::link_type::LinkType;
use super::payload::IpPayload;
use pnet::packet::ipv4::Ipv4Packet;
use pnet::packet::ipv6::Ipv6Packet;

/// The IP packet of a frame.
#[derive(Debug)]
pub enum IpPacket<'a> {
    /// An IPv4 packet.
    Ipv4(Ipv4Packet<'a>),
    /// An IPv6 packet.
    Ipv6(Ipv6Packet<'a>),
    /// An IP packet whose header, or an IPv6 extension header, is cut off.
    CutOff,
    /// Not IP, or cut off before its first byte.
    None,
}

impl IpPacket<'_> {
    /// What it carries. `None` if it is not IP, or its header is cut off.
    #[inline]
    pub fn payload(&self) -> Option<IpPayload<'_>> {
        match self {
            Self::Ipv4(packet) => Some(IpPayload::from(packet)),
            Self::Ipv6(packet) => Some(IpPayload::from(packet)),
            Self::CutOff | Self::None => None,
        }
    }

    /// Whether it carries TCP, even if the TCP header is cut off.
    #[inline]
    pub fn is_tcp(&self) -> bool {
        self.payload().is_some_and(|payload| payload.is_tcp())
    }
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
        Ipv6Packet::new(packet)
            .filter(|packet| !IpPayload::from(packet).is_cut_off())
            .map(IpPacket::Ipv6)
    };
    parsed.unwrap_or(IpPacket::CutOff)
}
