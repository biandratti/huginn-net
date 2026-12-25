//! Both ends of the TCP connection of a frame.

use super::link_type::LinkType;
use super::packet::{IpPacket, parse_packet};
use pnet::packet::Packet;
use pnet::packet::ip::IpNextHeaderProtocols;
use pnet::packet::tcp::TcpPacket;
use std::net::IpAddr;

/// Both ends of a TCP connection, as a packet names them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TcpEndpoints {
    /// IP address of the sender.
    pub src_ip: IpAddr,
    /// IP address of the receiver.
    pub dst_ip: IpAddr,
    /// TCP port of the sender.
    pub src_port: u16,
    /// TCP port of the receiver.
    pub dst_port: u16,
}

impl TcpEndpoints {
    /// The endpoints of `frame`, from a capture of type `link`. `None` if it is not TCP over IPv4
    /// or IPv6, or is cut off before the end of the TCP header.
    #[inline]
    pub fn of(frame: &[u8], link: LinkType) -> Option<Self> {
        let TcpPeers { src: (src_ip, src_port), dst: (dst_ip, dst_port) } =
            TcpPeers::of(frame, link)?;
        Some(Self { src_ip, dst_ip, src_port: src_port?, dst_port: dst_port? })
    }
}

/// Both ends of a TCP packet. The ports are `None` if the TCP header is cut off.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct TcpPeers {
    /// The sender.
    pub(crate) src: (IpAddr, Option<u16>),
    /// The receiver.
    pub(crate) dst: (IpAddr, Option<u16>),
}

impl TcpPeers {
    /// `None` if `frame` is not TCP over IPv4 or IPv6.
    #[inline]
    pub(crate) fn of(frame: &[u8], link: LinkType) -> Option<Self> {
        let packet = parse_packet(frame, link);
        if !carries_tcp(&packet) {
            return None;
        }
        let (src_ip, dst_ip, tcp) = match &packet {
            IpPacket::Ipv4(ip) => (
                ip.get_source().into(),
                ip.get_destination().into(),
                TcpPacket::new(ip.payload()),
            ),
            IpPacket::Ipv6(ip) => (
                ip.get_source().into(),
                ip.get_destination().into(),
                TcpPacket::new(ip.payload()),
            ),
            IpPacket::None => return None,
        };
        Some(Self {
            src: (src_ip, tcp.as_ref().map(TcpPacket::get_source)),
            dst: (dst_ip, tcp.as_ref().map(TcpPacket::get_destination)),
        })
    }
}

/// Whether `frame` is TCP over IPv4 or IPv6, even if its TCP header is cut off.
#[inline]
pub fn is_tcp(frame: &[u8], link: LinkType) -> bool {
    carries_tcp(&parse_packet(frame, link))
}

#[inline]
fn carries_tcp(packet: &IpPacket<'_>) -> bool {
    let protocol = match packet {
        IpPacket::Ipv4(ip) => ip.get_next_level_protocol(),
        IpPacket::Ipv6(ip) => ip.get_next_header(),
        IpPacket::None => return false,
    };
    protocol == IpNextHeaderProtocols::Tcp
}
