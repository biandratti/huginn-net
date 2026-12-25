//! Both ends of the TCP connection of a frame.

use super::link_type::LinkType;
use super::packet::{IpPacket, parse_packet};
use pnet::packet::Packet;
use pnet::packet::ip::{IpNextHeaderProtocol, IpNextHeaderProtocols};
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
        match parse_packet(frame, link) {
            IpPacket::Ipv4(ip) => Self::from_parts(
                ip.get_source().into(),
                ip.get_destination().into(),
                ip.get_next_level_protocol(),
                ip.payload(),
            ),
            IpPacket::Ipv6(ip) => Self::from_parts(
                ip.get_source().into(),
                ip.get_destination().into(),
                ip.get_next_header(),
                ip.payload(),
            ),
            IpPacket::None => None,
        }
    }

    #[inline]
    fn from_parts(
        src_ip: IpAddr,
        dst_ip: IpAddr,
        protocol: IpNextHeaderProtocol,
        payload: &[u8],
    ) -> Option<Self> {
        if protocol != IpNextHeaderProtocols::Tcp {
            return None;
        }
        let tcp = TcpPacket::new(payload)?;
        Some(Self { src_ip, dst_ip, src_port: tcp.get_source(), dst_port: tcp.get_destination() })
    }
}
