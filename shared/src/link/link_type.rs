//! Link types and where each one places the IP packet.

use pcap_file::DataLink;
use pnet::packet::ethernet::{EtherType, EtherTypes, EthernetPacket};
use pnet::packet::sll::SLLPacket;
use pnet::packet::sll2::SLL2Packet;
use pnet::packet::vlan::VlanPacket;
use std::fmt;

/// Size of the address family before the IP packet in [`LinkType::Null`] frames.
const ADDRESS_FAMILY_SIZE: usize = size_of::<u32>();

/// Header sizes of `tcpdump -i any`. Checked here because `pnet` leaves the 8-byte address out of
/// its minimum sizes, and `SLLPacket` panics on a header cut there.
const SLL_HEADER_SIZE: usize = 16;
const SLL2_HEADER_SIZE: usize = 20;

/// What precedes the IP packet in the frames of a capture.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum LinkType {
    /// Ethernet: 14-byte header.
    Ethernet,
    /// Nothing: the frame is the IP packet (tunnels such as WireGuard or `tun`).
    RawIp,
    /// BSD and macOS loopback and tunnels: 4 bytes with the address family.
    Null,
    /// Linux "cooked" capture, `tcpdump -i any`: 16-byte header.
    LinuxSll,
    /// Linux "cooked" capture v2, `tcpdump -i any` since libpcap 1.10: 20-byte header.
    LinuxSll2,
}

impl LinkType {
    /// From the link type in a capture file.
    ///
    /// # Errors
    ///
    /// If frames of that type cannot be read.
    pub fn from_pcap(datalink: DataLink) -> Result<Self, UnsupportedLinkType> {
        match datalink {
            DataLink::ETHERNET => Ok(Self::Ethernet),
            DataLink::RAW | DataLink::IPV4 | DataLink::IPV6 => Ok(Self::RawIp),
            DataLink::NULL | DataLink::LOOP => Ok(Self::Null),
            DataLink::LINUX_SLL => Ok(Self::LinuxSll),
            DataLink::LINUX_SLL2 => Ok(Self::LinuxSll2),
            other => Err(UnsupportedLinkType(format!(
                "unsupported pcap link type {} ({other:?})",
                u32::from(other)
            ))),
        }
    }

    /// The IP packet in `frame`. `None` if it carries something else, such as ARP, or is cut off.
    #[inline]
    pub fn ip_packet(self, frame: &[u8]) -> Option<&[u8]> {
        // The EtherType, if the header has one, and the size of the header.
        let (mut ethertype, header_size) = match self {
            Self::Ethernet => (
                Some(EthernetPacket::new(frame)?.get_ethertype()),
                EthernetPacket::minimum_packet_size(),
            ),
            Self::LinuxSll => {
                let header = SLLPacket::new(frame.get(..SLL_HEADER_SIZE)?)?;
                (Some(header.get_protocol()), SLL_HEADER_SIZE)
            }
            Self::LinuxSll2 => {
                let header = SLL2Packet::new(frame.get(..SLL2_HEADER_SIZE)?)?;
                (Some(header.get_protocol_type()), SLL2_HEADER_SIZE)
            }
            Self::Null => (None, ADDRESS_FAMILY_SIZE),
            Self::RawIp => (None, 0),
        };
        let mut packet = frame.get(header_size..)?;
        if let Some(EtherTypes::Vlan | EtherTypes::PBridge | EtherTypes::QinQ) = ethertype {
            (ethertype, packet) = skip_vlan_tags(packet)?;
        }
        if !matches!(ethertype, None | Some(EtherTypes::Ipv4 | EtherTypes::Ipv6)) {
            return None;
        }
        matches!(packet.first()? >> 4, 4 | 6).then_some(packet)
    }
}

/// The EtherType after the VLAN tags that `packet` starts with, and what follows them.
#[cold]
fn skip_vlan_tags(mut packet: &[u8]) -> Option<(Option<EtherType>, &[u8])> {
    loop {
        let ethertype = VlanPacket::new(packet)?.get_ethertype();
        packet = packet.get(VlanPacket::minimum_packet_size()..)?;
        if !matches!(ethertype, EtherTypes::Vlan | EtherTypes::PBridge | EtherTypes::QinQ) {
            return Some((Some(ethertype), packet));
        }
    }
}

/// The frames of a capture cannot be read: its link type is not supported.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnsupportedLinkType(String);

impl fmt::Display for UnsupportedLinkType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for UnsupportedLinkType {}
