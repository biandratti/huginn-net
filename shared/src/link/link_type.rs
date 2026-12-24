//! Link types and where each one places the IP packet.

use pcap_file::DataLink;
use pnet::packet::ethernet::{EtherTypes, EthernetPacket};
use pnet::packet::sll::SLLPacket;
use pnet::packet::sll2::SLL2Packet;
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
    /// From the link type in the header of a pcap file.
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

    /// Of a network interface, as the kernel reports it.
    ///
    /// # Errors
    ///
    /// If its type cannot be read, or its frames cannot (for example Wi-Fi in monitor mode).
    #[cfg(target_os = "linux")]
    pub fn of_interface(name: &str) -> Result<Self, UnsupportedLinkType> {
        let path = format!("/sys/class/net/{name}/type");
        let number = std::fs::read_to_string(&path)
            .map_err(|e| UnsupportedLinkType(format!("cannot read {path}: {e}")))?;
        Self::from_arphrd(number.trim()).ok_or_else(|| {
            UnsupportedLinkType(format!("unsupported type {} of {name}", number.trim()))
        })
    }

    /// Of a network interface. Always Ethernet: `pnet` gives every frame an Ethernet header.
    ///
    /// # Errors
    ///
    /// None on this system.
    #[cfg(not(target_os = "linux"))]
    pub const fn of_interface(_name: &str) -> Result<Self, UnsupportedLinkType> {
        Ok(Self::Ethernet)
    }

    /// From the number of the interface type.
    #[cfg(target_os = "linux")]
    fn from_arphrd(number: &str) -> Option<Self> {
        match number.parse().ok()? {
            arphrd::ETHER | arphrd::LOOPBACK => Some(Self::Ethernet),
            arphrd::PPP
            | arphrd::RAWIP
            | arphrd::TUNNEL
            | arphrd::TUNNEL6
            | arphrd::SIT
            | arphrd::IPGRE
            | arphrd::IP6GRE
            | arphrd::NONE => Some(Self::RawIp),
            _ => None,
        }
    }

    /// The IP packet in `frame`. `None` if it carries something else, such as ARP, or is cut off.
    #[inline]
    pub fn ip_packet(self, frame: &[u8]) -> Option<&[u8]> {
        // The EtherType, if the header has one, and the size of the header.
        let (ethertype, header_size) = match self {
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
        if !matches!(ethertype, None | Some(EtherTypes::Ipv4 | EtherTypes::Ipv6)) {
            return None;
        }
        let packet = frame.get(header_size..)?;
        matches!(packet.first()? >> 4, 4 | 6).then_some(packet)
    }
}

/// The frames of a capture cannot be read: its link type is unsupported or cannot be read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnsupportedLinkType(String);

impl fmt::Display for UnsupportedLinkType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for UnsupportedLinkType {}

/// Interface types of `linux/if_arp.h`.
#[cfg(target_os = "linux")]
mod arphrd {
    /// Ethernet, and what looks like it: Wi-Fi, bridges, veth.
    pub(super) const ETHER: u16 = 1;
    pub(super) const PPP: u16 = 512;
    pub(super) const RAWIP: u16 = 519;
    /// IPIP.
    pub(super) const TUNNEL: u16 = 768;
    pub(super) const TUNNEL6: u16 = 769;
    /// Its frames have an Ethernet header.
    pub(super) const LOOPBACK: u16 = 772;
    /// IPv6 in IPv4.
    pub(super) const SIT: u16 = 776;
    pub(super) const IPGRE: u16 = 778;
    pub(super) const IP6GRE: u16 = 823;
    /// No link header: `tun`, WireGuard.
    pub(super) const NONE: u16 = 0xFFFE;
}
