//! Link types and where each one places the IP packet.

use std::fmt;

/// EtherType of IPv4 and IPv6.
const IP_ETHERTYPES: [[u8; 2]; 2] = [[0x08, 0x00], [0x86, 0xDD]];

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
    /// From the link type number in the header of a pcap file
    /// (<https://www.tcpdump.org/linktypes.html>).
    ///
    /// # Errors
    ///
    /// If frames of that type cannot be read.
    pub fn from_pcap(number: u32) -> Result<Self, UnsupportedLinkType> {
        match number {
            0 | 108 => Ok(Self::Null),
            1 => Ok(Self::Ethernet),
            101 | 228 | 229 => Ok(Self::RawIp),
            113 => Ok(Self::LinuxSll),
            276 => Ok(Self::LinuxSll2),
            _ => Err(UnsupportedLinkType(format!("unsupported pcap link type {number}"))),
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

    /// From an `ARPHRD_*` number of `linux/if_arp.h`.
    #[cfg(target_os = "linux")]
    fn from_arphrd(number: &str) -> Option<Self> {
        match number {
            // Ethernet (also Wi-Fi, bridges, veth) and loopback.
            "1" | "772" => Some(Self::Ethernet),
            // PPP, raw IP, IPIP, IP6 tunnel, SIT, GRE, GRE over IPv6, none (`tun`, WireGuard).
            "512" | "519" | "768" | "769" | "776" | "778" | "823" | "65534" => Some(Self::RawIp),
            _ => None,
        }
    }

    /// The IP packet in `frame`. `None` if it carries something else, such as ARP, or is cut off.
    #[inline]
    pub fn ip_packet(self, frame: &[u8]) -> Option<&[u8]> {
        // Where the EtherType is, if any, and where the IP packet starts.
        let (ethertype, start) = match self {
            Self::Ethernet => (Some(12..14), 14),
            Self::RawIp => (None, 0),
            Self::Null => (None, 4),
            Self::LinuxSll => (Some(14..16), 16),
            Self::LinuxSll2 => (Some(0..2), 20),
        };
        if let Some(range) = ethertype {
            let ethertype = frame.get(range)?;
            if !IP_ETHERTYPES.iter().any(|ip| ip == ethertype) {
                return None;
            }
        }
        let packet = frame.get(start..)?;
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
