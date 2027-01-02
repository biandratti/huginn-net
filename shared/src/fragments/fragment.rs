//! Reads one fragment.

use crate::shared::link::{Frame, IpPayload};
use pnet::packet::ip::{IpNextHeaderProtocol, IpNextHeaderProtocols};
use pnet::packet::ipv4::{Ipv4Flags, Ipv4Packet};
use pnet::packet::ipv6::{FragmentPacket, Ipv6Packet};
use std::net::IpAddr;

/// Where the next header field of an IPv6 header is, and in each extension header.
const IPV6_NEXT_HEADER: usize = 6;
const EXTENSION_NEXT_HEADER: usize = 0;

/// The fragment offset is in units of 8 bytes (RFC 791, 3.1).
pub(super) const OFFSET_UNIT: usize = 8;

/// What the fragments of a packet have in common. The protocol is always TCP.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(super) struct Key {
    source: IpAddr,
    destination: IpAddr,
    identification: u32,
}

/// A fragment of a TCP packet.
#[derive(Debug)]
pub(super) struct Fragment<'a> {
    pub(super) key: Key,
    /// What goes before the data in the joined packet, if this fragment is the first.
    pub(super) header: Header<'a>,
    /// Where its data goes.
    pub(super) offset: usize,
    pub(super) is_last: bool,
    /// `None` if the capture does not have all of it.
    pub(super) data: Option<&'a [u8]>,
}

/// The headers of a fragment, without the IPv6 fragment header.
#[derive(Debug, Clone, Copy)]
pub(super) struct Header<'a> {
    pub(super) bytes: &'a [u8],
    pub(super) version: Version,
}

#[derive(Debug, Clone, Copy)]
pub(super) enum Version {
    V4,
    /// The last of the headers has to say what the fragment header said that follows.
    V6 {
        /// Where it says it.
        next_header_at: usize,
        next_header: IpNextHeaderProtocol,
    },
}

impl<'a> Fragment<'a> {
    /// `None` if `frame` is not a fragment, does not carry TCP, or has no valid IP header.
    #[inline]
    pub(super) fn of(frame: &'a Frame) -> Option<Self> {
        let packet = frame.link.ip_packet(&frame.data)?;
        if packet.first()? >> 4 == 4 {
            Self::ipv4(packet)
        } else {
            Self::ipv6(packet)
        }
    }

    #[inline]
    fn ipv4(packet: &'a [u8]) -> Option<Self> {
        let ip = Ipv4Packet::new(packet)?;
        let offset = usize::from(ip.get_fragment_offset()).checked_mul(OFFSET_UNIT)?;
        let is_last = ip.get_flags() & Ipv4Flags::MoreFragments == 0;
        if (offset == 0 && is_last) || ip.get_next_level_protocol() != IpNextHeaderProtocols::Tcp {
            return None;
        }
        // Counted in 32-bit words (RFC 791, 3.1).
        let header_size = usize::from(ip.get_header_length()).checked_mul(4)?;
        if header_size < Ipv4Packet::minimum_packet_size() {
            return None;
        }
        let (header, data) = packet.split_at_checked(header_size)?;
        let length = usize::from(ip.get_total_length()).checked_sub(header_size)?;
        Some(Self {
            key: Key {
                source: ip.get_source().into(),
                destination: ip.get_destination().into(),
                identification: ip.get_identification().into(),
            },
            header: Header { bytes: header, version: Version::V4 },
            offset,
            is_last,
            data: data.get(..length),
        })
    }

    #[inline]
    fn ipv6(packet: &'a [u8]) -> Option<Self> {
        let ip = Ipv6Packet::new(packet)?;
        if !may_be_fragment(ip.get_next_header()) {
            return None;
        }
        Self::with_fragment_header(packet, &ip)
    }

    fn with_fragment_header(packet: &'a [u8], ip: &Ipv6Packet<'_>) -> Option<Self> {
        let ip_header = Ipv6Packet::minimum_packet_size();
        let mut payload = IpPayload::after_ipv6_header(ip);
        let mut next_header_at = IPV6_NEXT_HEADER;
        while payload.protocol != IpNextHeaderProtocols::Ipv6Frag {
            next_header_at = ip_header
                .checked_add(payload.extensions)?
                .checked_add(EXTENSION_NEXT_HEADER)?;
            payload.skip_extension()?;
        }
        let fragment = FragmentPacket::new(payload.data)?;
        // The offset is the upper 13 bits, already in bytes without the others (RFC 8200, 4.5).
        let offset = usize::from(fragment.get_fragment_offset_with_flags() & 0xFFF8);
        let is_last = fragment.is_last_fragment();
        let next_header = fragment.get_next_header();
        if (offset == 0 && is_last) || !may_lead_to_tcp(next_header) {
            return None;
        }
        let (header, rest) = packet.split_at_checked(ip_header.checked_add(payload.extensions)?)?;
        Some(Self {
            key: Key {
                source: ip.get_source().into(),
                destination: ip.get_destination().into(),
                identification: fragment.get_id(),
            },
            header: Header { bytes: header, version: Version::V6 { next_header_at, next_header } },
            offset,
            is_last,
            data: rest.get(FragmentPacket::minimum_packet_size()..payload.length),
        })
    }
}

/// Whether an IPv6 packet whose first header is `next` can have a fragment header: only these go before
/// it (RFC 8200, 4.5).
#[inline]
fn may_be_fragment(next: IpNextHeaderProtocol) -> bool {
    matches!(
        next,
        IpNextHeaderProtocols::Ipv6Frag
            | IpNextHeaderProtocols::Hopopt
            | IpNextHeaderProtocols::Ipv6Route
            | IpNextHeaderProtocols::Ipv6Opts
    )
}

/// Whether what follows the fragment header is TCP, or an extension header that can go before it.
fn may_lead_to_tcp(next: IpNextHeaderProtocol) -> bool {
    matches!(
        next,
        IpNextHeaderProtocols::Tcp
            | IpNextHeaderProtocols::Ipv6Route
            | IpNextHeaderProtocols::Ipv6Opts
            | IpNextHeaderProtocols::Ah
    )
}
