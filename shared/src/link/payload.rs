//! What an IP packet carries.

use pnet::packet::Packet;
use pnet::packet::ip::{IpNextHeaderProtocol, IpNextHeaderProtocols};
use pnet::packet::ipv4::{Ipv4Flags, Ipv4Packet};
use pnet::packet::ipv6::{ExtensionPacket, FragmentPacket, Ipv6Packet};
use pnet::packet::tcp::TcpPacket;

/// "The minimum value for a correct header is 5", in 32-bit words (RFC 791, 3.1).
const IPV4_MIN_WORDS: u8 = 5;

/// What an IP packet carries, after its options or extension headers.
///
/// A packet with a length of 0 goes up to the end of the captured bytes: systems that leave the
/// segmentation to the network card capture what they send before it has a length.
#[derive(Debug, Clone, Copy)]
pub struct IpPayload<'a> {
    /// Its protocol. The one of an extension header if that one is cut off.
    pub protocol: IpNextHeaderProtocol,
    /// Its bytes, as far as they were captured. Empty if the length of the IPv4 header is wrong.
    pub data: &'a [u8],
    /// Its size in the packet, captured or not.
    pub length: usize,
    /// Size of the IPv6 extension headers before it.
    pub extensions: usize,
    /// Whether it is a part of a fragmented packet.
    pub is_fragment: bool,
    /// Whether it is a part after the first, which has no TCP header.
    pub is_later_fragment: bool,
}

impl<'a> IpPayload<'a> {
    /// Whether it is TCP.
    #[inline]
    pub fn is_tcp(&self) -> bool {
        self.protocol == IpNextHeaderProtocols::Tcp
    }

    /// Whether it ends in an IPv6 extension header that is cut off: its protocol is unknown.
    #[inline]
    pub(super) fn is_cut_off(&self) -> bool {
        !self.is_later_fragment
            && matches!(
                self.protocol,
                IpNextHeaderProtocols::Hopopt
                    | IpNextHeaderProtocols::Ipv6Route
                    | IpNextHeaderProtocols::Ipv6Opts
                    | IpNextHeaderProtocols::Ah
                    | IpNextHeaderProtocols::Ipv6Frag
            )
    }

    /// The TCP packet. `None` if it is not TCP, or its header is cut off or has a wrong length.
    #[inline]
    pub fn tcp(&self) -> Option<TcpPacket<'a>> {
        if !self.is_tcp() {
            return None;
        }
        let tcp = TcpPacket::new(self.data)?;
        // Counted in 32-bit words (RFC 9293, 3.1).
        let header = usize::from(tcp.get_data_offset()).checked_mul(4)?;
        let is_whole = header >= TcpPacket::minimum_packet_size() && header <= self.data.len();
        is_whole.then_some(tcp)
    }
}

impl<'a> From<&'a Ipv4Packet<'_>> for IpPayload<'a> {
    #[inline]
    fn from(packet: &'a Ipv4Packet<'_>) -> Self {
        let header =
            Ipv4Packet::minimum_packet_size().saturating_add(packet.get_options_raw().len());
        let (data, length) = match packet.get_total_length() {
            // Where the data starts is unknown.
            _ if packet.get_header_length() < IPV4_MIN_WORDS => (&[][..], 0),
            0 => to_the_end(packet.packet(), header),
            total => (packet.payload(), usize::from(total).saturating_sub(header)),
        };
        let is_later_fragment = packet.get_fragment_offset() > 0;
        Self {
            protocol: packet.get_next_level_protocol(),
            data,
            length,
            extensions: 0,
            is_fragment: is_later_fragment || packet.get_flags() & Ipv4Flags::MoreFragments != 0,
            is_later_fragment,
        }
    }
}

impl<'a> From<&'a Ipv6Packet<'_>> for IpPayload<'a> {
    #[inline]
    fn from(packet: &'a Ipv6Packet<'_>) -> Self {
        let mut payload = Self::after_ipv6_header(packet);
        // After the header of a later fragment there is no other one.
        while !payload.is_later_fragment && payload.skip_extension().is_some() {}
        payload
    }
}

impl<'a> IpPayload<'a> {
    /// What follows the IPv6 header: an extension header, if it has any.
    #[inline]
    pub(crate) fn after_ipv6_header(packet: &'a Ipv6Packet<'_>) -> Self {
        let (data, length) = match packet.get_payload_length() {
            0 => to_the_end(packet.packet(), Ipv6Packet::minimum_packet_size()),
            length => (packet.payload(), usize::from(length)),
        };
        Self {
            protocol: packet.get_next_header(),
            data,
            length,
            extensions: 0,
            is_fragment: false,
            is_later_fragment: false,
        }
    }

    /// Skips the IPv6 extension header it starts with. `None` if it has none, or it is cut off.
    pub(crate) fn skip_extension(&mut self) -> Option<()> {
        let header = ExtensionPacket::new(self.data)?;
        let length = usize::from(header.get_hdr_ext_len());
        let size = match self.protocol {
            // RFC 8200, 4.3, 4.4 and 4.6: units of 8 bytes, without the first.
            IpNextHeaderProtocols::Hopopt
            | IpNextHeaderProtocols::Ipv6Route
            | IpNextHeaderProtocols::Ipv6Opts => length.checked_add(1)?.checked_mul(8)?,
            // RFC 4302, 2.2: units of 4 bytes, without the first two.
            IpNextHeaderProtocols::Ah => length.checked_add(2)?.checked_mul(4)?,
            IpNextHeaderProtocols::Ipv6Frag => {
                let fragment = FragmentPacket::new(self.data)?;
                // The offset is the upper 13 bits (RFC 8200, 4.5). `get_fragment_offset` takes 14.
                self.is_later_fragment = fragment.get_fragment_offset_with_flags() >> 3 > 0;
                self.is_fragment = self.is_later_fragment || !fragment.is_last_fragment();
                FragmentPacket::minimum_packet_size()
            }
            _ => return None,
        };
        let data = self.data.get(size..)?;
        self.protocol = header.get_next_header();
        self.data = data;
        self.length = self.length.saturating_sub(size);
        self.extensions = self.extensions.saturating_add(size);
        Some(())
    }
}

/// What follows the header, and its size. Nothing if the capture ends in the header.
fn to_the_end(packet: &[u8], header: usize) -> (&[u8], usize) {
    let (_, data) = packet.split_at(header.min(packet.len()));
    (data, data.len())
}
