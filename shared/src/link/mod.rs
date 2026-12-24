//! Link layer: where the IP packet starts in a captured frame.
//!
//! The pcap header or the interface gives the [`LinkType`], once per capture. It is never guessed
//! from the bytes of a packet.

mod frame;
mod link_type;
mod packet;

pub use frame::Frame;
pub use link_type::{LinkType, UnsupportedLinkType};
pub use packet::{IpPacket, parse_packet};
