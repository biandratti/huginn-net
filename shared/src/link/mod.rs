//! Link layer: where the IP packet starts in a captured frame.
//!
//! The pcap header or [`LiveCapture`] gives the [`LinkType`], once per capture. It is never guessed
//! from the bytes of a packet.

mod endpoints;
mod frame;
mod link_type;
mod live;
mod packet;

pub(crate) use endpoints::TcpPeers;
pub use endpoints::{TcpEndpoints, is_tcp};
pub use frame::Frame;
pub use link_type::{LinkType, UnsupportedLinkType};
pub use live::LiveCapture;
pub use packet::{IpPacket, parse_packet};
