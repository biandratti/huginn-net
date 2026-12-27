//! Link layer: where the IP packet starts in a captured frame.
//!
//! [`CaptureFile`] or [`LiveCapture`] gives the [`LinkType`] of each frame. It is never guessed
//! from the bytes of a packet.

mod endpoints;
mod file;
mod frame;
mod link_type;
mod live;
mod packet;
mod payload;

pub(crate) use endpoints::TcpPeers;
pub use endpoints::{TcpEndpoints, is_tcp};
pub use file::CaptureFile;
pub use frame::Frame;
pub use link_type::{LinkType, UnsupportedLinkType};
pub use live::LiveCapture;
pub use packet::{IpPacket, parse_packet};
pub use payload::IpPayload;
