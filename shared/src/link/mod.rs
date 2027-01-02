//! Link layer: where the IP packet starts in a captured frame.
//!
//! The [`Capture`] gives the [`LinkType`] of each frame. It is never guessed
//! from the bytes of a packet.

mod capture;
#[cfg(target_os = "linux")]
mod drops;
mod endpoints;
mod frame;
mod link_type;
mod live;
mod packet;
mod payload;
mod pcap;
mod pcapng;

pub use capture::{Capture, Next, Source};
#[cfg(target_os = "linux")]
#[doc(hidden)]
pub use drops::{Reply, read_reply};
pub(crate) use endpoints::TcpPeers;
pub use endpoints::{TcpEndpoints, may_be_tcp};
pub use frame::Frame;
pub use link_type::{LinkType, UnsupportedLinkType};
pub use live::LiveCapture;
pub use packet::{IpPacket, parse_packet};
pub use payload::IpPayload;
pub use pcap::PcapCapture;
pub use pcapng::PcapNgCapture;
