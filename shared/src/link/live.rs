//! Live capture from a network interface.

use super::frame::Frame;
use super::link_type::LinkType;
use crate::shared::shutdown::CAPTURE_POLL_INTERVAL;
use pnet::datalink::{self, Channel, ChannelType, Config, DataLinkReceiver};
use std::io;

/// `ETH_P_ALL`: every protocol, so one channel gives both IPv4 and IPv6.
#[cfg(any(target_os = "linux", target_os = "android"))]
const EVERY_PROTOCOL: u16 = 3;

/// How the channel is opened, and what its frames start with.
///
/// Linux removes the link header itself, so any interface works: Ethernet, tunnels, PPP...
#[cfg(any(target_os = "linux", target_os = "android"))]
const SOURCE: (ChannelType, LinkType) = (ChannelType::Layer3(EVERY_PROTOCOL), LinkType::RawIp);

/// How the channel is opened, and what its frames start with.
///
/// Here the frames keep their link header, and only Ethernet and Wi-Fi are read. On macOS and BSD
/// loopback and tunnels, `pnet` replaces the header with zeros, so nothing is reported.
#[cfg(not(any(target_os = "linux", target_os = "android")))]
const SOURCE: (ChannelType, LinkType) = (ChannelType::Layer2, LinkType::Ethernet);

/// Holds the largest IP packet. The system joins segments before giving them, so packets are often
/// larger than the MTU, and `pnet` cuts off what does not fit.
const READ_BUFFER_SIZE: usize = 65_536;

/// An open capture on a network interface.
pub struct LiveCapture {
    receiver: Box<dyn DataLinkReceiver>,
}

impl LiveCapture {
    /// Starts capturing on `interface_name`, in promiscuous mode.
    ///
    /// # Errors
    ///
    /// If there is no such interface or it cannot be opened, for example without privileges.
    pub fn open(interface_name: &str) -> io::Result<Self> {
        let interface = datalink::interfaces()
            .into_iter()
            .find(|interface| interface.name == interface_name)
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::NotFound,
                    format!("could not find network interface {interface_name}"),
                )
            })?;
        match datalink::channel(&interface, Self::config()) {
            Ok(Channel::Ethernet(_, receiver)) => Ok(Self { receiver }),
            Ok(_) => Err(io::Error::other("unhandled channel type")),
            Err(e) => Err(io::Error::new(e.kind(), format!("cannot open {interface_name}: {e}"))),
        }
    }

    /// How the channel is opened.
    #[doc(hidden)]
    pub fn config() -> Config {
        Config {
            channel_type: SOURCE.0,
            read_buffer_size: READ_BUFFER_SIZE,
            // Wakes up periodically to check the cancel signal.
            read_timeout: Some(CAPTURE_POLL_INTERVAL),
            promiscuous: true,
            ..Config::default()
        }
    }

    /// The next frame. `None` if none arrived within [`CAPTURE_POLL_INTERVAL`].
    ///
    /// # Errors
    ///
    /// If the interface cannot be read.
    pub fn next_frame(&mut self) -> io::Result<Option<Frame>> {
        match self.receiver.next() {
            Ok(packet) => Ok(Some(Frame::new(SOURCE.1, packet.to_vec()))),
            Err(e) if e.kind() == io::ErrorKind::TimedOut => Ok(None),
            Err(e) => Err(e),
        }
    }
}
