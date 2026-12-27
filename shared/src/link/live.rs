//! Live capture from a network interface.

use super::capture::{Next, invalid};
use super::frame::Frame;
use super::link_type::LinkType;
use crate::shared::shutdown::CAPTURE_POLL_INTERVAL;
use pnet::datalink::{self, Channel, ChannelType, Config, DataLinkReceiver, NetworkInterface};
use std::{io, thread};
use tracing::{info, warn};

/// `ETH_P_ALL` of `linux/if_ether.h`: every protocol, so one channel gives both IPv4 and IPv6.
#[cfg(any(target_os = "linux", target_os = "android"))]
const EVERY_PROTOCOL: u16 = 3;

/// How the channel is opened. The system removes the link header, so any interface works: Ethernet,
/// tunnels, PPP...
#[cfg(any(target_os = "linux", target_os = "android"))]
const CHANNEL: ChannelType = ChannelType::Layer3(EVERY_PROTOCOL);

/// How the channel is opened. The frames keep their link header.
#[cfg(not(any(target_os = "linux", target_os = "android")))]
const CHANNEL: ChannelType = ChannelType::Layer2;

/// Zeros that `pnet` puts before the IP packet on macOS loopback and tunnels, in place of the
/// 4-byte address family.
const MACOS_PADDING: usize = 12;

/// Holds the largest IP packet. The system joins segments before giving them, so packets are often
/// larger than the MTU, and `pnet` cuts off what does not fit.
const READ_BUFFER_SIZE: usize = 65_536;

/// An open capture on a network interface.
///
/// Reads any interface on Linux; Ethernet, Wi-Fi, loopback and tunnels on macOS; Ethernet and Wi-Fi
/// on other systems.
pub struct LiveCapture {
    receiver: Box<dyn DataLinkReceiver>,
    layout: Layout,
    /// Whether the interface is still there.
    exists: Box<dyn Fn() -> bool + Send>,
    /// The last read failed.
    interrupted: bool,
}

/// Where the frames of an interface start.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Layout {
    /// Bytes to skip before the frame.
    padding: usize,
    link: LinkType,
}

impl Layout {
    fn of(interface: &NetworkInterface) -> Self {
        let tunnel = interface.is_loopback() || interface.is_point_to_point();
        if matches!(CHANNEL, ChannelType::Layer3(_)) {
            Self { padding: 0, link: LinkType::RawIp }
        } else if cfg!(target_vendor = "apple") && tunnel {
            Self { padding: MACOS_PADDING, link: LinkType::RawIp }
        } else {
            Self { padding: 0, link: LinkType::Ethernet }
        }
    }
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
            Ok(Channel::Ethernet(_, receiver)) => {
                let opened = interface.clone();
                let exists = move || {
                    datalink::interfaces()
                        .iter()
                        .any(|other| other.index == opened.index && other.name == opened.name)
                };
                Ok(Self::from_parts(receiver, &interface, Box::new(exists)))
            }
            Ok(_) => Err(io::Error::other("unhandled channel type")),
            Err(e) => Err(io::Error::new(e.kind(), format!("cannot open {interface_name}: {e}"))),
        }
    }

    /// A capture that reads from `receiver`.
    #[doc(hidden)]
    pub fn from_parts(
        receiver: Box<dyn DataLinkReceiver>,
        interface: &NetworkInterface,
        exists: Box<dyn Fn() -> bool + Send>,
    ) -> Self {
        Self { receiver, layout: Layout::of(interface), exists, interrupted: false }
    }

    /// How the channel is opened.
    #[doc(hidden)]
    pub fn config() -> Config {
        Config {
            channel_type: CHANNEL,
            read_buffer_size: READ_BUFFER_SIZE,
            // Wakes up periodically to check the cancel signal.
            read_timeout: Some(CAPTURE_POLL_INTERVAL),
            promiscuous: true,
            ..Config::default()
        }
    }

    /// The next frame, or [`Next::Idle`] after [`CAPTURE_POLL_INTERVAL`] without any.
    ///
    /// While the interface is down there are no frames; the capture goes on when it is up again.
    ///
    /// # Errors
    ///
    /// If the interface no longer exists. The capture cannot go on.
    pub fn next_frame(&mut self) -> io::Result<Next> {
        match self.receiver.next() {
            Ok(packet) => {
                let frame = packet
                    .get(self.layout.padding..)
                    .ok_or_else(|| invalid("frame without its padding"))?;
                let frame = Frame::new(self.layout.link, frame.to_vec());
                self.resumed();
                Ok(Next::Packet(frame))
            }
            Err(e) if e.kind() == io::ErrorKind::TimedOut => {
                self.resumed();
                Ok(Next::Idle)
            }
            Err(e) if (self.exists)() => {
                if !self.interrupted {
                    warn!("Cannot read from the interface, waiting for it: {e}");
                    self.interrupted = true;
                }
                // The read fails at once for as long as the interface is down.
                thread::sleep(CAPTURE_POLL_INTERVAL);
                Ok(Next::Idle)
            }
            Err(e) => Err(io::Error::new(e.kind(), format!("the interface is gone: {e}"))),
        }
    }

    fn resumed(&mut self) {
        if self.interrupted {
            info!("Reading from the interface again");
            self.interrupted = false;
        }
    }
}
