//! Live capture from a network interface.

use super::capture::{Next, Source, invalid};
#[cfg(target_os = "linux")]
use super::drops::{SocketDrops, packet_socket};
use super::frame::Frame;
use super::link_type::LinkType;
use crate::shared::shutdown::CAPTURE_POLL_INTERVAL;
use pnet::datalink::{self, Channel, ChannelType, Config, DataLinkReceiver, NetworkInterface};
use std::time::{Duration, Instant};
use std::{io, thread};
use tracing::{info, warn};
#[cfg(target_os = "linux")]
use {
    pnet::datalink::{FanoutOption, FanoutType},
    std::hash::{BuildHasher, RandomState},
    std::num::NonZeroUsize,
};

/// `ETH_P_ALL` of `linux/if_ether.h`: every protocol, so one channel gives both IPv4 and IPv6.
#[cfg(target_os = "linux")]
const EVERY_PROTOCOL: u16 = 3;

/// How the channel is opened. The system removes the link header, so any interface works: Ethernet,
/// tunnels, PPP...
#[cfg(target_os = "linux")]
const CHANNEL: ChannelType = ChannelType::Layer3(EVERY_PROTOCOL);

/// How the channel is opened. The frames keep their link header.
#[cfg(not(target_os = "linux"))]
const CHANNEL: ChannelType = ChannelType::Layer2;

/// Zeros that `pnet` puts before the IP packet on macOS loopback and tunnels, in place of the
/// 4-byte address family.
const MACOS_PADDING: usize = 12;

/// Holds the largest IP packet. The system joins segments before giving them, so packets are often
/// larger than the MTU, and `pnet` cuts off what does not fit.
const READ_BUFFER_SIZE: usize = 65_536;

/// Pause after a read that fails. Once the interface is up again the reads go on failing until there
/// is a packet, so it is also how long that packet waits. The next ones fill the socket meanwhile.
const RETRY_INTERVAL: Duration = Duration::from_millis(10);

/// How long a capture of a group throws away what it reads, from its first read.
///
/// While the group is being opened, which takes a few milliseconds, a packet can be in two of its
/// captures, or not in the one of its connection. They wait in the socket, before any other.
const SETTLING_TIME: Duration = Duration::from_millis(10);

/// How many numbers are tried for a new group.
#[cfg(target_os = "linux")]
const GROUP_ATTEMPTS: usize = 8;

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
    settling: Settling,
    /// Tells what the system drops. `None` if it cannot.
    #[cfg(target_os = "linux")]
    drops: Option<SocketDrops>,
}

/// Whether what is read is thrown away. See [`SETTLING_TIME`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Settling {
    /// From the first read.
    Pending,
    Until(Instant),
    Done,
}

impl Settling {
    /// Before each read: the time counts from the first one.
    fn start(&mut self) {
        if *self == Self::Pending {
            *self = match Instant::now().checked_add(SETTLING_TIME) {
                Some(end) => Self::Until(end),
                None => Self::Done,
            };
        }
    }

    /// Whether to throw away what was just read, which may have waited for long to arrive.
    fn discards(&mut self) -> bool {
        match *self {
            Self::Done => return false,
            Self::Until(end) if Instant::now() >= end => *self = Self::Done,
            Self::Pending | Self::Until(_) => {}
        }
        *self != Self::Done
    }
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
        Self::open_with(&find(interface_name)?, Self::config())
            .map_err(|e| io::Error::new(e.kind(), format!("cannot open {interface_name}: {e}")))
    }

    /// Starts `readers` captures on `interface_name` that share its packets: the kernel gives both
    /// directions of a connection to the same one (`PACKET_FANOUT_HASH` of `packet(7)`).
    ///
    /// All of them must be open for as long as one is read: the kernel does not skip a capture that
    /// nobody reads, and when one is closed it shares the connections again.
    ///
    /// # Errors
    ///
    /// As [`Self::open`]. Also if the interface is down and the kernel needs it up to make a group.
    #[cfg(target_os = "linux")]
    pub fn open_group(interface_name: &str, readers: NonZeroUsize) -> io::Result<Vec<Self>> {
        let interface = find(interface_name)?;
        let mut attempts = 1..=GROUP_ATTEMPTS;
        loop {
            attempts.next();
            match Self::try_group(&interface, readers) {
                // The number is used by another program.
                Err(e) if e.kind() == io::ErrorKind::InvalidInput && !attempts.is_empty() => {}
                Err(e) => {
                    return Err(io::Error::new(
                        e.kind(),
                        format!("cannot share {interface_name} between {readers} readers: {e}"),
                    ));
                }
                Ok(captures) => return Ok(captures),
            }
        }
    }

    /// Opens a group with a random number, `InvalidInput` if it is used.
    ///
    /// The kernel lets any program join a group, and it would lose the packets that the new captures
    /// get. But only with the same type, so a capture of another type tells if the number is free.
    #[cfg(target_os = "linux")]
    fn try_group(interface: &NetworkInterface, readers: NonZeroUsize) -> io::Result<Vec<Self>> {
        let [high, low, ..] = RandomState::new().hash_one(interface.index).to_be_bytes();
        let group_id = u16::from_be_bytes([high, low]);
        let config = |fanout_type| Config {
            linux_fanout: Some(FanoutOption {
                group_id,
                fanout_type,
                // Only the first fragment has the ports that choose the reader, so the kernel joins them
                // before it chooses. Only IPv4.
                defrag: true,
                rollover: false,
            }),
            ..Self::config()
        };
        drop(Self::open_with(interface, config(FanoutType::CPU))?);
        (0..readers.get())
            .map(|_| Self::open_with(interface, config(FanoutType::HASH)).map(Self::settling))
            .collect()
    }

    /// Opens the capture on a socket made here, to know its number.
    #[cfg(target_os = "linux")]
    fn open_with(interface: &NetworkInterface, config: Config) -> io::Result<Self> {
        let (socket, number) = packet_socket()?;
        let capture = Self::open_channel(interface, Config { socket_fd: Some(socket), ..config })?;
        let drops = match SocketDrops::new(number) {
            Ok(drops) => Some(drops),
            Err(e) => {
                warn!("The packets that the system drops are not counted: {e}");
                None
            }
        };
        Ok(Self { drops, ..capture })
    }

    #[cfg(not(target_os = "linux"))]
    fn open_with(interface: &NetworkInterface, config: Config) -> io::Result<Self> {
        Self::open_channel(interface, config)
    }

    fn open_channel(interface: &NetworkInterface, config: Config) -> io::Result<Self> {
        match datalink::channel(interface, config)? {
            Channel::Ethernet(_, receiver) => {
                let opened = interface.clone();
                let exists = move || {
                    datalink::interfaces()
                        .iter()
                        .any(|other| other.index == opened.index && other.name == opened.name)
                };
                Ok(Self::from_parts(receiver, interface, Box::new(exists)))
            }
            _ => Err(io::Error::other("unhandled channel type")),
        }
    }

    /// A capture that reads from `receiver`.
    #[doc(hidden)]
    pub fn from_parts(
        receiver: Box<dyn DataLinkReceiver>,
        interface: &NetworkInterface,
        exists: Box<dyn Fn() -> bool + Send>,
    ) -> Self {
        Self {
            receiver,
            layout: Layout::of(interface),
            exists,
            interrupted: false,
            settling: Settling::Done,
            #[cfg(target_os = "linux")]
            drops: None,
        }
    }

    /// Throws away what it reads at first, as a capture of a group does.
    #[doc(hidden)]
    pub fn settling(self) -> Self {
        Self { settling: Settling::Pending, ..self }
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

    fn resumed(&mut self) {
        if self.interrupted {
            info!("Reading from the interface again");
            self.interrupted = false;
        }
    }
}

impl Source for LiveCapture {
    /// The next frame, or [`Next::Idle`] after [`CAPTURE_POLL_INTERVAL`] without any.
    ///
    /// While the interface is down there are no frames; the capture goes on when it is up again.
    ///
    /// # Errors
    ///
    /// If the interface no longer exists. The capture cannot go on.
    fn next_frame(&mut self) -> io::Result<Next> {
        self.settling.start();
        match self.receiver.next() {
            Ok(_) if self.settling.discards() => {
                self.resumed();
                Ok(Next::Idle)
            }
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
                // The socket gives this error once, and can be read after it. Any other fails at once,
                // for as long as the interface is down.
                if e.kind() != io::ErrorKind::NetworkDown {
                    thread::sleep(RETRY_INTERVAL);
                }
                Ok(Next::Idle)
            }
            Err(e) => Err(io::Error::new(e.kind(), format!("the interface is gone: {e}"))),
        }
    }

    #[cfg(target_os = "linux")]
    fn dropped(&mut self) -> Option<u64> {
        match self.drops.as_mut()?.take() {
            Ok(dropped) => Some(dropped),
            Err(e) => {
                warn!("The packets that the system drops are no longer counted: {e}");
                self.drops = None;
                None
            }
        }
    }

    /// The system does not say it, or only to `unsafe` code.
    #[cfg(not(target_os = "linux"))]
    fn dropped(&mut self) -> Option<u64> {
        None
    }
}

fn find(interface_name: &str) -> io::Result<NetworkInterface> {
    datalink::interfaces()
        .into_iter()
        .find(|interface| interface.name == interface_name)
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                format!("could not find network interface {interface_name}"),
            )
        })
}
