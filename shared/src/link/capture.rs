//! Where the frames come from.

use super::frame::Frame;
use super::live::LiveCapture;
use super::pcap::PcapCapture;
use super::pcapng::PcapNgCapture;
use pcap_file::pcapng::blocks::SECTION_HEADER_BLOCK;
use std::fs::File;
use std::io::{self, Cursor, Read};
use std::path::Path;

/// The bytes of a capture file.
pub(crate) type FileReader = Box<dyn Read + Send>;

/// An open capture.
pub enum Capture {
    /// A network interface.
    Live(LiveCapture),
    /// A pcap file.
    Pcap(PcapCapture),
    /// A pcapng file.
    PcapNg(PcapNgCapture),
}

/// What a capture gives.
pub enum Next {
    /// A captured frame.
    Packet(Frame),
    /// No frame within the poll interval, only in a live capture.
    Idle,
    /// The end, only in a file.
    End,
}

/// Gives the frames of a capture, one at a time.
pub trait Source {
    /// The next frame.
    ///
    /// # Errors
    ///
    /// If the capture cannot go on: the interface no longer exists, or the file cannot be read.
    fn next_frame(&mut self) -> io::Result<Next>;

    /// How many packets the system has lost since the last call, because they were not read in time.
    /// `None` if it does not say. A file loses none.
    fn dropped(&mut self) -> Option<u64>;
}

/// Frames that are in memory: none is lost.
impl<F: FnMut() -> io::Result<Next>> Source for F {
    fn next_frame(&mut self) -> io::Result<Next> {
        self()
    }

    fn dropped(&mut self) -> Option<u64> {
        Some(0)
    }
}

impl Capture {
    /// Starts capturing on a network interface.
    ///
    /// # Errors
    ///
    /// As [`LiveCapture::open`].
    pub fn interface(name: &str) -> io::Result<Self> {
        LiveCapture::open(name).map(Self::Live)
    }

    /// Opens the pcap or pcapng file at `path`.
    ///
    /// # Errors
    ///
    /// If it cannot be opened, or as [`Self::read`].
    pub fn file(path: impl AsRef<Path>) -> io::Result<Self> {
        let path = path.as_ref();
        File::open(path)
            .and_then(Self::read)
            .map_err(|e| io::Error::new(e.kind(), format!("cannot open {}: {e}", path.display())))
    }

    /// Reads a pcap or pcapng file. Its first bytes tell which one it is.
    ///
    /// # Errors
    ///
    /// If it is neither of them, or is a pcap of an unsupported link type.
    pub fn read(mut file: impl Read + Send + 'static) -> io::Result<Self> {
        // A pcapng file starts with the type of this block, the same in both byte orders.
        let pcapng = SECTION_HEADER_BLOCK.to_be_bytes();
        let mut start = [0; 4];
        file.read_exact(&mut start).map_err(|e| match e.kind() {
            io::ErrorKind::UnexpectedEof => invalid("too short for a pcap or pcapng file"),
            _ => e,
        })?;
        let file: FileReader = Box::new(Cursor::new(start).chain(file));
        if start == pcapng {
            PcapNgCapture::new(file).map(Self::PcapNg)
        } else {
            PcapCapture::new(file).map(Self::Pcap)
        }
    }
}

impl Source for Capture {
    fn next_frame(&mut self) -> io::Result<Next> {
        match self {
            Self::Live(capture) => capture.next_frame(),
            Self::Pcap(capture) => capture.next_frame(),
            Self::PcapNg(capture) => capture.next_frame(),
        }
    }

    fn dropped(&mut self) -> Option<u64> {
        match self {
            Self::Live(capture) => capture.dropped(),
            Self::Pcap(_) | Self::PcapNg(_) => Some(0),
        }
    }
}

/// The error of data that cannot be read.
pub(crate) fn invalid(error: impl Into<Box<dyn std::error::Error + Send + Sync>>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, error)
}
