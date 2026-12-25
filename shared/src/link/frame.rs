//! A captured frame.

use super::link_type::LinkType;
use pcap_file::pcap::PcapPacket;
use std::io;
use std::time::SystemTime;

/// A captured frame and the link type of its capture.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    /// What precedes the IP packet in `data`.
    pub link: LinkType,
    /// When it was captured, not when it is processed: it may wait in a queue, or in a file.
    /// In a live capture it is when it was read, a bit later than the kernel got it: `pnet` does
    /// not give the time of the kernel.
    pub received: SystemTime,
    /// The bytes captured. Boxed: it takes 8 bytes less than a `Vec` in a worker queue.
    pub data: Box<[u8]>,
}

impl Frame {
    /// A frame received now, in a capture of type `link`.
    pub fn new(link: LinkType, data: Vec<u8>) -> Self {
        Self { link, received: SystemTime::now(), data: data.into_boxed_slice() }
    }

    /// A frame of a capture file of type `link`, with the time the file has for it.
    ///
    /// # Errors
    ///
    /// If the system cannot represent that time.
    pub fn from_pcap(link: LinkType, packet: &PcapPacket<'_>) -> io::Result<Self> {
        let received = SystemTime::UNIX_EPOCH
            .checked_add(packet.timestamp())
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "packet time out of range")
            })?;
        Ok(Self { link, received, data: packet.data().to_vec().into_boxed_slice() })
    }
}
