//! A captured frame.

use super::capture::invalid;
use super::link_type::LinkType;
use std::io;
use std::time::{Duration, SystemTime};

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

    /// A frame of a capture file of type `link`, captured at `time` since 1970.
    ///
    /// # Errors
    ///
    /// If the system cannot represent that time.
    pub fn captured(link: LinkType, time: Duration, data: &[u8]) -> io::Result<Self> {
        let received = SystemTime::UNIX_EPOCH
            .checked_add(time)
            .ok_or_else(|| invalid("packet time out of range"))?;
        Ok(Self { link, received, data: data.into() })
    }

    /// The IP packet `data`, whose last fragment was captured at `received`.
    pub(crate) fn joined(received: SystemTime, data: Vec<u8>) -> Self {
        Self { link: LinkType::RawIp, received, data: data.into_boxed_slice() }
    }
}
