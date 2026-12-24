//! A captured frame.

use super::link_type::LinkType;

/// A captured frame and the link type of its capture.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    /// What precedes the IP packet in `data`.
    pub link: LinkType,
    /// The bytes captured. Boxed: a frame takes 24 bytes in a worker queue, 32 with a `Vec`.
    pub data: Box<[u8]>,
}

impl Frame {
    /// A frame of a capture of type `link`.
    pub fn new(link: LinkType, data: Vec<u8>) -> Self {
        Self { link, data: data.into_boxed_slice() }
    }
}
