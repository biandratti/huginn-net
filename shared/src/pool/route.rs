//! Worker routing for parallel mode: both directions of a TCP connection go to one worker.

use crate::shared::link::{LinkType, TcpPeers};
use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};

/// Hashes the TCP connection of a frame, the same in both directions.
///
/// `None` if the frame is not TCP over IPv4 or IPv6. If its TCP header is cut off, only the IP
/// addresses count.
#[inline]
pub fn hash_connection(frame: &[u8], link: LinkType) -> Option<usize> {
    let TcpPeers { src, dst } = TcpPeers::of(frame, link)?;
    let (first, second) = if src <= dst { (src, dst) } else { (dst, src) };
    let mut hasher = DefaultHasher::new();
    first.hash(&mut hasher);
    second.hash(&mut hasher);
    Some(hasher.finish() as usize)
}
