//! Worker routing for parallel mode: both directions of a TCP connection go to one worker.

use crate::shared::link::{LinkType, TcpEndpoints};
use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};

/// Hashes the TCP connection of a frame, the same in both directions.
///
/// Returns `None` if the frame is not IPv4/IPv6 TCP or is cut off before the end of
/// the TCP header.
#[inline]
pub fn hash_connection(frame: &[u8], link: LinkType) -> Option<usize> {
    let TcpEndpoints { src_ip, dst_ip, src_port, dst_port } = TcpEndpoints::of(frame, link)?;
    let (src, dst) = ((src_ip, src_port), (dst_ip, dst_port));
    let (first, second) = if src <= dst { (src, dst) } else { (dst, src) };
    let mut hasher = DefaultHasher::new();
    first.hash(&mut hasher);
    second.hash(&mut hasher);
    Some(hasher.finish() as usize)
}
