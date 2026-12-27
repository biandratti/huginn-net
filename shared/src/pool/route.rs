//! Worker routing for parallel mode: both directions of a TCP connection go to one worker.

use crate::shared::link::{IpPacket, LinkType, TcpPeers, parse_packet};
use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};

/// Hashes the TCP connection of a frame, the same in both directions.
///
/// `None` if the frame is not TCP over IPv4 or IPv6. If its TCP header is cut off, only the IP
/// addresses count, and if its IP header is, any worker will do.
#[inline]
pub fn hash_connection(frame: &[u8], link: LinkType) -> Option<usize> {
    let mut hasher = DefaultHasher::new();
    match parse_packet(frame, link) {
        IpPacket::CutOff => frame.hash(&mut hasher),
        packet => {
            let TcpPeers { src, dst } = TcpPeers::of(&packet)?;
            let (first, second) = if src <= dst { (src, dst) } else { (dst, src) };
            first.hash(&mut hasher);
            second.hash(&mut hasher);
        }
    }
    Some(hasher.finish() as usize)
}
