//! Worker routing for parallel mode: both directions of a TCP connection go to one worker.

use crate::shared::link::LinkType;
use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};

/// Hashes the TCP connection of a frame, the same in both directions.
///
/// Returns `None` if the frame is not IPv4/IPv6 TCP or is cut off before the ports.
#[inline]
pub fn hash_connection(frame: &[u8], link: LinkType) -> Option<usize> {
    let ip_packet = link.ip_packet(frame)?;

    let (src_ip, dst_ip, tcp_header) = match ip_packet.first().map(|b| b >> 4) {
        Some(4) if ip_packet.len() >= 20 && ip_packet[9] == 6 => {
            let header_len = usize::from(ip_packet[0] & 0x0F).saturating_mul(4);
            (&ip_packet[12..16], &ip_packet[16..20], ip_packet.get(header_len..)?)
        }
        Some(6) if ip_packet.len() >= 40 && ip_packet[6] == 6 => {
            (&ip_packet[8..24], &ip_packet[24..40], ip_packet.get(40..)?)
        }
        _ => return None,
    };
    let ports = tcp_header.get(..4)?;

    let src = (src_ip, u16::from_be_bytes([ports[0], ports[1]]));
    let dst = (dst_ip, u16::from_be_bytes([ports[2], ports[3]]));
    let (first, second) = if src <= dst { (src, dst) } else { (dst, src) };
    let mut hasher = DefaultHasher::new();
    first.hash(&mut hasher);
    second.hash(&mut hasher);
    Some(hasher.finish() as usize)
}
