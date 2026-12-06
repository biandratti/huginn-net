//! Worker routing for parallel mode: every packet of a TCP connection, in both directions, goes
//! to the same worker.

use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};

/// Hashes the TCP connection of a packet for worker assignment.
///
/// The two endpoints (IP address and port) are hashed in a canonical order, so both directions
/// of a connection get the same hash and reach the same worker, which keeps the connection's
/// state: the SYN's MSS for the SYN+ACK (TCP), the request for its response (HTTP), the
/// connection's close for its ClientHello flow (TLS).
///
/// Returns `None` when the packet has no TCP connection to read: no IPv4 or IPv6 header, not
/// TCP, or its ports cut off.
#[inline]
pub fn hash_connection(packet: &[u8]) -> Option<usize> {
    // Skip Ethernet header (14 bytes) if present
    // Both IPv4 (0x0800) and IPv6 (0x86DD) use same offset
    let ip_start: usize = if packet.len() > 14
        && ((packet[12] == 0x08 && packet[13] == 0x00)
            || (packet[12] == 0x86 && packet[13] == 0xDD))
    {
        14
    } else {
        0 // Raw IP packet
    };
    let ip_packet = packet.get(ip_start..)?;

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
