//! The timestamp each side of a connection sent in the handshake.

use super::calculator::{NoFrequency, measure};
use super::observable::ObservableUptime;
use crate::output::UptimeRole;
use std::net::IpAddr;
use std::time::{Duration, SystemTime};
use tracing::debug;
use ttl_cache::TtlCache;

/// How long p0f follows a connection (`CONN_MAX_AGE`).
pub(super) const CONNECTION_MAX_AGE: Duration = Duration::from_secs(30);

/// The sender and the receiver of a packet.
#[derive(Debug, Hash, Eq, PartialEq, Clone, Copy)]
pub struct Connection {
    pub src_ip: IpAddr,
    pub src_port: u16,
    pub dst_ip: IpAddr,
    pub dst_port: u16,
}

impl Connection {
    /// The packets of the other side.
    fn reversed(&self) -> Self {
        Self {
            src_ip: self.dst_ip,
            src_port: self.dst_port,
            dst_ip: self.src_ip,
            dst_port: self.src_port,
        }
    }
}

/// The timestamp of a packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TcpTimestamp {
    /// Timestamp value (TSval) from the TCP option
    pub ts_val: u32,
    /// When the packet was captured
    pub received: SystemTime,
}

/// One side of a connection.
struct Side {
    role: UptimeRole,
    handshake: TcpTimestamp,
    /// The clock was measured, or is not one: p0f does it once per connection.
    measured: bool,
}

/// The connections whose handshake had timestamps, by the sender of the packets.
pub struct TimestampTracker {
    sides: TtlCache<Connection, Side>,
}

impl TimestampTracker {
    /// Follows at most `max_sides` sides, two per connection.
    #[must_use]
    pub fn new(max_sides: usize) -> Self {
        Self { sides: TtlCache::new(max_sides) }
    }

    /// Keeps the timestamp of a SYN, that starts a connection.
    pub fn syn(&mut self, sender: Connection, timestamp: TcpTimestamp) {
        // Of a connection before, on the same ports.
        self.sides.remove(&sender.reversed());
        self.sides.remove(&sender);
        self.insert(sender, UptimeRole::Client, timestamp);
    }

    /// Keeps the timestamp of a SYN+ACK. Only of the first one: the next are copies.
    pub fn syn_ack(&mut self, sender: Connection, timestamp: TcpTimestamp) {
        if !self.sides.contains_key(&sender) {
            self.insert(sender, UptimeRole::Server, timestamp);
        }
    }

    fn insert(&mut self, sender: Connection, role: UptimeRole, handshake: TcpTimestamp) {
        // Zero is a host that hides its clock.
        if handshake.ts_val != 0 {
            let side = Side { role, handshake, measured: false };
            self.sides.insert(sender, side, CONNECTION_MAX_AGE);
        }
    }

    /// The uptime of the sender of a packet after the handshake, once per connection.
    ///
    /// `None` if the handshake was not seen: nothing else tells which side is the client.
    pub fn uptime(
        &mut self,
        sender: &Connection,
        timestamp: TcpTimestamp,
    ) -> Option<(UptimeRole, ObservableUptime)> {
        if timestamp.ts_val == 0 {
            return None;
        }
        let side = self.sides.get_mut(sender).filter(|side| !side.measured)?;
        match measure(side.handshake, timestamp) {
            Ok(uptime) => {
                side.measured = true;
                Some((side.role, uptime))
            }
            Err(NoFrequency::NotYet) => None,
            Err(NoFrequency::NotAClock) => {
                debug!("No uptime of the {} in {sender:?}: not a clock", side.role);
                side.measured = true;
                None
            }
        }
    }

    /// The side a sender is and the timestamp of its handshake.
    #[doc(hidden)]
    pub fn handshake(&self, sender: &Connection) -> Option<(UptimeRole, TcpTimestamp)> {
        self.sides
            .get(sender)
            .map(|side| (side.role, side.handshake))
    }
}
