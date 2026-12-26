//! The clock of one side of a connection, measured once.

use super::calculator::{NoFrequency, measure};
use super::observable::ObservableUptime;
use std::time::SystemTime;
use tracing::debug;

/// The timestamp of a packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TcpTimestamp {
    /// Timestamp value (TSval) from the TCP option
    pub ts_val: u32,
    /// When the packet was captured
    pub received: SystemTime,
}

/// The clock of one side.
#[derive(Default)]
pub(crate) enum Clock {
    /// Its SYN or SYN+ACK had no timestamp, or was not seen.
    #[default]
    Unknown,
    /// Not measured yet, with the timestamp of its SYN or SYN+ACK.
    Since(TcpTimestamp),
    /// Measured, or not a clock: p0f does it once per connection.
    Done,
}

impl Clock {
    /// From the timestamp of a SYN or SYN+ACK. Zero is a host that hides its clock.
    pub(crate) fn new(handshake: Option<TcpTimestamp>) -> Self {
        match handshake {
            Some(timestamp) if timestamp.ts_val != 0 => Self::Since(timestamp),
            _ => Self::Unknown,
        }
    }

    pub(crate) const fn is_measuring(&self) -> bool {
        matches!(self, Self::Since(_))
    }

    /// The uptime when the host sent `current`, the first time it can be measured.
    pub(crate) fn measure(&mut self, current: TcpTimestamp) -> Option<ObservableUptime> {
        let Self::Since(handshake) = *self else {
            return None;
        };
        if current.ts_val == 0 {
            return None;
        }
        match measure(handshake, current) {
            Ok(uptime) => {
                *self = Self::Done;
                Some(uptime)
            }
            Err(NoFrequency::NotYet) => None,
            Err(NoFrequency::NotAClock) => {
                debug!("No uptime: the timestamps are not the ones of a clock");
                *self = Self::Done;
                None
            }
        }
    }
}
