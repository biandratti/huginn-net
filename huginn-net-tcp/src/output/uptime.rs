use super::common::{HostRole, IpPort};
use std::fmt;
use std::fmt::Formatter;

/// Holds uptime information derived from TCP timestamp analysis.
#[derive(Debug)]
#[cfg_attr(feature = "json", derive(serde::Serialize))]
pub struct UptimeOutput {
    /// The host the uptime belongs to, the one that sent the packet.
    pub source: IpPort,
    /// The other host.
    pub destination: IpPort,
    /// The side of the connection `source` is.
    pub role: HostRole,
    /// Whole days since the host started.
    pub days: u32,
    /// Hours, on top of `days`.
    pub hours: u32,
    /// Minutes, on top of `hours`.
    pub min: u32,
    /// Days after which the timestamps, and so the uptime, start over.
    pub up_mod_days: u32,
    /// Frequency measured of the clock of the timestamps, in Hz.
    pub freq: f64,
}

impl fmt::Display for UptimeOutput {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "[TCP Uptime - {}] {}:{} → {}:{}\n\
              Uptime: {} days, {} hrs, {} min (modulo {} days)\n\
              Freq:   {:.2} Hz\n",
            self.role.title(),
            self.source.ip,
            self.source.port,
            self.destination.ip,
            self.destination.port,
            self.days,
            self.hours,
            self.min,
            self.up_mod_days,
            self.freq,
        )
    }
}
