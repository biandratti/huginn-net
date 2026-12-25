use super::common::{HostRole, IpPort};
use std::fmt;
use std::fmt::Formatter;

/// Holds uptime information derived from TCP timestamp analysis.
#[derive(Debug)]
#[cfg_attr(feature = "json", derive(serde::Serialize))]
pub struct UptimeOutput {
    pub source: IpPort,
    pub destination: IpPort,
    pub role: HostRole,
    pub days: u32,
    pub hours: u32,
    pub min: u32,
    pub up_mod_days: u32,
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
