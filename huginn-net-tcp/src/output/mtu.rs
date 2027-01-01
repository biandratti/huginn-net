use super::common::{HostRole, IpPort, MatchQuality};
use std::fmt;
use std::fmt::Formatter;

/// The type of link an MTU belongs to.
#[derive(Debug)]
#[cfg_attr(feature = "json", derive(serde::Serialize))]
pub struct MTUQualityMatched {
    /// Its name. `None` if the MTU is not in the database, or there is no matcher.
    pub link: Option<String>,
    /// How good the match is.
    pub quality: MatchQuality,
}

/// The Maximum Transmission Unit (MTU) of the link of a host: the client, from its SYN, or the
/// server, from its SYN+ACK.
///
/// It is the MSS the packet carries plus the headers. Tunnels, PPPoE routers and cloud networks
/// often lower the MSS on the way, so it may describe the path and not the network card.
#[derive(Debug)]
#[cfg_attr(feature = "json", derive(serde::Serialize))]
pub struct MTUOutput {
    /// The host the MTU belongs to, the one that sent the packet.
    pub source: IpPort,
    /// The other host.
    pub destination: IpPort,
    /// The side of the connection `source` is.
    pub role: HostRole,
    /// An estimated link type (e.g., "Ethernet", "PPPoE") based on the calculated MTU.
    pub link: MTUQualityMatched,
    /// The calculated Maximum Transmission Unit (MTU) value in bytes.
    pub mtu: u16,
}

impl fmt::Display for MTUOutput {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "[TCP MTU - {}] {}:{} → {}:{}\n\
              Link:   {}\n\
              MTU:    {}\n",
            self.role.title(),
            self.source.ip,
            self.source.port,
            self.destination.ip,
            self.destination.port,
            self.link
                .link
                .as_ref()
                .map_or("???".to_string(), |link| link.clone()),
            self.mtu,
        )
    }
}
