use super::window_size::{WindowMultiplier, detect_win_multi};
use super::{IpVersion, PayloadSize, QuirkSet, TcpOption, Ttl};
use crate::shared::parse::Malformed;
use core::fmt;
use std::fmt::Formatter;

/// The p0f fingerprint of a SYN or SYN+ACK. `to_string()` gives its text.
///
/// Pure data: no matching/scoring methods. The matcher in `huginn-net-db`
/// borrows this struct and compares it against database signatures.
#[derive(Clone, Debug, PartialEq)]
pub struct P0fTcp {
    /// IP version
    pub version: IpVersion,
    /// Initial TTL used by the OS.
    pub ittl: Ttl,
    /// Length of IPv4 options or IPv6 extension headers.
    pub olen: u8,
    /// Maximum segment size, if specified in TCP options.
    pub mss: Option<u16>,
    /// Window size as seen on the wire.
    pub wsize: u16,
    /// IP + TCP header bytes, options included.
    pub tot_hdr: u16,
    /// Window scaling factor, if specified in TCP options.
    pub wscale: Option<u8>,
    /// The sender's timestamp, if the packet has the Timestamps option and it is not cut off.
    /// The last one, if it is repeated.
    pub timestamp: Option<u32>,
    /// Layout and ordering of TCP options, if any.
    pub olayout: Vec<TcpOption>,
    /// Properties and quirks observed in IP or TCP headers.
    pub quirks: QuirkSet,
    /// Payload size classification.
    pub pclass: PayloadSize,
    /// Peer SYN MSS on a SYN+ACK, when the SYN was seen. Always `None` on a SYN.
    pub peer_mss: Option<u16>,
    /// IPv4 DSCP / IPv6 traffic-class bits 2-7. Zero omits `tos:` from params.
    pub tos: u8,
}

impl P0fTcp {
    /// Window as an MSS/MTU multiple, when it is one.
    pub fn window_multiplier(&self) -> Option<WindowMultiplier> {
        detect_win_multi(
            self.wsize,
            self.mss,
            self.tot_hdr,
            self.timestamp.is_some_and(|timestamp| timestamp != 0),
            self.version,
            self.peer_mss,
        )
    }
}

/// What is observed of a SYN or SYN+ACK.
#[derive(Debug, Clone)]
pub struct ObservableTcp {
    /// The p0f fingerprint, which is compared with the signatures.
    pub p0f: P0fTcp,
    /// The TCP options that are not valid, with their position in `olayout`. The signature only has
    /// the quirk `bad`.
    pub malformed: Vec<Malformed>,
}

// ---------------------------------------------------------------------------
// Display implementations
// ---------------------------------------------------------------------------

impl fmt::Display for P0fTcp {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        // Without the option, p0f writes 0: a `*` is any value in a signature.
        let mss = self.mss.unwrap_or(0);
        let wscale = self.wscale.unwrap_or(0);

        write!(f, "{}:{}:{}:{mss}:", self.version, self.ittl, self.olen)?;

        match self.window_multiplier() {
            Some(WindowMultiplier { multiple, of_mtu: true }) => write!(f, "mtu*{multiple}")?,
            Some(WindowMultiplier { multiple, of_mtu: false }) => write!(f, "mss*{multiple}")?,
            None => write!(f, "{}", self.wsize)?,
        }

        write!(f, ",{wscale}:")?;

        for (i, o) in self.olayout.iter().enumerate() {
            if i > 0 {
                f.write_str(",")?;
            }
            write!(f, "{o}")?;
        }

        write!(f, ":{}:{}", self.quirks, self.pclass)
    }
}

impl fmt::Display for ObservableTcp {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        self.p0f.fmt(f)
    }
}
