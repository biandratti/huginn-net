/// What the results share: hosts, systems and the quality of a match.
pub mod common;
/// The MTU of a host.
#[cfg(feature = "mtu")]
pub mod mtu;
/// The fingerprint of a client.
#[cfg(feature = "syn")]
pub mod syn;
/// The fingerprint of a server.
#[cfg(feature = "syn-ack")]
pub mod syn_ack;
/// The uptime of a host.
#[cfg(feature = "uptime")]
pub mod uptime;

#[cfg(all(feature = "json", any(feature = "syn", feature = "syn-ack")))]
pub(crate) fn serialize_display<T: std::fmt::Display, S: serde::Serializer>(
    val: &T,
    s: S,
) -> Result<S::Ok, S::Error> {
    s.serialize_str(&val.to_string())
}

pub use common::*;
#[cfg(feature = "mtu")]
pub use mtu::*;
#[cfg(feature = "syn")]
pub use syn::*;
#[cfg(feature = "syn-ack")]
pub use syn_ack::*;
#[cfg(feature = "uptime")]
pub use uptime::*;

/// Represents the output from TCP analysis.
///
/// This struct contains various optional outputs that can be derived
/// from analyzing TCP packets. Some fields are only present when the
/// corresponding Cargo feature is enabled.
#[derive(Debug)]
#[cfg_attr(feature = "json", derive(serde::Serialize))]
pub struct TcpAnalysisResult {
    /// Information derived from SYN packets.
    ///
    /// Present only when the `syn` feature is enabled.
    #[cfg(feature = "syn")]
    pub syn: Option<SynTCPOutput>,

    /// Information derived from SYN-ACK packets.
    ///
    /// Present only when the `syn-ack` feature is enabled.
    #[cfg(feature = "syn-ack")]
    pub syn_ack: Option<SynAckTCPOutput>,

    /// The Maximum Transmission Unit (MTU) of the link of the client, from its SYN.
    ///
    /// Present only when the `mtu` feature is enabled.
    #[cfg(feature = "mtu")]
    pub client_mtu: Option<MTUOutput>,

    /// The Maximum Transmission Unit (MTU) of the link of the server, from its SYN+ACK.
    ///
    /// Present only when the `mtu` feature is enabled.
    #[cfg(feature = "mtu")]
    pub server_mtu: Option<MTUOutput>,

    /// Information about the client system uptime.
    ///
    /// Present only when the `uptime` feature is enabled.
    #[cfg(feature = "uptime")]
    pub client_uptime: Option<UptimeOutput>,

    /// Information about the server system uptime.
    ///
    /// Present only when the `uptime` feature is enabled.
    #[cfg(feature = "uptime")]
    pub server_uptime: Option<UptimeOutput>,
}

impl TcpAnalysisResult {
    /// Whether the packet has no result.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        [
            #[cfg(feature = "syn")]
            self.syn.is_none(),
            #[cfg(feature = "syn-ack")]
            self.syn_ack.is_none(),
            #[cfg(feature = "mtu")]
            self.client_mtu.is_none(),
            #[cfg(feature = "mtu")]
            self.server_mtu.is_none(),
            #[cfg(feature = "uptime")]
            self.client_uptime.is_none(),
            #[cfg(feature = "uptime")]
            self.server_uptime.is_none(),
        ]
        .into_iter()
        .all(std::convert::identity)
    }
}
