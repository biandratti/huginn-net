//! TCP-only fingerprint database.

use std::str::FromStr;

use crate::database::collection::FingerprintCollection;
use crate::database::constants::DEFAULT_FP_CONTENTS;
use crate::database::keys::TcpIndexKey;
use crate::tcp;
use huginn_net_tcp::observable::P0fTcp;

/// TCP-only fingerprint database: IP/TCP (layer-3/4) signatures plus MTU mappings.
///
/// Holds everything needed to match observed TCP traffic against the p0f
/// database. Independent of HTTP signatures, can be loaded and used on its
/// own (see [`crate::Database`] for the composed database parser when both features are enabled).
#[cfg(feature = "tcp")]
#[derive(Debug, Clone)]
pub struct TcpDatabase {
    /// The classes a label can have, such as `win` or `unix` (`classes` in the file).
    pub classes: Vec<String>,
    /// The types of link of `[mtu]`, with their MTUs.
    pub mtu: Vec<(String, Vec<u16>)>,
    /// The signatures of `[tcp:request]`: the SYN of a client.
    pub tcp_request: FingerprintCollection<P0fTcp, tcp::Signature, TcpIndexKey>,
    /// The signatures of `[tcp:response]`: the SYN+ACK of a server.
    pub tcp_response: FingerprintCollection<P0fTcp, tcp::Signature, TcpIndexKey>,
}

#[cfg(feature = "tcp")]
impl TcpDatabase {
    /// Load only the TCP sub-database from the embedded `p0f.fp`.
    pub fn load_default() -> Result<Self, crate::error::DatabaseError> {
        TcpDatabase::from_str(DEFAULT_FP_CONTENTS).map_err(|e| {
            crate::error::DatabaseError::InvalidConfiguration(format!(
                "Failed to parse embedded default p0f database: {e}"
            ))
        })
    }
}
