#![forbid(unsafe_code)]
#![warn(missing_docs)]
#![cfg_attr(docsrs, feature(doc_cfg))]

//! TLS fingerprinting and JA4 analysis.
//!
//! ## Cargo Features
//!
//! **All features are opt-in**: the default build provides the core JA4
//! fingerprinting flow. Opt into [`full`](#cargo-features) for everything
//! this version offers (including future axes added in later releases).
//!
//! | Feature     | Default | Description |
//! |-------------|---------|-------------|
//! | `full`      | No      | Convenience alias for "everything this version offers" (currently `stable-v1`). Stable across version upgrades. |
//! | `stable-v1` | No      | Adds [`ClientHello::generate_ja4_stable_v1`] / [`ObservableTlsClient::ja4_stable_v1`]: JA4 minus [`S1_SESSION_EXTENSIONS`]. Widen the list per call with [`ClientHello::generate_ja4_stable_v1_excluding`], or for capture with [`HuginnNetTls::with_s1_excluded_extensions`]. |
//! | `json`      | No      | Enables [`serde::Serialize`] on [`TlsClientOutput`] for JSON/NDJSON consumers. Not included in `full`. |
//!
//! Common opt-in examples:
//!
//! ```toml
//! # Everything this version offers (forward-compatible).
//! huginn-net-tls = { version = "2.0.0", features = ["full"] }
//!
//! # Core JA4 only, no stable variant.
//! huginn-net-tls = "2.0.0"
//! ```
//!
//! ## Parallel mode and metrics
//!
//! - [`HuginnNetTls::with_parallel`] takes the number of workers. Each connection has
//!   its worker. In live capture on Linux the workers read from the interface; otherwise one thread
//!   reads the packets and queues them.
//! - [`HuginnNetTls::stats`] returns a [`StatsHandle`]. [`StatsHandle::snapshot`] gives an
//!   [`AnalyzerStats`], with a [`WorkerStats`] for each worker in parallel mode.
//! - [`AnalyzerStats::metrics`] and [`metrics::CATALOG`] are for telemetry exporters.
//! - [`HuginnNetTls::with_drain_delay`]: how long the capture goes on after the cancel signal.

/// The analyzer: [`HuginnNetTls`].
pub mod analyzer;
/// The error: [`HuginnNetTlsError`].
pub mod error;
/// The ClientHello and its JA4.
pub mod fingerprint;
/// The results.
pub mod output;
/// From a raw frame to its IP packet, and the reader of a ClientHello that comes in parts.
pub mod parser;
/// From an IP packet to its results.
pub mod process;
#[doc(hidden)]
pub mod shared;

// Backward-compat module shims: re-export so old paths still compile
// (types are the same objects, no mismatch)
/// Same as [`fingerprint`].
pub mod tls {
    pub use crate::fingerprint::*;
}
/// What is observed of a TLS client.
pub mod observable {
    pub use crate::fingerprint::{ObservableTlsClient, ObservableTlsPackage};
}
/// Same as [`process::tls`].
pub mod tls_process {
    pub use crate::process::tls::*;
}
/// Same as [`parser::client_hello_reader`].
pub mod tls_client_hello_reader {
    pub use crate::parser::client_hello_reader::*;
}
/// Same as [`parser::hash`].
pub mod packet_hash {
    pub use crate::parser::hash::*;
}
/// Same as [`parser::packet`].
pub mod packet_parser {
    pub use crate::parser::packet::*;
}
/// The filter applied to a raw frame, before it is parsed.
pub mod raw_filter {
    pub use crate::filter::raw::*;
}
/// Every metric [`AnalyzerStats::metrics`] can report.
pub mod metrics {
    pub use crate::shared::stats::{
        CATALOG, CONNECTIONS_EVICTED, CONNECTIONS_UNDECRYPTED, Descriptor, MESSAGES_INCOMPLETE,
        Metric, PACKETS_DROPPED, PACKETS_ERRORS, PACKETS_FILTERED, PACKETS_IGNORED,
        PACKETS_PROCESSED, PACKETS_REPEATED, RESULTS,
    };
}

// Re-exports: public API surface
pub use analyzer::HuginnNetTls;
pub use error::*;
pub use filter::*;
pub use fingerprint::*;
pub use output::*;
pub use parser::TlsClientHelloReader;
#[doc(hidden)]
pub use process::TlsPacketProcessor;
pub use process::tls::{
    parse_tls_client_hello, parse_tls_client_hello_ja4, process_tls_ipv4, process_tls_ipv6,
};
pub use process::{FlowKey, ObservablePackage, TlsFlows, process_ipv4_packet, process_ipv6_packet};
pub use shared::filter;
pub use shared::link::{LinkType, UnsupportedLinkType};
pub use shared::parse::{Malformed, Parsed};
pub use shared::pool::InvalidConfig;
pub use shared::stats::{AnalyzerStats, Metric, ResultCount, StatsHandle, WorkerStats};
