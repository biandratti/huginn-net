#![forbid(unsafe_code)]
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
//! | `stable-v1` | No      | Adds [`Signature::generate_ja4_stable_v1`] / [`ObservableTlsClient::ja4_stable_v1`]: JA4 minus [`S1_SESSION_EXTENSIONS`]. Widen the list per call with [`Signature::generate_ja4_stable_v1_excluding`], or for capture with [`HuginnNetTls::with_s1_excluded_extensions`]. |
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
//! ## Parallel mode and statistics
//!
//! [`HuginnNetTls::with_parallel`] takes a [`ParallelConfig`] (workers, queue size per worker);
//! packets are routed to workers by flow (both directions of a connection on one worker).
//! [`HuginnNetTls::stats`] returns a [`StatsHandle`] whose [`StatsHandle::snapshot`] gives an
//! [`AnalyzerStats`] in either mode: packets processed, filtered and failed, results per kind,
//! and in parallel mode the pool ([`PoolStats`]: dispatched, dropped, discarded, per worker).
//! [`AnalyzerStats::metrics`] and [`metrics::CATALOG`] feed an application's telemetry backend
//! without a dependency here.
//! [`ShutdownConfig`] sets how a run stops (see [`HuginnNetTls::with_shutdown`]).

pub mod analyzer;
pub mod error;
pub mod filter;
pub mod fingerprint;
pub mod output;
pub mod parser;
pub mod process;
#[doc(hidden)]
pub mod shared;

// Backward-compat module shims: re-export so old paths still compile
// (types are the same objects, no mismatch)
pub mod tls {
    pub use crate::fingerprint::*;
}
pub mod observable {
    pub use crate::fingerprint::{ObservableTlsClient, ObservableTlsPackage};
}
pub mod tls_process {
    pub use crate::process::tls::*;
}
pub mod tls_client_hello_reader {
    pub use crate::parser::client_hello_reader::*;
}
pub mod packet_hash {
    pub use crate::parser::hash::*;
}
pub mod packet_parser {
    pub use crate::parser::packet::*;
}
pub mod raw_filter {
    pub use crate::filter::raw::*;
}
/// The metric catalog: every metric [`AnalyzerStats::metrics`] can report, for metric backends
/// that register their instruments up front.
pub mod metrics {
    pub use crate::shared::stats::{
        CATALOG, Descriptor, Metric, PACKETS_DISCARDED, PACKETS_DISPATCHED, PACKETS_DROPPED,
        PACKETS_ERRORS, PACKETS_FILTERED, PACKETS_PROCESSED, QUEUE_DEPTH, RESULTS,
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
pub use process::{FlowKey, ObservablePackage, TlsFlow, process_ipv4_packet, process_ipv6_packet};
pub use shared::pool::{InvalidConfig, ParallelConfig};
pub use shared::shutdown::ShutdownConfig;
pub use shared::stats::{AnalyzerStats, Metric, PoolStats, ResultCount, StatsHandle, WorkerStats};
