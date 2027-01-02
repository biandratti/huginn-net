#![forbid(unsafe_code)]
#![warn(missing_docs)]
#![cfg_attr(docsrs, feature(doc_cfg))]

//! TCP fingerprinting primitives.
//!
//! This crate is intentionally **independent of any signature database**.
//! It exposes:
//! - [`tcp`] pure data types describing a TCP fingerprint.
//! - [`P0fTcp`] what was observed on the wire.
//! - [`matcher_api::TcpMatcher`] the trait any database/matcher implements
//!   to provide OS/MTU matches.
//! - [`HuginnNetTcp`] the high-level capture/processing entry point that
//!   plugs an arbitrary matcher in.
//!
//! In the default workspace setup, `huginn-net-db` provides
//! `TcpSignatureMatcher`, which loads p0f-style signatures and implements
//! [`matcher_api::TcpMatcher`].
//!
//! ## Cargo Features
//!
//! **All features are opt-in**: the default build is an empty shell that
//! exposes only the traits and entry points. Pick the analyses you actually
//! consume, or use the convenience [`full`](#cargo-features) alias to opt
//! into everything this version offers (including future axes added in
//! later releases).
//!
//! | Feature   | Default | Description                                                                                                            |
//! |-----------|---------|------------------------------------------------------------------------------------------------------------------------|
//! | `full`    | No      | Convenience alias for "everything this version offers" (currently `syn` + `syn-ack` + `mtu` + `uptime`). Stable across version upgrades; additions land here automatically. |
//! | `syn`     | No      | TCP SYN OS fingerprinting (client → server, request side). Gates [`SynTCPOutput`].                                     |
//! | `syn-ack` | No      | TCP SYN+ACK OS fingerprinting (server → client, response side). Gates [`SynAckTCPOutput`]. Still inspects SYN packets to store the peer MSS used as a window divisor (does not emit client OS matches unless `syn` is also on). |
//! | `mtu`     | No      | MTU of **both client and server**, from the TCP MSS option of SYN and SYN+ACK. Gates [`mtu`] and [`MTUOutput`]. |
//! | `uptime`  | No      | Uptime estimation from TCP timestamps for **both client and server** sides. Gates [`uptime`]. |
//! | `json`    | No      | Enables [`serde::Serialize`] on [`TcpAnalysisResult`] and TCP output types for JSON/NDJSON consumers. Not included in `full`. |
//!
//! Whatever the features are, connections are followed as p0f does: a SYN or SYN+ACK sent again is
//! reported once. The uptime needs the whole handshake, and is measured until a FIN, a RST, a
//! missing packet or 30 seconds.
//!
//! Common opt-in examples:
//!
//! ```toml
//! # Everything this version offers (forward-compatible).
//! huginn-net-tcp = { version = "2.0.0", features = ["full"] }
//!
//! # Cherry-pick only what you need (smallest possible build).
//! huginn-net-tcp = { version = "2.0.0", features = ["syn"] }
//! ```
//!
//! ## Parallel mode and metrics
//!
//! [`HuginnNetTcp::with_parallel`] takes the number of workers. Each connection has its
//! worker. In live capture on Linux the workers read from the interface; otherwise one thread reads
//! the packets and queues them.
//!
//! [`HuginnNetTcp::stats`] returns a [`StatsHandle`]. Its [`StatsHandle::snapshot`] is an
//! [`AnalyzerStats`], with a [`WorkerStats`] for each worker in parallel mode. Use [`AnalyzerStats::metrics`] and
//! [`metrics::CATALOG`] for telemetry export.
//!
//! [`HuginnNetTcp::with_drain_delay`]: how long the capture goes on after the cancel signal.

/// The analyzer: [`HuginnNetTcp`].
pub mod analyzer;
/// The error: [`HuginnNetTcpError`].
pub mod error;
pub mod matcher_api;
/// The MTU of the link of a host, from the MSS it announces.
#[cfg(feature = "mtu")]
pub mod mtu;
/// The results.
pub mod output;
/// From a raw frame to its IP packet.
pub mod parser;
/// From an IP packet to its results.
pub mod process;
#[doc(hidden)]
pub mod shared;
/// The parts of a TCP fingerprint.
pub mod tcp;
#[cfg(feature = "uptime")]
pub mod uptime;

// Re-exports from new canonical locations
pub use analyzer::{HuginnNetTcp, SharedTcpMatcher};
pub use error::*;
pub use filter::*;
#[cfg(feature = "mtu")]
pub use mtu::ObservableMtu;
pub use output::*;
#[doc(hidden)]
pub use process::TcpPacketProcessor;
pub use process::{ConnectionTracker, process_ipv4_packet, process_ipv6_packet};
pub use shared::filter;
pub use shared::link::{LinkType, UnsupportedLinkType};
pub use shared::parse::Malformed;
pub use shared::pool::InvalidConfig;
pub use shared::stats::{AnalyzerStats, Metric, ResultCount, StatsHandle, WorkerStats};
pub use tcp::observable::{ObservableTcp, P0fTcp};
#[cfg(feature = "uptime")]
pub use uptime::{ObservableUptime, TcpTimestamp};

// ---------------------------------------------------------------------------
// Public module aliases
// Convenience paths that expose domain sub-modules at well-known names.
// ---------------------------------------------------------------------------

/// Same as [`tcp::observable`].
pub mod display {
    pub use crate::tcp::observable::*;
}

/// Same as [`tcp::ip_options`].
pub mod ip_options {
    pub use crate::tcp::ip_options::*;
}

/// What is observed of a host: its fingerprint, MTU and uptime.
pub mod observable {
    #[cfg(feature = "mtu")]
    pub use crate::mtu::ObservableMtu;
    pub use crate::tcp::observable::{ObservableTcp, P0fTcp};
    #[cfg(feature = "uptime")]
    pub use crate::uptime::ObservableUptime;
}

/// Same as [`parser::hash`].
pub mod packet_hash {
    pub use crate::parser::hash::*;
}

/// Same as [`parser::packet`].
pub mod packet_parser {
    pub use crate::parser::packet::*;
}

/// Every metric [`AnalyzerStats::metrics`] can report, for backends that register them up front.
pub mod metrics {
    pub use crate::shared::stats::{
        CATALOG, CONNECTIONS_EVICTED, CONNECTIONS_UNDECRYPTED, Descriptor, MESSAGES_INCOMPLETE,
        Metric, PACKETS_DROPPED, PACKETS_ERRORS, PACKETS_FILTERED, PACKETS_IGNORED,
        PACKETS_PROCESSED, PACKETS_REPEATED, RESULTS,
    };
}

/// The filter applied to a raw frame, before it is parsed.
pub mod raw_filter {
    pub use crate::filter::raw::*;
}

/// Same as [`tcp::syn_options`].
pub mod syn_options {
    pub use crate::tcp::syn_options::*;
}

/// Same as [`process::flow`].
pub mod tcp_process {
    pub use crate::process::flow::*;
}

/// Same as [`tcp::ttl`].
pub mod ttl {
    pub use crate::tcp::ttl::*;
}

/// Same as [`tcp::window_size`].
pub mod window_size {
    pub use crate::tcp::window_size::*;
}
