#![forbid(unsafe_code)]
#![warn(missing_docs)]
#![cfg_attr(docsrs, feature(doc_cfg))]

//! Standalone HTTP fingerprinting (p0f-style) analyzer.
//!
//! `huginn-net-http` is intentionally independent of any signature database:
//! you can use it to extract observable HTTP signals from raw traffic without
//! pulling in `huginn-net-db`. To enable matching against the bundled
//! signatures, plug a [`HttpMatcher`] implementation
//! (`huginn-net-db` provides `SharedHttpSignatureMatcher`) via
//! [`HuginnNetHttp::with_matcher`]. An optional [`ObservedOsSource`]
//! (via [`HuginnNetHttp::with_observed_os`]) compares the User-Agent OS
//! to the OS seen on the network.
//!
//! ## Cargo Features
//!
//! **All features are opt-in**: the default build is an empty shell that
//! exposes only the always-on raw parsers and the matcher trait surface.
//! Pick the analyses you actually consume, or use the convenience
//! [`full`](#cargo-features) alias for every
//! fingerprint (including future axes added in later releases).
//!
//! | Feature        | Default | Description                                                                                                                                                  |
//! |----------------|---------|--------------------------------------------------------------------------------------------------------------------------------------------------------------|
//! | `full`         | No      | Every fingerprint: `p0f-request`, `p0f-response` and `akamai`. New fingerprints are added to it. `json` and `keylog` are not in it: add them by name.                |
//! | `p0f-request`  | No      | p0f-style fingerprinting of HTTP request side (client → server): header order, `Accept-Language`, User-Agent, browser matching. Gates `p0f` in [`ObservableHttpRequest`], and `browser_matched`, `params` and `ua_os` in [`HttpRequestOutput`]. |
//! | `p0f-response` | No      | p0f-style fingerprinting of HTTP response side (server → client): header order, web-server matching. Gates [`HttpResponseOutput`].                           |
//! | `akamai`       | No      | Akamai HTTP/2 client fingerprinting from SETTINGS/WINDOW_UPDATE/PRIORITY frames. It is in [`ObservableHttpRequest::akamai`], without the field `p0f` if `p0f-request` is off. Also on its own, from the bytes of the client: [`AkamaiReader`] and `extract_akamai_fingerprint*`. |
//! | `keylog`       | No      | **Experimental**: its API can change in a minor release. Reads the HTTP requests of TLS 1.2 and 1.3 connections, with the secrets that the client wrote to a key log (`SSLKEYLOGFILE`): [`KeyLog`] and [`HuginnNetHttp::with_keylog`]. Turns `akamai` on. Only for test data. Not included in `full`. |
//! | `json`         | No      | Enables [`serde::Serialize`] on [`HttpAnalysisResult`] and HTTP output types for JSON/NDJSON consumers. Not included in `full`. |
//!
//! When a build disables every feature that would consume a packet's side
//! (request or response), `process_tcp_packet` short-circuits at the top:
//! no flow-cache lookup, no SYN insertion, no payload reassembly. The
//! requests are read with `p0f-request` or `akamai`: each one adds its
//! fingerprint, and what was read is the same with both.
//!
//! The always-on raw parsers (`parse_http1_request`, `parse_http2_request`,
//! `Http1Processor`, `Http2Processor`) and the `HttpMatcher` trait surface
//! stay compiled regardless of the feature set so external consumers can keep
//! using them.
//!
//! Common opt-in examples:
//!
//! ```toml
//! # Every fingerprint, and the ones that later versions add.
//! huginn-net-http = { version = "2.0.0", features = ["full"] }
//!
//! # Observation-only client side, no `akamai`.
//! huginn-net-http = { version = "2.0.0", features = ["p0f-request"] }
//!
//! # Akamai HTTP/2 fingerprinting only, no p0f path compiled in at all.
//! huginn-net-http = { version = "2.0.0", features = ["akamai"] }
//! ```
//!
//! ## Options and metrics
//!
//! - [`HuginnNetHttp::with_parallel`] takes the number of workers. Each connection has
//!   its worker. In live capture on Linux the workers read from the interface; otherwise one thread
//!   reads the packets and queues them.
//! - [`HuginnNetHttp::stats`] returns a [`StatsHandle`]. [`StatsHandle::snapshot`] gives an
//!   [`AnalyzerStats`], with a [`WorkerStats`] for each worker in parallel mode.
//! - [`AnalyzerStats::metrics`] and [`metrics::CATALOG`] are for exporting to a telemetry backend.
//! - [`HuginnNetHttp::with_all_requests`] reads every request of a connection, not only the first.
//! - [`HuginnNetHttp::with_drain_delay`]: how long the capture goes on after the cancel signal.

// ---------------------------------------------------------------------------
// Domain modules (canonical locations)
// ---------------------------------------------------------------------------
/// The Akamai fingerprint of an HTTP/2 client.
#[cfg(feature = "akamai")]
pub mod akamai;
/// The analyzer: [`HuginnNetHttp`].
pub mod analyzer;
/// The error: [`HuginnNetHttpError`].
pub mod error;
/// What HTTP/1 and HTTP/2 share: headers, signatures and the OS of the `User-Agent`.
pub mod http;
/// HTTP/1.
pub mod http1;
/// HTTP/2.
pub mod http2;
/// Decrypts TLS with the secrets of a key log: [`KeyLog`].
#[cfg(feature = "keylog")]
#[cfg_attr(docsrs, doc(cfg(feature = "keylog")))]
pub mod keylog;
pub mod matcher_api;
/// The results.
pub mod output;
/// From a raw frame to its IP packet.
pub mod parser;
/// From an IP packet to its results.
pub mod process;
#[doc(hidden)]
pub mod shared;

// ---------------------------------------------------------------------------
// Top-level re-exports
// ---------------------------------------------------------------------------
#[cfg(feature = "akamai")]
pub use akamai::extractor::{extract_akamai_fingerprint, extract_akamai_fingerprint_from_bytes};
#[cfg(feature = "akamai")]
pub use akamai::{
    Akamai, AkamaiReader, Http2Priority, ParsedAkamai, PseudoHeader, SettingId, SettingParameter,
};
pub use analyzer::HuginnNetHttp;
pub use error::*;
pub use filter::*;
pub use http::observable::*;
pub use http::{TlsVersion, Transport};
pub use http1::process::{Http1Processor, parse_http1_request};
pub use http2::process::{Http2Processor, parse_http2_request};
pub use http2::{HTTP2_CONNECTION_PREFACE, Http2Frame, Http2FrameType, Http2Parser};
#[cfg(feature = "keylog")]
pub use keylog::{DecryptError, KeyLog};
pub use matcher_api::{HttpMatcher, HttpRequestMatch, HttpResponseMatch, UaOsMatch};
pub use output::*;
#[doc(hidden)]
pub use process::HttpPacketProcessor;
pub use process::{HttpFlows, HttpProcessors};
pub use process::{SharedHttpMatcher, SharedObservedOsSource};
pub use process::{process_ipv4_packet, process_ipv6_packet};
pub use shared::filter;
pub use shared::link::{LinkType, UnsupportedLinkType};
pub use shared::parse::{Malformed, Parsed};
pub use shared::pool::InvalidConfig;
pub use shared::stats::{AnalyzerStats, Metric, ResultCount, StatsHandle, WorkerStats};
pub use ua_os::{
    NotCheckedReason, ObservedOs, ObservedOsInput, ObservedOsSource, UaOsAgreement,
    check_ua_os_agreement,
};

// ---------------------------------------------------------------------------
// Public module aliases
// Convenience paths that expose domain sub-modules at well-known names.
// ---------------------------------------------------------------------------

/// Same as [`akamai::extractor`].
#[cfg(feature = "akamai")]
pub mod akamai_extractor {
    pub use crate::akamai::extractor::*;
}

/// Same as [`akamai::reader`].
#[cfg(feature = "akamai")]
pub mod akamai_reader {
    pub use crate::akamai::reader::*;
}

/// Same as [`http::observable`].
pub mod display {
    pub use crate::http::observable::*;
}

/// Same as [`http::common`].
pub mod http_common {
    pub use crate::http::common::*;
}

/// Same as [`http::ua_os`].
pub mod ua_os {
    pub use crate::http::ua_os::*;
}

/// Same as [`http::languages`].
pub mod http_languages {
    pub use crate::http::languages::*;
}

/// Same as [`http::observable`].
pub mod observable {
    pub use crate::http::observable::*;
}

/// Same as [`process::flow`].
pub mod http_process {
    pub use crate::process::flow::*;
}

/// Same as [`http1::parser`].
pub mod http1_parser {
    pub use crate::http1::parser::*;
}

/// Same as [`http1::process`].
pub mod http1_process {
    pub use crate::http1::process::*;
}

/// [`http2::frames`] and [`http2::parser`].
pub mod http2_parser {
    pub use crate::http2::frames::*;
    pub use crate::http2::parser::*;
}

/// Same as [`http2::process`].
pub mod http2_process {
    pub use crate::http2::process::*;
}

/// Same as [`parser::hash`].
pub mod packet_hash {
    pub use crate::parser::hash::*;
}

/// Same as [`parser::packet`].
pub mod packet_parser {
    pub use crate::parser::packet::*;
}

/// Every metric [`AnalyzerStats::metrics`] can report.
pub mod metrics {
    pub use crate::shared::stats::{
        CATALOG, CONNECTIONS_EVICTED, CONNECTIONS_UNDECRYPTED, Descriptor, MESSAGES_INCOMPLETE,
        Metric, PACKETS_DROPPED, PACKETS_ERRORS, PACKETS_FILTERED, PACKETS_IGNORED,
        PACKETS_PROCESSED, PACKETS_REPEATED, RESULTS,
    };
}

/// Same as [`filter::raw`].
pub mod raw_filter {
    pub use crate::filter::raw::*;
}
