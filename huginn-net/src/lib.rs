#![forbid(unsafe_code)]
#![warn(missing_docs)]
#![cfg_attr(docsrs, feature(doc_cfg))]

//! Multi-protocol passive fingerprinting library: TCP/HTTP (p0f-style) + TLS (JA4) analysis.
//!
//! ## Cargo Features
//!
//! **All features are opt-in**: the default build is an empty shell. Pick the
//! analyses you actually consume, or use the convenience
//! [`full`](#cargo-features) alias for every
//! fingerprint (including future axes added in later releases).
//!
//! | Feature | Default | Description |
//! |---------|---------|-------------|
//! | `full` | No | Every fingerprint, and the database: `db`, every `tcp-*`, `http-p0f-request`, `http-p0f-response`, `http-akamai` and `tls-stable-v1`. New fingerprints are added to it. `json` and `http-keylog` are not in it: add them by name. |
//! | `db` | No | Pulls in [`huginn_net_db`] and enables p0f signature matching for TCP and HTTP. Combine with any `tcp-*` / `http-*` for label-producing builds; omit for an observation-only build (e.g. JA4-only or downstream consumers that bring their own matcher implementation). |
//! | `tcp-syn` | No | Pass-through for `huginn-net-tcp/syn`: TCP SYN fingerprinting (`FingerprintResult::tcp_syn`). |
//! | `tcp-syn-ack` | No | Pass-through for `huginn-net-tcp/syn-ack`: TCP SYN+ACK fingerprinting (`FingerprintResult::tcp_syn_ack`). |
//! | `tcp-mtu` | No | Pass-through for `huginn-net-tcp/mtu`: MTU of both client and server (`FingerprintResult::tcp_client_mtu` / `tcp_server_mtu`). |
//! | `tcp-uptime` | No | Pass-through for `huginn-net-tcp/uptime`: uptime estimation for both client and server (`FingerprintResult::tcp_client_uptime` / `tcp_server_uptime`). |
//! | `http-p0f-request` | No | Pass-through for `huginn-net-http/p0f-request`: HTTP request fingerprinting (`FingerprintResult::http_requests`, [`HttpRequestOutput`], [`Browser`], [`BrowserQualityMatched`], [`UaOsAgreement`]). |
//! | `http-p0f-response` | No | Pass-through for `huginn-net-http/p0f-response`: HTTP response fingerprinting (`FingerprintResult::http_response`, [`HttpResponseOutput`], [`WebServer`], [`WebServerQualityMatched`]). |
//! | `http-akamai` | No | Pass-through for `huginn-net-http/akamai`: the Akamai fingerprint of HTTP/2 clients. It is in `ObservableHttpRequest::akamai`, in `FingerprintResult::http_requests`. Works without `http-p0f-request`. |
//! | `http-keylog` | No | **Experimental**: its API can change in a minor release. Pass-through for `huginn-net-http/keylog`: HTTP requests of TLS connections, with the secrets that the client wrote to a key log (`HuginnNet::with_keylog`, `KeyLog`). Turns `http-akamai` on. Only for test data. Not included in `full`. |
//! | `tls-stable-v1` | No | Adds `JA4_s1` / `JA4_rs1` via [`huginn_net_tls`]: JA4 minus the session / resumption extension types. Widen the list with `ClientHello::generate_ja4_stable_v1_excluding` or `HuginnNetTls::with_s1_excluded_extensions`. |
//! | `json` | No | Enables [`serde::Serialize`] on [`FingerprintResult`] and analysis output types (pass-through to `huginn-net-tcp/json`, `huginn-net-http/json`, `huginn-net-tls/json`). Not included in `full`. |
//!
//! Each `tcp-*` / `http-*` feature gates the corresponding field on
//! [`FingerprintResult`] and the matching re-exports. Disabling a feature
//! removes its field at compile time and shrinks the result struct. The
//! underlying parser also early-exits when none of the consumers for a
//! packet's side are enabled, so disabling features is a zero-cost
//! optimization, not just a build configuration.
//!
//! Common opt-in examples:
//!
//! ```toml
//! # Every fingerprint, and the ones that later versions add.
//! huginn-net = { version = "2.0.0", features = ["full"] }
//!
//! # p0f-style TCP+HTTP fingerprinting with database matching.
//! huginn-net = { version = "2.0.0", features = ["db", "tcp-syn", "tcp-syn-ack", "http-p0f-request", "http-p0f-response"] }
//!
//! # Observation-only TCP SYN (no database, no matching).
//! huginn-net = { version = "2.0.0", features = ["tcp-syn"] }
//! ```
//!
//! ## Metrics
//!
//! [`HuginnNet::stats`] returns a [`HuginnNetStatsHandle`]. A snapshot, [`HuginnNetStats`],
//! holds one [`AnalyzerStats`] per enabled protocol. [`HuginnNetStats::metrics`] exports them;
//! [`metrics::CATALOG`] lists the metrics. See [`stats`].

// ---------------------------------------------------------------------------
// Domain modules (canonical locations)
// ---------------------------------------------------------------------------
/// The analyzer: [`HuginnNet`].
pub mod analyzer;
/// The error: [`HuginnNetError`].
pub mod error;
/// The results.
pub mod output;
/// From a raw frame to its IP packet.
pub mod parser;
/// From a raw frame to what each protocol observes in it.
pub mod process;
pub mod stats;

// ---------------------------------------------------------------------------
// Top-level re-exports
// ---------------------------------------------------------------------------
pub use analyzer::{AnalysisConfig, HuginnNet};
pub use error::HuginnNetError;
pub use output::FingerprintResult;
pub use process::CapturedPacket;
pub use stats::{HuginnNetStats, HuginnNetStatsHandle};

#[cfg(feature = "db")]
pub use huginn_net_db::{Database, Label, db_matching_trait};

#[cfg(any(feature = "tcp-mtu", feature = "tcp-uptime"))]
pub use huginn_net_tcp::output::HostRole;
#[cfg(any(feature = "tcp-syn", feature = "tcp-syn-ack"))]
pub use huginn_net_tcp::output::OSQualityMatched;
#[cfg(feature = "tcp-syn-ack")]
pub use huginn_net_tcp::output::SynAckTCPOutput;
#[cfg(feature = "tcp-syn")]
pub use huginn_net_tcp::output::SynTCPOutput;
#[cfg(feature = "tcp-uptime")]
pub use huginn_net_tcp::output::UptimeOutput;
#[cfg(feature = "tcp-mtu")]
pub use huginn_net_tcp::output::{MTUOutput, MTUQualityMatched};
pub use huginn_net_tcp::output::{
    MatchQuality as TcpMatchQuality, MatchRank as TcpMatchRank, OperativeSystem,
    OsKind as TcpOsKind,
};
pub use huginn_net_tcp::tcp;
pub use huginn_net_tcp::tcp::Ttl;

#[cfg(feature = "http-akamai")]
pub use huginn_net_http::Akamai;
pub use huginn_net_http::http;
#[cfg(any(feature = "http-p0f-request", feature = "http-akamai"))]
pub use huginn_net_http::observable::ObservableHttpRequest;
#[cfg(feature = "http-p0f-response")]
pub use huginn_net_http::observable::ObservableHttpResponse;
#[cfg(feature = "http-p0f-request")]
pub use huginn_net_http::output::BrowserQualityMatched;
#[cfg(any(feature = "http-p0f-request", feature = "http-akamai"))]
pub use huginn_net_http::output::HttpRequestOutput;
pub use huginn_net_http::output::{
    Browser, MatchQuality as HttpMatchQuality, MatchRank as HttpMatchRank, OsKind as HttpOsKind,
    WebServer,
};
#[cfg(feature = "http-p0f-response")]
pub use huginn_net_http::output::{HttpResponseOutput, WebServerQualityMatched};
#[cfg(feature = "http-keylog")]
pub use huginn_net_http::{DecryptError, KeyLog};
#[cfg(feature = "http-p0f-request")]
pub use huginn_net_http::{
    NotCheckedReason, ObservedOs, ObservedOsInput, ObservedOsSource, UaOsAgreement,
};
#[cfg(any(feature = "http-p0f-request", feature = "http-akamai"))]
pub use huginn_net_http::{TlsVersion, Transport};

pub use huginn_net_tls::ObservableTlsClient;
pub use huginn_net_tls::output::TlsClientOutput;

#[cfg(any(feature = "tcp-syn", feature = "tcp-syn-ack"))]
pub use huginn_net_tcp::observable::ObservableTcp;

pub use huginn_net_tcp;
pub use huginn_net_tcp::{
    AnalyzerStats, FilterConfig, InvalidConfig, IpFilter, LinkType, Metric, PortFilter,
    ResultCount, ShutdownConfig, SubnetFilter, UnsupportedLinkType, metrics,
};

pub use huginn_net_http;
pub use huginn_net_http::{
    FilterConfig as HttpFilterConfig, IpFilter as HttpIpFilter, PortFilter as HttpPortFilter,
    SubnetFilter as HttpSubnetFilter,
};

pub use huginn_net_tls;
pub use huginn_net_tls::{
    FilterConfig as TlsFilterConfig, IpFilter as TlsIpFilter, PortFilter as TlsPortFilter,
    SubnetFilter as TlsSubnetFilter,
};

// ---------------------------------------------------------------------------
// Public module alias
// ---------------------------------------------------------------------------
/// Same as [`parser::packet`].
pub mod packet_parser {
    pub use crate::parser::packet::*;
}
