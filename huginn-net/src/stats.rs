//! Analyzer metrics, one block per protocol.
//!
//! Each enabled protocol is counted as its own crate's analyzer would count it: every TCP packet
//! is `processed` once per protocol, and each result counts under its protocol.
//!
//! Same counters as the protocol crates (catalog in [`huginn_net_tcp::metrics`]): monotonic and
//! cumulative across `analyze_*` calls.

use crate::analyzer::AnalysisConfig;
use crate::output::FingerprintResult;
use huginn_net_tcp::shared::stats::{Counters, FlowMetric, Protocol, ResultKinds};
use huginn_net_tcp::{AnalyzerStats, Metric, StatsHandle};
use std::fmt;
use std::num::NonZeroUsize;
use std::sync::Arc;

/// Metrics of a [`HuginnNet`](crate::HuginnNet) analyzer, one block per protocol. `None` for
/// a protocol disabled in [`AnalysisConfig`].
///
/// An unreadable IP or TCP header is an error for every protocol. A non-TCP packet is
/// ignored. An error in one protocol counts for that protocol only: the others still
/// process the packet.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct HuginnNetStats {
    /// TCP metrics; results `syn`, `syn_ack`, `client_mtu`, `server_mtu`, `client_uptime`,
    /// `server_uptime`.
    pub tcp: Option<AnalyzerStats>,
    /// HTTP metrics; results `request`, `response`.
    pub http: Option<AnalyzerStats>,
    /// TLS metrics; results `client_hello`.
    pub tls: Option<AnalyzerStats>,
}

impl HuginnNetStats {
    /// Blocks of the enabled protocols: TCP, HTTP, TLS.
    pub fn protocols(&self) -> impl Iterator<Item = &AnalyzerStats> {
        self.tcp.iter().chain(&self.http).chain(&self.tls)
    }

    /// Metrics of every enabled protocol. See [`AnalyzerStats::metrics`].
    pub fn metrics(&self) -> impl Iterator<Item = Metric> + '_ {
        self.protocols().flat_map(AnalyzerStats::metrics)
    }
}

impl fmt::Display for HuginnNetStats {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (index, stats) in self.protocols().enumerate() {
            let separator = if index == 0 { "" } else { "\n" };
            write!(f, "{separator}{stats}")?;
        }
        Ok(())
    }
}

/// Read access to a [`HuginnNet`](crate::HuginnNet) analyzer's metrics. Cheap to clone.
#[derive(Debug, Clone)]
pub struct HuginnNetStatsHandle {
    tcp: Option<StatsHandle>,
    http: Option<StatsHandle>,
    tls: Option<StatsHandle>,
}

impl HuginnNetStatsHandle {
    /// A handle on the counters of the protocols that are enabled.
    pub(crate) fn new([tcp, http, tls]: &ProtocolCounters, config: &AnalysisConfig) -> Self {
        let handle = |enabled: bool, counters: &Arc<Counters>| {
            enabled.then(|| StatsHandle::new(Arc::clone(counters)))
        };
        Self {
            tcp: handle(config.tcp_enabled, tcp),
            http: handle(config.http_enabled, http),
            tls: handle(config.tls_enabled, tls),
        }
    }

    /// Current values. Exact once `analyze_*` has returned; during a run blocks may be
    /// slightly out of sync.
    pub fn snapshot(&self) -> HuginnNetStats {
        HuginnNetStats {
            tcp: self.tcp.as_ref().map(StatsHandle::snapshot),
            http: self.http.as_ref().map(StatsHandle::snapshot),
            tls: self.tls.as_ref().map(StatsHandle::snapshot),
        }
    }
}

// The same as the protocol crates, which read them from their own results.
const TCP: Protocol<FingerprintResult> = Protocol {
    name: "tcp",
    result_kinds: ResultKinds::new(&[
        #[cfg(feature = "tcp-syn")]
        ("syn", |result| result.tcp_syn.is_some().into()),
        #[cfg(feature = "tcp-syn-ack")]
        ("syn_ack", |result| result.tcp_syn_ack.is_some().into()),
        #[cfg(feature = "tcp-mtu")]
        ("client_mtu", |result| result.tcp_client_mtu.is_some().into()),
        #[cfg(feature = "tcp-mtu")]
        ("server_mtu", |result| result.tcp_server_mtu.is_some().into()),
        #[cfg(feature = "tcp-uptime")]
        ("client_uptime", |result| result.tcp_client_uptime.is_some().into()),
        #[cfg(feature = "tcp-uptime")]
        ("server_uptime", |result| result.tcp_server_uptime.is_some().into()),
    ]),
    flow_metrics: &[FlowMetric::Repeated],
};
const HTTP: Protocol<FingerprintResult> = Protocol {
    name: "http",
    result_kinds: ResultKinds::new(&[
        #[cfg(any(feature = "http-p0f-request", feature = "http-akamai"))]
        ("request", |result| result.http_requests.len() as u64),
        #[cfg(feature = "http-p0f-response")]
        ("response", |result| result.http_response.is_some().into()),
    ]),
    flow_metrics: &[
        #[cfg(any(
            feature = "http-p0f-request",
            feature = "http-p0f-response",
            feature = "http-akamai"
        ))]
        FlowMetric::Incomplete,
        #[cfg(feature = "http-keylog")]
        FlowMetric::Undecrypted,
    ],
};
const TLS: Protocol<FingerprintResult> = Protocol {
    name: "tls",
    result_kinds: ResultKinds::new(&[("client_hello", |result| {
        result.tls_client.is_some().into()
    })]),
    flow_metrics: &[FlowMetric::Incomplete],
};

/// The order of everything that there is for each protocol.
pub(crate) const PROTOCOLS: &[Protocol<FingerprintResult>] = &[TCP, HTTP, TLS];

/// One for each of [`PROTOCOLS`]. Those of a protocol that is not enabled are not reported.
pub(crate) type ProtocolCounters = [Arc<Counters>; 3];

/// `workers` is `None` in sequential mode.
pub(crate) fn counters(workers: Option<NonZeroUsize>) -> ProtocolCounters {
    [&TCP, &HTTP, &TLS].map(|protocol| Counters::new(protocol, workers))
}
