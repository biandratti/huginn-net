//! Analyzer metrics, one block per protocol.
//!
//! Each enabled protocol is counted as its own crate's analyzer would count it: every TCP packet
//! is `processed` once per protocol, and each result counts under its protocol. Blocks are
//! [`AnalyzerStats`] without `workers` (sequential).
//!
//! Same counters as the protocol crates (catalog in [`huginn_net_tcp::metrics`]): monotonic and
//! cumulative across `analyze_*` calls.

use crate::analyzer::AnalysisConfig;
use crate::output::FingerprintResult;
use crate::process::{ProtocolErrors, Stage};
use huginn_net_tcp::shared::stats::{
    Counters, FlowCounts, FlowMetric, KindCounts, ResultKinds, WorkSide,
};
use huginn_net_tcp::{AnalyzerStats, Metric, StatsHandle};
use std::fmt;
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

// The same names as the protocol crates, which read them from their own results.
const TCP: ResultKinds<FingerprintResult> = ResultKinds::new(&[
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
]);
const HTTP: ResultKinds<FingerprintResult> = ResultKinds::new(&[
    #[cfg(any(feature = "http-p0f-request", feature = "http-akamai"))]
    ("request", |result| result.http_requests.len() as u64),
    #[cfg(feature = "http-p0f-response")]
    ("response", |result| result.http_response.is_some().into()),
]);
const TLS: ResultKinds<FingerprintResult> =
    ResultKinds::new(&[("client_hello", |result| result.tls_client.is_some().into())]);

// The same as the protocol crates.
const TCP_FLOWS: &[FlowMetric] = &[FlowMetric::Repeated];
const HTTP_FLOWS: &[FlowMetric] = &[
    #[cfg(any(
        feature = "http-p0f-request",
        feature = "http-p0f-response",
        feature = "http-akamai"
    ))]
    FlowMetric::Incomplete,
    #[cfg(feature = "http-keylog")]
    FlowMetric::Undecrypted,
];
const TLS_FLOWS: &[FlowMetric] = &[FlowMetric::Incomplete];

/// Written only by the thread running `analyze_*`.
#[derive(Debug, Clone)]
pub(crate) struct ProtocolCounters {
    tcp: Option<Arc<Counters>>,
    http: Option<Arc<Counters>>,
    tls: Option<Arc<Counters>>,
}

impl ProtocolCounters {
    pub(crate) fn new(config: &AnalysisConfig) -> Self {
        let counters = |enabled: bool, protocol, kinds, flows| {
            enabled.then(|| Counters::new(protocol, kinds, flows, None))
        };
        Self {
            tcp: counters(config.tcp_enabled, "tcp", &TCP, TCP_FLOWS),
            http: counters(config.http_enabled, "http", &HTTP, HTTP_FLOWS),
            tls: counters(config.tls_enabled, "tls", &TLS, TLS_FLOWS),
        }
    }

    pub(crate) fn handle(&self) -> HuginnNetStatsHandle {
        let handle = |counters: &Option<Arc<Counters>>| {
            counters.as_ref().map(|c| StatsHandle::new(Arc::clone(c)))
        };
        HuginnNetStatsHandle {
            tcp: handle(&self.tcp),
            http: handle(&self.http),
            tls: handle(&self.tls),
        }
    }

    pub(crate) fn ignored(&self) {
        for counters in [&self.tcp, &self.http, &self.tls].into_iter().flatten() {
            counters.first().read.ignored.incr();
        }
    }

    /// Adds the packets that the system lost: none of the protocols saw them.
    pub(crate) fn dropped(&self, packets: Option<u64>) {
        for counters in [&self.tcp, &self.http, &self.tls].into_iter().flatten() {
            counters.add_dropped(packets);
        }
    }

    pub(crate) fn processed(&self) {
        self.each(|work| work.processed.incr());
    }

    pub(crate) fn filtered(&self) {
        self.each(|work| work.filtered.incr());
    }

    pub(crate) fn failed(&self, stage: Stage) {
        match stage {
            Stage::NotTcp => {}
            Stage::Packet => self.each(|work| work.errors.incr()),
        }
    }

    /// Counts each error under its protocol.
    pub(crate) fn protocol_errors(&self, errors: &ProtocolErrors) {
        for (counters, failed) in [
            (&self.tcp, errors.tcp.is_some()),
            (&self.http, errors.http.is_some()),
            (&self.tls, errors.tls.is_some()),
        ] {
            if failed {
                with_work(counters, |work| work.errors.incr());
            }
        }
    }

    /// Counts what each protocol found following its connections.
    pub(crate) fn flows(
        &self,
        tcp: FlowCounts,
        http: huginn_net_http::shared::stats::FlowCounts,
        tls: huginn_net_tls::shared::stats::FlowCounts,
    ) {
        with_work(&self.tcp, |work| work.add_flows(tcp));
        with_work(&self.http, |work| {
            work.add_flows(FlowCounts {
                repeated: http.repeated,
                evicted: http.evicted,
                incomplete: http.incomplete,
                undecrypted: http.undecrypted,
            });
        });
        with_work(&self.tls, |work| {
            work.add_flows(FlowCounts {
                repeated: tls.repeated,
                evicted: tls.evicted,
                incomplete: tls.incomplete,
                undecrypted: tls.undecrypted,
            });
        });
    }

    /// Counts the results under their protocols. Call once they are sent.
    pub(crate) fn results(&self, counts: &ResultCounts) {
        with_work(&self.tcp, |work| work.add_results(&counts.tcp));
        with_work(&self.http, |work| work.add_results(&counts.http));
        with_work(&self.tls, |work| work.add_results(&counts.tls));
    }

    fn each(&self, f: impl Fn(&WorkSide)) {
        for counters in [&self.tcp, &self.http, &self.tls] {
            with_work(counters, &f);
        }
    }
}

/// Calls `f` on the counters of a protocol, if it is enabled.
fn with_work(counters: &Option<Arc<Counters>>, f: impl Fn(&WorkSide)) {
    if let Some(counters) = counters {
        f(&counters.first().work);
    }
}

/// How many results of each kind there are, per protocol.
pub(crate) struct ResultCounts {
    tcp: KindCounts,
    http: KindCounts,
    tls: KindCounts,
}

impl ResultCounts {
    pub(crate) fn of(result: &FingerprintResult) -> Self {
        Self { tcp: TCP.count(result), http: HTTP.count(result), tls: TLS.count(result) }
    }
}
