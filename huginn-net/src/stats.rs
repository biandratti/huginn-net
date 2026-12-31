//! Analyzer metrics, one block per protocol.
//!
//! Each enabled protocol is counted as its own crate's analyzer would count it: every TCP packet
//! is `processed` once per protocol, and each result counts under its protocol. Blocks are
//! [`AnalyzerStats`] with `pool` always `None` (sequential).
//!
//! Same counters as the protocol crates (catalog in [`huginn_net_tcp::metrics`]): monotonic and
//! cumulative across `analyze_*` calls.

use crate::analyzer::AnalysisConfig;
use crate::output::FingerprintResult;
use crate::process::{ProtocolErrors, Stage};
use huginn_net_tcp::shared::stats::{Counters, FlowCounts, MAX_RESULT_KINDS, WorkSide};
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

// Labels and result kinds taken from the protocol crates.
use huginn_net_http::shared::pool::Processor as _;
use huginn_net_tcp::shared::pool::Processor as _;
use huginn_net_tls::shared::pool::Processor as _;

const TCP: (&str, &[&str]) = (
    huginn_net_tcp::TcpPacketProcessor::PROTOCOL,
    huginn_net_tcp::TcpPacketProcessor::RESULT_KINDS,
);
const HTTP: (&str, &[&str]) = (
    huginn_net_http::HttpPacketProcessor::PROTOCOL,
    huginn_net_http::HttpPacketProcessor::RESULT_KINDS,
);
const TLS: (&str, &[&str]) = (
    huginn_net_tls::TlsPacketProcessor::PROTOCOL,
    huginn_net_tls::TlsPacketProcessor::RESULT_KINDS,
);

/// Written only by the thread running `analyze_*`.
#[derive(Debug)]
pub(crate) struct ProtocolCounters {
    tcp: Option<Arc<Counters>>,
    http: Option<Arc<Counters>>,
    tls: Option<Arc<Counters>>,
}

impl ProtocolCounters {
    pub(crate) fn new(config: &AnalysisConfig) -> Self {
        let counters =
            |enabled: bool, (protocol, kinds): (&'static str, &'static [&'static str])| {
                enabled.then(|| Counters::new(protocol, kinds, None))
            };
        Self {
            tcp: counters(config.tcp_enabled, TCP),
            http: counters(config.http_enabled, HTTP),
            tls: counters(config.tls_enabled, TLS),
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
            counters.ignored().incr();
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
            });
        });
        with_work(&self.tls, |work| {
            work.add_flows(FlowCounts {
                repeated: tls.repeated,
                evicted: tls.evicted,
                incomplete: tls.incomplete,
            });
        });
    }

    /// Counts `kinds` under their protocols. Call once the result is sent.
    pub(crate) fn results(&self, kinds: &ResultKinds) {
        add_results(&self.tcp, &kinds.tcp);
        add_results(&self.http, &kinds.http);
        add_results(&self.tls, &kinds.tls);
    }

    fn each(&self, f: impl Fn(&WorkSide)) {
        for counters in [&self.tcp, &self.http, &self.tls] {
            with_work(counters, &f);
        }
    }
}

/// Calls `f` on the single sequential block, if the protocol is enabled.
fn with_work(counters: &Option<Arc<Counters>>, f: impl Fn(&WorkSide)) {
    if let Some(worker) = counters.as_deref().and_then(|c| c.worker(0)) {
        f(&worker.work);
    }
}

/// The kinds one result carries, per protocol, indexed like that protocol's `results`.
#[derive(Default)]
pub(crate) struct ResultKinds {
    tcp: [u64; MAX_RESULT_KINDS],
    http: [u64; MAX_RESULT_KINDS],
    tls: [u64; MAX_RESULT_KINDS],
}

impl ResultKinds {
    pub(crate) fn of(result: &FingerprintResult) -> Self {
        let mut kinds = Self::default();
        #[cfg(feature = "tcp-syn")]
        if result.tcp_syn.is_some() {
            note(&mut kinds.tcp, TCP, "syn");
        }
        #[cfg(feature = "tcp-syn-ack")]
        if result.tcp_syn_ack.is_some() {
            note(&mut kinds.tcp, TCP, "syn_ack");
        }
        #[cfg(feature = "tcp-mtu")]
        if result.tcp_client_mtu.is_some() {
            note(&mut kinds.tcp, TCP, "client_mtu");
        }
        #[cfg(feature = "tcp-mtu")]
        if result.tcp_server_mtu.is_some() {
            note(&mut kinds.tcp, TCP, "server_mtu");
        }
        #[cfg(feature = "tcp-uptime")]
        if result.tcp_client_uptime.is_some() {
            note(&mut kinds.tcp, TCP, "client_uptime");
        }
        #[cfg(feature = "tcp-uptime")]
        if result.tcp_server_uptime.is_some() {
            note(&mut kinds.tcp, TCP, "server_uptime");
        }
        #[cfg(any(feature = "http-p0f-request", feature = "http-akamai"))]
        for _ in &result.http_requests {
            note(&mut kinds.http, HTTP, "request");
        }
        #[cfg(feature = "http-p0f-response")]
        if result.http_response.is_some() {
            note(&mut kinds.http, HTTP, "response");
        }
        if result.tls_client.is_some() {
            note(&mut kinds.tls, TLS, "client_hello");
        }
        kinds
    }
}

fn note(counts: &mut [u64; MAX_RESULT_KINDS], protocol: (&str, &[&str]), kind: &str) {
    let (_, kinds) = protocol;
    if let Some(n) = kinds
        .iter()
        .position(|k| *k == kind)
        .and_then(|i| counts.get_mut(i))
    {
        *n = n.saturating_add(1);
    }
}

fn add_results(counters: &Option<Arc<Counters>>, counts: &[u64; MAX_RESULT_KINDS]) {
    with_work(counters, |work| {
        for (count, &n) in work.results.iter().zip(counts) {
            if n > 0 {
                count.add(n);
            }
        }
    });
}
