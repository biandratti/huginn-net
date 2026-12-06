//! Analyzer statistics: one block per protocol.
//!
//! [`HuginnNet`](crate::HuginnNet) analyzes every packet for TCP, HTTP and TLS in one pass and
//! counts each protocol on its own, as if it were that protocol's analyzer: a packet is
//! `processed` once per enabled protocol, a result counts under the protocol that produced it.
//! Each block is an [`AnalyzerStats`] (`pool` is always `None`: the analyzer is sequential), and
//! [`HuginnNetStats::metrics`] reports the blocks of every enabled protocol, told apart by their
//! `protocol` attribute.
//!
//! The counters are the ones of the protocol crates (see [`huginn_net_tcp::metrics`] for the
//! metric catalog): monotonic, cumulative over every `analyze_*` call, read without locking.

use crate::analyzer::AnalysisConfig;
use crate::output::FingerprintResult;
use crate::process::Stage;
use huginn_net_tcp::shared::stats::{Counters, WorkSide};
use huginn_net_tcp::{AnalyzerStats, Metric, StatsHandle};
use std::fmt;
use std::sync::Arc;

/// Statistics of a [`HuginnNet`](crate::HuginnNet) analyzer, one block per protocol; `None` for
/// a protocol disabled in [`AnalysisConfig`].
///
/// Per block, once a run has ended, `packets == processed`. A packet the IP or TCP header of
/// which cannot be read is an error for every enabled protocol; a packet that is not TCP is
/// processed and produces nothing. One protocol failing on a packet stops the analysis of that
/// packet (HTTP runs first, then TCP, then TLS).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct HuginnNetStats {
    /// TCP statistics; results `syn`, `syn_ack`, `mtu`, `uptime`.
    pub tcp: Option<AnalyzerStats>,
    /// HTTP statistics; results `request`, `response`.
    pub http: Option<AnalyzerStats>,
    /// TLS statistics; results `client_hello`.
    pub tls: Option<AnalyzerStats>,
}

impl HuginnNetStats {
    /// The blocks of the enabled protocols, in the order TCP, HTTP, TLS.
    pub fn protocols(&self) -> impl Iterator<Item = &AnalyzerStats> {
        self.tcp.iter().chain(&self.http).chain(&self.tls)
    }

    /// Every value of the metric catalog for every enabled protocol (attribute `protocol`).
    /// See [`AnalyzerStats::metrics`].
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

/// Read access to a [`HuginnNet`](crate::HuginnNet) analyzer's statistics, from any thread.
/// Cheap to clone.
#[derive(Debug, Clone)]
pub struct HuginnNetStatsHandle {
    tcp: Option<StatsHandle>,
    http: Option<StatsHandle>,
    tls: Option<StatsHandle>,
}

impl HuginnNetStatsHandle {
    /// Current values. During a run the counters are read one by one, so the blocks can be
    /// slightly off from each other; once `analyze_*` has returned the snapshot is exact.
    pub fn snapshot(&self) -> HuginnNetStats {
        HuginnNetStats {
            tcp: self.tcp.as_ref().map(StatsHandle::snapshot),
            http: self.http.as_ref().map(StatsHandle::snapshot),
            tls: self.tls.as_ref().map(StatsHandle::snapshot),
        }
    }
}

// Protocol labels and result kinds of the protocol crates, so the blocks match theirs.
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

/// The counters of every enabled protocol. Written only by the thread running `analyze_*`.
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

    /// A packet read from the capture.
    pub(crate) fn processed(&self) {
        self.each(|work| work.processed.incr());
    }

    /// A packet rejected by the raw filter.
    pub(crate) fn filtered(&self) {
        self.each(|work| work.filtered.incr());
    }

    /// A packet whose analysis stopped at `stage`.
    pub(crate) fn failed(&self, stage: Stage) {
        match stage {
            Stage::NotTcp => {}
            Stage::Packet => self.each(|work| work.errors.incr()),
            Stage::Tcp => with_work(&self.tcp, |work| work.errors.incr()),
            Stage::Http => with_work(&self.http, |work| work.errors.incr()),
            Stage::Tls => with_work(&self.tls, |work| work.errors.incr()),
        }
    }

    /// The kinds `result` carries, each under its protocol.
    pub(crate) fn results(&self, result: &FingerprintResult) {
        #[cfg(feature = "tcp-syn")]
        if result.tcp_syn.is_some() {
            count_result(&self.tcp, TCP, "syn");
        }
        #[cfg(feature = "tcp-syn-ack")]
        if result.tcp_syn_ack.is_some() {
            count_result(&self.tcp, TCP, "syn_ack");
        }
        #[cfg(feature = "tcp-mtu")]
        if result.tcp_mtu.is_some() {
            count_result(&self.tcp, TCP, "mtu");
        }
        #[cfg(feature = "tcp-uptime")]
        for uptime in [&result.tcp_client_uptime, &result.tcp_server_uptime] {
            if uptime.is_some() {
                count_result(&self.tcp, TCP, "uptime");
            }
        }
        #[cfg(feature = "http-p0f-request")]
        if result.http_request.is_some() {
            count_result(&self.http, HTTP, "request");
        }
        #[cfg(feature = "http-p0f-response")]
        if result.http_response.is_some() {
            count_result(&self.http, HTTP, "response");
        }
        if result.tls_client.is_some() {
            count_result(&self.tls, TLS, "client_hello");
        }
    }

    fn each(&self, f: impl Fn(&WorkSide)) {
        for counters in [&self.tcp, &self.http, &self.tls] {
            with_work(counters, &f);
        }
    }
}

/// Calls `f` with the counters of the single (sequential) block, if the protocol is enabled.
fn with_work(counters: &Option<Arc<Counters>>, f: impl Fn(&WorkSide)) {
    if let Some(worker) = counters.as_deref().and_then(|c| c.worker(0)) {
        f(&worker.work);
    }
}

/// Counts one result of `kind`, looked up in the result kinds of `protocol`.
fn count_result(counters: &Option<Arc<Counters>>, protocol: (&str, &[&str]), kind: &str) {
    let (_, kinds) = protocol;
    if let Some(index) = kinds.iter().position(|k| *k == kind) {
        with_work(counters, |work| {
            if let Some(count) = work.results.get(index) {
                count.incr();
            }
        });
    }
}
