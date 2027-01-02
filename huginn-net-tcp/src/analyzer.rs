use crate::error::HuginnNetTcpError;
use crate::filter::FilterConfig;
use crate::matcher_api::TcpMatcher;
use crate::output::TcpAnalysisResult;
use crate::process::TcpPacketProcessor;
use crate::shared::link::Capture;
use crate::shared::pool::{InvalidConfig, Run, worker_count};
use crate::shared::stats::{Counters, StatsHandle};
use std::num::NonZeroUsize;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::sync::mpsc::Sender;
use std::time::Duration;

/// Thread-safe TCP matcher, e.g. `huginn_net_db::SharedTcpSignatureMatcher`.
pub type SharedTcpMatcher = Arc<dyn TcpMatcher + Send + Sync>;

/// A TCP-focused passive fingerprinting analyzer.
///
/// `HuginnNetTcp` handles TCP packet analysis for OS fingerprinting,
/// MTU detection, and uptime calculation using p0f-style methodologies.
///
/// Only packets with a fingerprint produce a result.
///
/// # Examples
///
/// **Sequential: raw fingerprints, no database:**
///
/// ```no_run
/// use huginn_net_tcp::HuginnNetTcp;
/// use std::sync::mpsc;
///
/// fn main() -> Result<(), Box<dyn std::error::Error>> {
///     let (tx, rx) = mpsc::channel();
///     HuginnNetTcp::new(1000)?.analyze_file("capture.pcap", tx, None)?;
///     for result in rx {
///         if let Some(syn) = result.syn { println!("{syn}"); }
///     }
///     Ok(())
/// }
/// ```
///
/// **Sequential with p0f OS matching (`huginn-net-db`):**
///
/// ```ignore
/// use huginn_net_tcp::HuginnNetTcp;
/// use huginn_net_db::{Database, SharedTcpSignatureMatcher};
/// use std::sync::{mpsc, Arc};
///
/// let db = Database::load_default()?;
/// let matcher = Arc::new(SharedTcpSignatureMatcher::from_database(&db));
/// let (tx, rx) = mpsc::channel();
/// HuginnNetTcp::new(1000)?
///     .with_matcher(matcher)
///     .analyze_file("capture.pcap", tx, None)?;
/// ```
///
/// **Parallel, with metrics:**
///
/// ```no_run
/// use huginn_net_tcp::HuginnNetTcp;
/// use std::sync::mpsc;
///
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// let mut analyzer = HuginnNetTcp::new(1000)?.with_parallel(4)?;
/// let stats = analyzer.stats(); // readable from any thread
/// let (tx, rx) = mpsc::channel();
/// analyzer.analyze_file("capture.pcap", tx, None)?;
/// println!("{}", stats.snapshot());
/// # Ok(())
/// # }
/// ```
pub struct HuginnNetTcp {
    matcher: Option<SharedTcpMatcher>,
    max_connections: NonZeroUsize,
    workers: Option<NonZeroUsize>,
    filter_config: Option<FilterConfig>,
    drain_delay: Duration,
    counters: Arc<Counters>,
}

impl HuginnNetTcp {
    /// Creates a new instance of `HuginnNetTcp` in sequential mode without a
    /// matcher.
    ///
    /// Use [`HuginnNetTcp::with_matcher`] to plug in a fingerprint matcher
    /// (e.g. `huginn_net_db::TcpSignatureMatcher`). Without a matcher, the
    /// analyzer still extracts raw TCP signatures, MTU, and uptime, but all
    /// `*QualityMatched` results are reported as `Disabled`.
    ///
    /// # Parameters
    /// - `max_connections`: Maximum number of connections to track in the
    ///   connection tracker (per worker in parallel mode).
    ///
    /// # Returns
    /// A new `HuginnNetTcp` instance ready for sequential TCP analysis.
    ///
    /// # Errors
    /// [`InvalidConfig::ZeroMaxConnections`] if `max_connections` is zero.
    pub fn new(max_connections: usize) -> Result<Self, InvalidConfig> {
        let max_connections =
            NonZeroUsize::new(max_connections).ok_or(InvalidConfig::ZeroMaxConnections)?;
        Ok(Self {
            matcher: None,
            max_connections,
            workers: None,
            filter_config: None,
            drain_delay: Duration::ZERO,
            counters: Counters::for_processor::<TcpPacketProcessor>(None),
        })
    }

    /// How long the capture goes on after the cancel signal, so that open connections can finish
    /// (builder pattern). Zero by default.
    pub fn with_drain_delay(mut self, drain_delay: Duration) -> Self {
        self.drain_delay = drain_delay;
        self
    }

    /// Enable parallel processing (builder pattern).
    ///
    /// Each `analyze_*` call runs `workers` threads, and each connection has its worker. In
    /// live capture on Linux the workers read from the interface, and the kernel shares the
    /// connections. Otherwise one more thread reads the packets and queues them to the workers,
    /// which is slower than sequential mode.
    ///
    /// Resets the metrics: take [`Self::stats`] after this call.
    ///
    /// # Errors
    /// [`InvalidConfig::ZeroWorkers`] if `workers` is zero.
    pub fn with_parallel(mut self, workers: usize) -> Result<Self, InvalidConfig> {
        let workers = worker_count(workers)?;
        self.workers = Some(workers);
        self.counters = Counters::for_processor::<TcpPacketProcessor>(Some(workers));
        Ok(self)
    }

    /// Plug in a TCP fingerprint matcher (builder pattern).
    ///
    /// The matcher is shared with the workers. See [`SharedTcpMatcher`].
    pub fn with_matcher(mut self, matcher: SharedTcpMatcher) -> Self {
        self.matcher = Some(matcher);
        self
    }

    /// Configure packet filtering (builder pattern).
    pub fn with_filter(mut self, config: FilterConfig) -> Self {
        self.filter_config = Some(config);
        self
    }

    /// Metrics handle, readable from any thread. Cumulative over `analyze_*` calls.
    pub fn stats(&self) -> StatsHandle {
        StatsHandle::new(Arc::clone(&self.counters))
    }

    fn run<'a>(
        &'a self,
        results: &'a Sender<TcpAnalysisResult>,
        cancel: Option<&'a AtomicBool>,
    ) -> Run<'a, TcpPacketProcessor> {
        Run { cancel, drain_delay: self.drain_delay, results, counters: &self.counters }
    }

    /// Makes the processor of each worker, or the only one in sequential mode.
    fn processors(&self) -> impl Fn() -> TcpPacketProcessor + '_ {
        || {
            TcpPacketProcessor::new(
                self.max_connections.get(),
                self.matcher.as_ref().map(Arc::clone),
                self.filter_config.clone(),
            )
        }
    }

    /// Analyzes TCP packets from a live network interface.
    ///
    /// If the traffic is faster than the analyzer reads, the system drops packets. On Linux,
    /// [`AnalyzerStats::dropped`](crate::AnalyzerStats::dropped) counts them.
    ///
    /// # Errors
    ///
    /// If the interface is not found or cannot be opened, disappears while
    /// capturing, or a worker panicked in parallel mode.
    pub fn analyze_network(
        &mut self,
        interface_name: &str,
        sender: Sender<TcpAnalysisResult>,
        cancel_signal: Option<Arc<AtomicBool>>,
    ) -> Result<(), HuginnNetTcpError> {
        self.run(&sender, cancel_signal.as_deref()).read_interface(
            interface_name,
            self.workers,
            self.processors(),
        )?;
        Ok(())
    }

    /// Analyzes TCP packets from a pcap or pcapng file.
    ///
    /// # Errors
    ///
    /// If the file cannot be opened, its link type is not supported (see
    /// [`LinkType`](crate::LinkType)), a packet cannot be read (for example a truncated file), or a
    /// worker panicked in parallel mode. Packets read before the error are still processed.
    pub fn analyze_file(
        &mut self,
        path: &str,
        sender: Sender<TcpAnalysisResult>,
        cancel_signal: Option<Arc<AtomicBool>>,
    ) -> Result<(), HuginnNetTcpError> {
        let mut capture = Capture::file(path)?;
        self.run(&sender, cancel_signal.as_deref()).read(
            &mut capture,
            self.workers,
            self.processors(),
        )?;
        Ok(())
    }
}
