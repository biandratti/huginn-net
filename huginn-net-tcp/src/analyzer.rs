use crate::error::HuginnNetTcpError;
use crate::filter::FilterConfig;
use crate::matcher_api::TcpMatcher;
use crate::output::TcpAnalysisResult;
use crate::process::TcpPacketProcessor;
use crate::shared::link::{Frame, LinkType, LiveCapture};
use crate::shared::pool::{self, InvalidConfig, ParallelConfig};
use crate::shared::shutdown::{Next, ShutdownConfig};
use crate::shared::stats::{Counters, StatsHandle};
use pcap_file::pcap::PcapReader;
use std::fs::File;
use std::num::NonZeroUsize;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::sync::mpsc::Sender;
use tracing::debug;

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
///     HuginnNetTcp::new(1000)?.analyze_pcap("capture.pcap", tx, None)?;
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
///     .analyze_pcap("capture.pcap", tx, None)?;
/// ```
///
/// **Parallel, with statistics:**
///
/// ```no_run
/// use huginn_net_tcp::{HuginnNetTcp, ParallelConfig};
/// use std::sync::mpsc;
///
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// let mut analyzer = HuginnNetTcp::new(1000)?.with_parallel(ParallelConfig::new(4)?);
/// let stats = analyzer.stats(); // readable from any thread
/// let (tx, rx) = mpsc::channel();
/// analyzer.analyze_pcap("capture.pcap", tx, None)?;
/// println!("{}", stats.snapshot());
/// # Ok(())
/// # }
/// ```
pub struct HuginnNetTcp {
    matcher: Option<SharedTcpMatcher>,
    max_connections: NonZeroUsize,
    parallel: Option<ParallelConfig>,
    filter_config: Option<FilterConfig>,
    shutdown_config: ShutdownConfig,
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
            parallel: None,
            filter_config: None,
            shutdown_config: ShutdownConfig::default(),
            counters: Counters::for_processor::<TcpPacketProcessor>(None),
        })
    }

    /// Configure how analysis stops (builder pattern). See [`ShutdownConfig`].
    pub fn with_shutdown(mut self, config: ShutdownConfig) -> Self {
        self.shutdown_config = config;
        self
    }

    /// Enable parallel processing (builder pattern).
    ///
    /// Each `analyze_*` call runs its own pool of `config.workers()` threads. Packets are routed
    /// by connection.
    ///
    /// Resets the statistics: take [`Self::stats`] after this call.
    pub fn with_parallel(mut self, config: ParallelConfig) -> Self {
        self.parallel = Some(config);
        self.counters = Counters::for_processor::<TcpPacketProcessor>(Some(&config));
        self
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

    /// Statistics handle, readable from any thread. Cumulative over `analyze_*` calls.
    pub fn stats(&self) -> StatsHandle {
        StatsHandle::new(Arc::clone(&self.counters))
    }

    /// Runs one analysis, sequential or with a fresh worker pool.
    fn process_with<F>(
        &mut self,
        packet_fn: F,
        sender: Sender<TcpAnalysisResult>,
        cancel_signal: Option<Arc<AtomicBool>>,
    ) -> Result<(), HuginnNetTcpError>
    where
        F: FnMut() -> Next<HuginnNetTcpError>,
    {
        let processor = || {
            TcpPacketProcessor::new(
                self.max_connections.get(),
                self.matcher.as_ref().map(Arc::clone),
                self.filter_config.clone(),
            )
        };
        pool::run(
            packet_fn,
            cancel_signal.as_deref(),
            &self.shutdown_config,
            self.parallel.as_ref(),
            processor,
            &sender,
            &self.counters,
        )?;
        Ok(())
    }

    /// Analyzes TCP packets from a live network interface.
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
        let mut capture = LiveCapture::open(interface_name)
            .map_err(|e| HuginnNetTcpError::Parse(e.to_string()))?;
        debug!("Using network interface: {interface_name}");

        self.process_with(
            move || match capture.next_frame() {
                Ok(Some(frame)) => Next::Packet(frame),
                Ok(None) => Next::Idle,
                Err(e) => {
                    Next::Fatal(HuginnNetTcpError::Parse(format!("Error receiving packet: {e}")))
                }
            },
            sender,
            cancel_signal,
        )
    }

    /// Analyzes TCP packets from a PCAP file.
    ///
    /// # Errors
    ///
    /// If the file cannot be opened, its link type is not supported (see [`LinkType`]), a packet
    /// cannot be read (for example a truncated file), or a worker panicked in parallel mode.
    /// Packets read before the error are still processed.
    pub fn analyze_pcap(
        &mut self,
        pcap_path: &str,
        sender: Sender<TcpAnalysisResult>,
        cancel_signal: Option<Arc<AtomicBool>>,
    ) -> Result<(), HuginnNetTcpError> {
        let file = File::open(pcap_path)
            .map_err(|e| HuginnNetTcpError::Parse(format!("Failed to open PCAP file: {e}")))?;
        let mut pcap_reader = PcapReader::new(file)
            .map_err(|e| HuginnNetTcpError::Parse(format!("Failed to create PCAP reader: {e}")))?;
        let link = LinkType::from_pcap(pcap_reader.header().datalink)
            .map_err(|e| HuginnNetTcpError::Parse(e.to_string()))?;

        self.process_with(
            move || match pcap_reader.next_packet() {
                Some(Ok(packet)) => match Frame::from_pcap(link, &packet) {
                    Ok(frame) => Next::Packet(frame),
                    Err(e) => Next::Fatal(HuginnNetTcpError::Parse(format!(
                        "Error reading PCAP packet: {e}"
                    ))),
                },
                Some(Err(e)) => {
                    Next::Fatal(HuginnNetTcpError::Parse(format!("Error reading PCAP packet: {e}")))
                }
                None => Next::End,
            },
            sender,
            cancel_signal,
        )
    }
}
