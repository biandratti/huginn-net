use crate::error::HuginnNetTcpError;
use crate::filter::FilterConfig;
use crate::matcher_api::TcpMatcher;
use crate::output::TcpAnalysisResult;
use crate::process::TcpPacketProcessor;
use crate::shared::pool::{self, ParallelConfig};
use crate::shared::shutdown::{CAPTURE_POLL_INTERVAL, Next, ShutdownConfig};
use crate::shared::stats::{Counters, StatsHandle};
use pcap_file::pcap::PcapReader;
use pnet::datalink::{self, Channel, Config};
use std::fs::File;
use std::io::ErrorKind;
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
/// Only packets that carry a fingerprint produce a result on the channel.
///
/// # Examples
///
/// **Sequential: raw fingerprints, no database:**
///
/// ```no_run
/// use huginn_net_tcp::HuginnNetTcp;
/// use std::sync::mpsc;
///
/// let (tx, rx) = mpsc::channel();
/// HuginnNetTcp::new(1000).analyze_pcap("capture.pcap", tx, None).unwrap();
/// for result in rx {
///     if let Some(syn) = result.syn { println!("{syn}"); }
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
/// let db = Database::load_default().unwrap();
/// let matcher = Arc::new(SharedTcpSignatureMatcher::from_database(&db));
/// let (tx, rx) = mpsc::channel();
/// HuginnNetTcp::new(1000)
///     .with_matcher(matcher)
///     .analyze_pcap("capture.pcap", tx, None)
///     .unwrap();
/// ```
///
/// **Parallel, with statistics:** both directions of a connection always go to the same worker.
///
/// ```no_run
/// use huginn_net_tcp::{HuginnNetTcp, ParallelConfig};
/// use std::sync::mpsc;
///
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// let mut analyzer = HuginnNetTcp::new(1000).with_parallel(ParallelConfig::new(4)?);
/// let stats = analyzer.stats(); // readable from any thread, during and after the run
/// let (tx, rx) = mpsc::channel();
/// analyzer.analyze_pcap("capture.pcap", tx, None)?;
/// println!("{}", stats.snapshot());
/// # Ok(())
/// # }
/// ```
pub struct HuginnNetTcp {
    matcher: Option<SharedTcpMatcher>,
    max_connections: usize,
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
    pub fn new(max_connections: usize) -> Self {
        Self {
            matcher: None,
            max_connections,
            parallel: None,
            filter_config: None,
            shutdown_config: ShutdownConfig::default(),
            counters: Counters::for_processor::<TcpPacketProcessor>(None),
        }
    }

    /// Configure how analysis stops (builder pattern): how long to keep capturing after the
    /// cancel signal, and how long parallel workers may take to finish the packets already
    /// queued. See [`ShutdownConfig`].
    pub fn with_shutdown(mut self, config: ShutdownConfig) -> Self {
        self.shutdown_config = config;
        self
    }

    /// Enable parallel processing (builder pattern).
    ///
    /// Each `analyze_*` call starts `config.workers()` worker threads, dispatches every packet
    /// to one of them by connection (both directions of a connection reach the same worker,
    /// which keeps its flow state), and stops them before returning.
    ///
    /// The statistics start over with the new mode: call [`Self::stats`] after this.
    pub fn with_parallel(mut self, config: ParallelConfig) -> Self {
        self.parallel = Some(config);
        self.counters = Counters::for_processor::<TcpPacketProcessor>(Some(&config));
        self
    }

    /// Plug in a TCP fingerprint matcher (builder pattern).
    ///
    /// The matcher is shared between this analyzer and its workers; pass an
    /// `Arc<dyn TcpMatcher + Send + Sync>` (alias [`SharedTcpMatcher`]).
    pub fn with_matcher(mut self, matcher: SharedTcpMatcher) -> Self {
        self.matcher = Some(matcher);
        self
    }

    /// Configure packet filtering (builder pattern).
    pub fn with_filter(mut self, config: FilterConfig) -> Self {
        self.filter_config = Some(config);
        self
    }

    /// Handle on the analyzer's statistics. Cheap to clone, readable from any thread before,
    /// during and after a run. The counters are cumulative over every `analyze_*` call.
    pub fn stats(&self) -> StatsHandle {
        StatsHandle::new(Arc::clone(&self.counters))
    }

    /// Runs one analysis over `packet_fn`, in sequential mode or with a fresh worker pool, and
    /// returns once every accepted packet is processed or the shutdown timeout has cut the
    /// rest.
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
                self.max_connections,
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

    /// Analyzes network traffic from a live network interface for TCP packets.
    pub fn analyze_network(
        &mut self,
        interface_name: &str,
        sender: Sender<TcpAnalysisResult>,
        cancel_signal: Option<Arc<AtomicBool>>,
    ) -> Result<(), HuginnNetTcpError> {
        let interfaces = datalink::interfaces();
        let interface = interfaces
            .into_iter()
            .find(|iface| iface.name == interface_name)
            .ok_or_else(|| {
                HuginnNetTcpError::Parse(format!(
                    "Could not find network interface: {interface_name}"
                ))
            })?;

        debug!("Using network interface: {}", interface.name);

        // The read timeout lets the capture loop see the cancel signal when no traffic arrives.
        let config = Config {
            promiscuous: true,
            read_timeout: Some(CAPTURE_POLL_INTERVAL),
            ..Config::default()
        };

        let (_tx, mut rx) = match datalink::channel(&interface, config) {
            Ok(Channel::Ethernet(tx, rx)) => (tx, rx),
            Ok(_) => return Err(HuginnNetTcpError::Parse("Unhandled channel type".to_string())),
            Err(e) => {
                return Err(HuginnNetTcpError::Parse(format!("Unable to create channel: {e}")));
            }
        };

        self.process_with(
            move || match rx.next() {
                Ok(packet) => Next::Packet(packet.to_vec()),
                Err(e) if e.kind() == ErrorKind::TimedOut => Next::Idle,
                Err(e) => {
                    Next::Error(HuginnNetTcpError::Parse(format!("Error receiving packet: {e}")))
                }
            },
            sender,
            cancel_signal,
        )
    }

    /// Analyzes TCP packets from a PCAP file.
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

        self.process_with(
            move || match pcap_reader.next_packet() {
                Some(Ok(packet)) => Next::Packet(packet.data().to_vec()),
                Some(Err(e)) => {
                    Next::Error(HuginnNetTcpError::Parse(format!("Error reading PCAP packet: {e}")))
                }
                None => Next::End,
            },
            sender,
            cancel_signal,
        )
    }
}
