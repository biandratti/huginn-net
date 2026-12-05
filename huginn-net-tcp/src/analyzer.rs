use crate::error::HuginnNetTcpError;
use crate::filter::FilterConfig;
use crate::filter::raw as raw_filter;
use crate::matcher_api::TcpMatcher;
use crate::output::TcpAnalysisResult;
use crate::parser::packet::{IpPacket, parse_packet};
use crate::process::shutdown::{CAPTURE_POLL_INTERVAL, Next, run_capture};
use crate::process::{
    ConnectionTracker, PoolStats, ShutdownConfig, WorkerPool, process_ipv4_packet,
    process_ipv6_packet,
};
use pcap_file::pcap::PcapReader;
use pnet::datalink::{self, Channel, Config};
use std::fs::File;
use std::io::ErrorKind;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::sync::mpsc::Sender;
use tracing::debug;

#[derive(Debug, Clone, Copy)]
struct ParallelConfig {
    num_workers: usize,
    queue_size: usize,
    batch_size: usize,
    timeout_ms: u64,
}

pub type SharedTcpMatcher = Arc<dyn TcpMatcher + Send + Sync>;

/// A TCP-focused passive fingerprinting analyzer.
///
/// `HuginnNetTcp` handles TCP packet analysis for OS fingerprinting,
/// MTU detection, and uptime calculation using p0f-style methodologies.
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
/// **Parallel: hash-based dispatch, same source IP always hits the same worker:**
///
/// ```no_run
/// use huginn_net_tcp::HuginnNetTcp;
/// use std::sync::mpsc;
///
/// let (tx, rx) = mpsc::channel();
/// let mut analyzer = HuginnNetTcp::new(1000).with_parallel(4, 100, 32, 10);
/// // Results are delivered via the sender given to init_pool.
/// analyzer.init_pool(tx.clone()).unwrap();
/// analyzer.analyze_pcap("capture.pcap", tx, None).unwrap();
/// ```
pub struct HuginnNetTcp {
    matcher: Option<SharedTcpMatcher>,
    max_connections: usize,
    parallel_config: Option<ParallelConfig>,
    worker_pool: Option<Arc<WorkerPool>>,
    filter_config: Option<FilterConfig>,
    shutdown_config: ShutdownConfig,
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
    ///   connection tracker.
    ///
    /// # Returns
    /// A new `HuginnNetTcp` instance ready for sequential TCP analysis.
    pub fn new(max_connections: usize) -> Self {
        Self {
            matcher: None,
            max_connections,
            parallel_config: None,
            worker_pool: None,
            filter_config: None,
            shutdown_config: ShutdownConfig::default(),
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
    /// Uses hash-based worker assignment to ensure packets from the same source IP
    /// always go to the same worker, maintaining state consistency.
    ///
    /// # Parameters
    /// - `num_workers`: Number of worker threads (recommended: 2-4 on 8-core systems)
    /// - `queue_size`: Size of packet queue per worker (typical: 100-200)
    /// - `batch_size`: Maximum packets to process in one batch (typical: 16-64, recommended: 32)
    /// - `timeout_ms`: Worker receive timeout in milliseconds (typical: 5-50, recommended: 10)
    pub fn with_parallel(
        mut self,
        num_workers: usize,
        queue_size: usize,
        batch_size: usize,
        timeout_ms: u64,
    ) -> Self {
        self.parallel_config =
            Some(ParallelConfig { num_workers, queue_size, batch_size, timeout_ms });
        self
    }

    /// Plug in a TCP fingerprint matcher (builder pattern).
    ///
    /// The matcher is shared between this analyzer and any worker pool it
    /// spawns; pass an `Arc<dyn TcpMatcher + Send + Sync>` (alias
    /// [`SharedTcpMatcher`]).
    pub fn with_matcher(mut self, matcher: SharedTcpMatcher) -> Self {
        self.matcher = Some(matcher);
        self
    }

    /// Configure packet filtering (builder pattern).
    pub fn with_filter(mut self, config: FilterConfig) -> Self {
        self.filter_config = Some(config);
        self
    }

    /// Initializes the worker pool for parallel processing.
    ///
    /// Must be called before `analyze_network` or `analyze_pcap` when using parallel mode.
    ///
    /// # Parameters
    /// - `sender`: Channel to send TCP analysis results
    ///
    /// # Errors
    /// Returns error if called without parallel config or if worker pool creation fails.
    pub fn init_pool(
        &mut self,
        sender: Sender<TcpAnalysisResult>,
    ) -> Result<(), HuginnNetTcpError> {
        let config = self
            .parallel_config
            .ok_or(HuginnNetTcpError::Misconfiguration(
                "Parallel mode not configured. Use with_parallel() to enable parallel processing"
                    .to_string(),
            ))?;

        let matcher_arc = self.matcher.as_ref().map(Arc::clone);

        let worker_pool = WorkerPool::new(
            config.num_workers,
            config.queue_size,
            config.batch_size,
            config.timeout_ms,
            sender,
            matcher_arc,
            self.max_connections,
            self.filter_config.clone(),
        )?;

        self.worker_pool = Some(Arc::new(worker_pool));
        Ok(())
    }

    /// Returns a reference to the worker pool.
    pub fn worker_pool(&self) -> Option<Arc<WorkerPool>> {
        self.worker_pool.as_ref().map(Arc::clone)
    }

    /// Returns current pool statistics (parallel mode only).
    pub fn stats(&self) -> Option<PoolStats> {
        self.worker_pool.as_ref().map(|pool| pool.stats())
    }

    fn process_with<F>(
        &mut self,
        packet_fn: F,
        sender: Sender<TcpAnalysisResult>,
        cancel_signal: Option<Arc<AtomicBool>>,
    ) -> Result<(), HuginnNetTcpError>
    where
        F: FnMut() -> Next<HuginnNetTcpError>,
    {
        if self.parallel_config.is_some() {
            self.process_parallel(packet_fn, cancel_signal)
        } else {
            self.process_sequential(packet_fn, sender, cancel_signal);
            Ok(())
        }
    }

    fn process_sequential<F>(
        &mut self,
        packet_fn: F,
        sender: Sender<TcpAnalysisResult>,
        cancel_signal: Option<Arc<AtomicBool>>,
    ) where
        F: FnMut() -> Next<HuginnNetTcpError>,
    {
        let mut connection_tracker = ConnectionTracker::new(self.max_connections);

        run_capture(
            packet_fn,
            cancel_signal.as_deref(),
            self.shutdown_config.drain_delay,
            |packet| match self.process_packet(&packet, &mut connection_tracker) {
                Ok(result) => sender.send(result).is_ok(),
                Err(tcp_error) => {
                    debug!("Error processing packet: {tcp_error}");
                    true
                }
            },
        );
    }

    /// Dispatches every packet to the worker pool, then stops the pool and waits for the
    /// workers to finish the packets already queued (up to the shutdown timeout).
    fn process_parallel<F>(
        &mut self,
        packet_fn: F,
        cancel_signal: Option<Arc<AtomicBool>>,
    ) -> Result<(), HuginnNetTcpError>
    where
        F: FnMut() -> Next<HuginnNetTcpError>,
    {
        let worker_pool = self
            .worker_pool
            .as_ref()
            .ok_or(HuginnNetTcpError::Misconfiguration(
                "Worker pool not initialized. Call init_pool() before processing".to_string(),
            ))?;

        run_capture(
            packet_fn,
            cancel_signal.as_deref(),
            self.shutdown_config.drain_delay,
            |packet| {
                worker_pool.dispatch(packet);
                true
            },
        );

        worker_pool.shutdown_and_wait(self.shutdown_config.shutdown_timeout);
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

    /// Processes a single packet and extracts TCP information if present.
    fn process_packet(
        &self,
        packet: &[u8],
        connection_tracker: &mut ConnectionTracker,
    ) -> Result<TcpAnalysisResult, HuginnNetTcpError> {
        if let Some(ref filter) = self.filter_config {
            if !raw_filter::apply(packet, filter) {
                debug!("Filtered out packet before parsing");
                return Ok(TcpAnalysisResult {
                    #[cfg(feature = "syn")]
                    syn: None,
                    #[cfg(feature = "syn-ack")]
                    syn_ack: None,
                    #[cfg(feature = "mtu")]
                    mtu: None,
                    #[cfg(feature = "uptime")]
                    client_uptime: None,
                    #[cfg(feature = "uptime")]
                    server_uptime: None,
                });
            }
        }

        let matcher_ref: Option<&dyn TcpMatcher> =
            self.matcher.as_deref().map(|m| m as &dyn TcpMatcher);

        match parse_packet(packet) {
            IpPacket::Ipv4(ipv4) => process_ipv4_packet(&ipv4, connection_tracker, matcher_ref),
            IpPacket::Ipv6(ipv6) => process_ipv6_packet(&ipv6, connection_tracker, matcher_ref),
            IpPacket::None => Ok(TcpAnalysisResult {
                #[cfg(feature = "syn")]
                syn: None,
                #[cfg(feature = "syn-ack")]
                syn_ack: None,
                #[cfg(feature = "mtu")]
                mtu: None,
                #[cfg(feature = "uptime")]
                client_uptime: None,
                #[cfg(feature = "uptime")]
                server_uptime: None,
            }),
        }
    }
}
