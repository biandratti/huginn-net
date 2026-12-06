use crate::error::HuginnNetHttpError;
use crate::filter::FilterConfig;
use crate::output::HttpAnalysisResult;
use crate::process::{HttpPacketProcessor, SharedHttpMatcher, SharedObservedOsSource};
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

/// An HTTP-focused passive fingerprinting analyzer.
///
/// Extracts HTTP/1.x and HTTP/2 observable signals and optionally matches them
/// against a signature database for browser and web-server identification.
///
/// Only packets that complete a request or a response produce a result on the channel.
///
/// # Examples
///
/// **Sequential: raw HTTP signals, no database:**
///
/// ```no_run
/// use huginn_net_http::HuginnNetHttp;
/// use std::sync::mpsc;
///
/// let (tx, rx) = mpsc::channel();
/// HuginnNetHttp::new(1000).analyze_pcap("capture.pcap", tx, None).unwrap();
/// for result in rx {
///     if let Some(req) = result.http_request { println!("{req}"); }
/// }
/// ```
///
/// **Sequential with browser/server matching (`huginn-net-db`):**
///
/// ```ignore
/// use huginn_net_http::HuginnNetHttp;
/// use huginn_net_db::{Database, SharedHttpSignatureMatcher};
/// use std::sync::{mpsc, Arc};
///
/// let db = Database::load_default().unwrap();
/// let matcher = Arc::new(SharedHttpSignatureMatcher::from_database(&db));
/// let (tx, rx) = mpsc::channel();
/// HuginnNetHttp::new(1000)
///     .with_matcher(matcher)
///     .analyze_pcap("capture.pcap", tx, None)
///     .unwrap();
/// ```
///
/// **Parallel, with statistics:** both directions of a connection go to the same worker, so
/// HTTP reassembly state stays per worker.
///
/// ```no_run
/// use huginn_net_http::{HuginnNetHttp, ParallelConfig};
/// use std::sync::mpsc;
///
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// let mut analyzer = HuginnNetHttp::new(1000).with_parallel(ParallelConfig::new(2)?);
/// let stats = analyzer.stats(); // readable from any thread, during and after the run
/// let (tx, rx) = mpsc::channel();
/// analyzer.analyze_pcap("capture.pcap", tx, None)?;
/// println!("{}", stats.snapshot());
/// # Ok(())
/// # }
/// ```
pub struct HuginnNetHttp {
    matcher: Option<SharedHttpMatcher>,
    os_source: Option<SharedObservedOsSource>,
    max_connections: usize,
    parallel: Option<ParallelConfig>,
    filter_config: Option<FilterConfig>,
    shutdown_config: ShutdownConfig,
    counters: Arc<Counters>,
}

impl HuginnNetHttp {
    /// Creates a new instance of `HuginnNetHttp` in sequential mode.
    ///
    /// # Parameters
    /// - `max_connections`: Maximum number of HTTP flows to track (per worker in parallel
    ///   mode)
    pub fn new(max_connections: usize) -> Self {
        Self {
            matcher: None,
            os_source: None,
            max_connections,
            parallel: None,
            filter_config: None,
            shutdown_config: ShutdownConfig::default(),
            counters: Counters::for_processor::<HttpPacketProcessor>(None),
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
    /// to one of them by flow (both directions of a connection reach the same worker, which
    /// keeps its reassembly state), and stops them before returning.
    ///
    /// The statistics start over with the new mode: call [`Self::stats`] after this.
    pub fn with_parallel(mut self, config: ParallelConfig) -> Self {
        self.parallel = Some(config);
        self.counters = Counters::for_processor::<HttpPacketProcessor>(Some(&config));
        self
    }

    /// Plug a signature matcher (e.g. `huginn_net_db::SharedHttpSignatureMatcher`).
    ///
    /// Without a matcher, `analyze_*` still returns observable HTTP signals
    /// but every match quality is reported as `Disabled`.
    pub fn with_matcher(mut self, matcher: SharedHttpMatcher) -> Self {
        self.matcher = Some(matcher);
        self
    }

    /// Plug an observed-OS source for UA vs network-OS agreement
    /// (p0f `NAT_APP_UA`).
    ///
    /// Without a source, `analyze_*` still returns HTTP signals and the
    /// `ua_os` field reports [`crate::NotCheckedReason::NoSource`] once the
    /// HTTP-side gates pass.
    pub fn with_observed_os(mut self, os_source: SharedObservedOsSource) -> Self {
        self.os_source = Some(os_source);
        self
    }

    /// Configure packet filtering (builder pattern)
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
        sender: Sender<HttpAnalysisResult>,
        cancel_signal: Option<Arc<AtomicBool>>,
    ) -> Result<(), HuginnNetHttpError>
    where
        F: FnMut() -> Next<HuginnNetHttpError>,
    {
        let processor = || {
            HttpPacketProcessor::new(
                self.max_connections,
                self.matcher.as_ref().map(Arc::clone),
                self.os_source.as_ref().map(Arc::clone),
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

    /// Analyzes network traffic from a live network interface for HTTP packets.
    pub fn analyze_network(
        &mut self,
        interface_name: &str,
        sender: Sender<HttpAnalysisResult>,
        cancel_signal: Option<Arc<AtomicBool>>,
    ) -> Result<(), HuginnNetHttpError> {
        let interfaces = datalink::interfaces();
        let interface = interfaces
            .into_iter()
            .find(|iface| iface.name == interface_name)
            .ok_or_else(|| {
                HuginnNetHttpError::Parse(format!(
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
            Ok(_) => return Err(HuginnNetHttpError::Parse("Unhandled channel type".to_string())),
            Err(e) => {
                return Err(HuginnNetHttpError::Parse(format!("Unable to create channel: {e}")));
            }
        };

        self.process_with(
            move || match rx.next() {
                Ok(packet) => Next::Packet(packet.to_vec()),
                Err(e) if e.kind() == ErrorKind::TimedOut => Next::Idle,
                Err(e) => {
                    Next::Error(HuginnNetHttpError::Parse(format!("Error receiving packet: {e}")))
                }
            },
            sender,
            cancel_signal,
        )
    }

    /// Analyzes HTTP packets from a PCAP file.
    pub fn analyze_pcap(
        &mut self,
        pcap_path: &str,
        sender: Sender<HttpAnalysisResult>,
        cancel_signal: Option<Arc<AtomicBool>>,
    ) -> Result<(), HuginnNetHttpError> {
        let file = File::open(pcap_path)
            .map_err(|e| HuginnNetHttpError::Parse(format!("Failed to open PCAP file: {e}")))?;
        let mut pcap_reader = PcapReader::new(file)
            .map_err(|e| HuginnNetHttpError::Parse(format!("Failed to create PCAP reader: {e}")))?;

        self.process_with(
            move || match pcap_reader.next_packet() {
                Some(Ok(packet)) => Next::Packet(packet.data().to_vec()),
                Some(Err(e)) => Next::Error(HuginnNetHttpError::Parse(format!(
                    "Error reading PCAP packet: {e}"
                ))),
                None => Next::End,
            },
            sender,
            cancel_signal,
        )
    }
}
