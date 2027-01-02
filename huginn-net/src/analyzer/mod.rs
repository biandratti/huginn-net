#[cfg(all(feature = "db", feature = "tcp-syn", feature = "http-p0f-request"))]
#[doc(hidden)]
pub mod observed_os;

use crate::error::HuginnNetError;
use crate::output::FingerprintResult;
use crate::process::{CapturedPacket, PacketProcessor, Settings};
use crate::stats::{self, HuginnNetStatsHandle, ProtocolCounters};
#[cfg(feature = "db")]
use huginn_net_db::Database;
use huginn_net_tcp::shared::link::Capture;
use huginn_net_tcp::shared::pool::{Run, worker_count};
use huginn_net_tcp::{FilterConfig, InvalidConfig};
use std::num::NonZeroUsize;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::sync::mpsc::Sender;
use std::time::Duration;
use tracing::debug;

#[cfg(any(feature = "http-p0f-request", feature = "http-akamai"))]
pub use huginn_net_http::observable::ObservableHttpRequest;
#[cfg(feature = "http-p0f-response")]
pub use huginn_net_http::observable::ObservableHttpResponse;
pub use huginn_net_tcp::observable::ObservableTcp;
pub use huginn_net_tls::ObservableTlsClient;

/// The protocols to analyze. All of them by default.
#[derive(Debug, Clone)]
pub struct AnalysisConfig {
    /// Analyze HTTP.
    pub http_enabled: bool,
    /// Analyze TCP.
    pub tcp_enabled: bool,
    /// Analyze TLS.
    pub tls_enabled: bool,
}

impl Default for AnalysisConfig {
    fn default() -> Self {
        Self { http_enabled: true, tcp_enabled: true, tls_enabled: true }
    }
}

/// A passive fingerprinting analyzer of TCP (p0f-style), HTTP and TLS (JA4) at once.
///
/// Sends one [`FingerprintResult`] for each packet with at least one fingerprint.
///
/// # Examples
///
/// **With the p0f database (requires the `db` feature):**
///
/// ```no_run
/// # #[cfg(feature = "db")]
/// use huginn_net::{Database, HuginnNet};
/// use std::sync::{Arc, mpsc};
///
/// # #[cfg(all(feature = "db", feature = "tcp-syn", feature = "http-p0f-request"))]
/// fn main() -> Result<(), Box<dyn std::error::Error>> {
///     let (tx, rx) = mpsc::channel();
///     HuginnNet::new(1000)?
///         .with_database(Arc::new(Database::load_default()?))
///         .analyze_file("capture.pcap", tx, None)?;
///     for result in rx {
///         if let Some(syn) = result.tcp_syn { println!("{syn}"); }
///         for req in result.http_requests { println!("{req}"); }
///         if let Some(tls) = result.tls_client { println!("{tls}"); }
///     }
///     Ok(())
/// }
/// # #[cfg(not(all(feature = "db", feature = "tcp-syn", feature = "http-p0f-request")))]
/// # fn main() {}
/// ```
///
/// **Parallel, with metrics, without TLS and without a database:**
///
/// ```no_run
/// use huginn_net::{AnalysisConfig, HuginnNet};
/// use std::sync::mpsc;
///
/// fn main() -> Result<(), Box<dyn std::error::Error>> {
///     let mut analyzer = HuginnNet::new(1000)?
///         .with_config(AnalysisConfig { tls_enabled: false, ..Default::default() })?
///         .with_parallel(4)?;
///     let stats = analyzer.stats(); // readable from any thread
///     let (tx, rx) = mpsc::channel();
///     analyzer.analyze_file("capture.pcap", tx, None)?;
///     println!("{}", stats.snapshot()); // one line per protocol
///     Ok(())
/// }
/// ```
pub struct HuginnNet {
    settings: Settings,
    workers: Option<NonZeroUsize>,
    drain_delay: Duration,
    counters: ProtocolCounters,
    /// For [`Self::analyze_tcp`], from its first packet.
    packets: Option<PacketProcessor>,
}

impl HuginnNet {
    /// An analyzer of every protocol, in sequential mode and without a database. The `with_*` methods
    /// change that.
    ///
    /// # Parameters
    /// - `max_connections`: the most connections that each protocol follows at once (per worker in
    ///   parallel mode).
    ///
    /// # Errors
    /// [`InvalidConfig::ZeroMaxConnections`] if `max_connections` is zero.
    pub fn new(max_connections: usize) -> Result<Self, InvalidConfig> {
        let max_connections =
            NonZeroUsize::new(max_connections).ok_or(InvalidConfig::ZeroMaxConnections)?;
        Ok(Self {
            settings: Settings {
                max_connections,
                config: AnalysisConfig::default(),
                #[cfg(feature = "db")]
                database: None,
                filter: None,
                #[cfg(any(feature = "http-p0f-request", feature = "http-akamai"))]
                all_http_requests: false,
                #[cfg(feature = "http-keylog")]
                keylog: None,
            },
            workers: None,
            drain_delay: Duration::ZERO,
            counters: stats::counters(None),
            packets: None,
        })
    }

    fn set(mut self, change: impl FnOnce(&mut Settings)) -> Self {
        change(&mut self.settings);
        self.packets = None;
        self
    }

    /// Matches TCP and HTTP with the signatures of `database`. Without it there are the same results, and
    /// they say that matching is disabled.
    #[cfg(feature = "db")]
    #[cfg_attr(docsrs, doc(cfg(feature = "db")))]
    pub fn with_database(self, database: Arc<Database>) -> Self {
        self.set(|settings| settings.database = Some(database))
    }

    /// Chooses the protocols to analyze. All of them by default.
    ///
    /// # Errors
    /// [`HuginnNetError::NoProtocol`] if `config` has none: there would never be a result.
    pub fn with_config(self, config: AnalysisConfig) -> Result<Self, HuginnNetError> {
        if !(config.tcp_enabled || config.http_enabled || config.tls_enabled) {
            return Err(HuginnNetError::NoProtocol);
        }
        Ok(self.set(|settings| settings.config = config))
    }

    /// Enable parallel processing (builder pattern).
    ///
    /// Each `analyze_*` call runs `workers` threads, and each connection has its worker. In
    /// live capture on Linux the workers read from the interface, and the kernel shares the
    /// connections. Otherwise one more thread reads the packets and queues them to the workers.
    ///
    /// Resets the metrics: take [`Self::stats`] after this call.
    ///
    /// # Errors
    /// [`InvalidConfig::ZeroWorkers`] if `workers` is zero.
    pub fn with_parallel(mut self, workers: usize) -> Result<Self, InvalidConfig> {
        let workers = worker_count(workers)?;
        self.workers = Some(workers);
        self.counters = stats::counters(Some(workers));
        Ok(self)
    }

    /// Analyzes only the packets that pass `filter`, by IP address or port. The others are not parsed.
    pub fn with_filter(self, filter: FilterConfig) -> Self {
        self.set(|settings| settings.filter = Some(filter))
    }

    /// Reads every HTTP request of a connection, not only the first.
    ///
    /// Also of the connections already open when the capture starts, from their next HTTP/1 request.
    #[cfg(any(feature = "http-p0f-request", feature = "http-akamai"))]
    #[cfg_attr(
        docsrs,
        doc(cfg(any(feature = "http-p0f-request", feature = "http-akamai")))
    )]
    pub fn with_all_http_requests(self) -> Self {
        self.set(|settings| settings.all_http_requests = true)
    }

    /// Decrypts the TLS connections whose secrets are in `keylog`, and reads their HTTP requests. Not their
    /// responses.
    ///
    /// For live capture, use [`KeyLog::follow`](huginn_net_http::KeyLog::follow). The capture needs the start
    /// of the connection, from its SYN. What is decrypted is in the results as any other request, with its
    /// cookies and URLs: see [`KeyLog`](huginn_net_http::KeyLog).
    #[cfg(feature = "http-keylog")]
    #[cfg_attr(docsrs, doc(cfg(feature = "http-keylog")))]
    pub fn with_keylog(self, keylog: huginn_net_http::KeyLog) -> Self {
        self.set(|settings| settings.keylog = Some(keylog))
    }

    /// How long the capture goes on after the cancel signal, so that open connections can finish
    /// (builder pattern). Zero by default.
    pub fn with_drain_delay(mut self, drain_delay: Duration) -> Self {
        self.drain_delay = drain_delay;
        self
    }

    /// Metrics handle, one block per enabled protocol. Counters are cumulative across runs.
    /// See [`crate::stats`].
    pub fn stats(&self) -> HuginnNetStatsHandle {
        HuginnNetStatsHandle::new(&self.counters, &self.settings.config)
    }

    fn run<'a>(
        &'a self,
        results: &'a Sender<FingerprintResult>,
        cancel: Option<&'a AtomicBool>,
    ) -> Run<'a, PacketProcessor> {
        Run { cancel, drain_delay: self.drain_delay, results, counters: &self.counters }
    }

    /// Makes the processor of each worker, or the only one in sequential mode.
    fn processors(&self) -> impl Fn() -> PacketProcessor + '_ {
        || PacketProcessor::new(self.settings.clone())
    }

    /// Captures and analyzes packets on a network interface.
    ///
    /// # Parameters
    /// - `interface_name`: the name of the interface.
    /// - `sender`: where the results go.
    /// - `cancel_signal`: stops the capture once it is `true`.
    ///
    /// # Errors
    /// If the interface is not found or cannot be opened, disappears while capturing, or a worker
    /// panicked in parallel mode.
    pub fn analyze_network(
        &mut self,
        interface_name: &str,
        sender: Sender<FingerprintResult>,
        cancel_signal: Option<Arc<AtomicBool>>,
    ) -> Result<(), HuginnNetError> {
        self.run(&sender, cancel_signal.as_deref()).read_interface(
            interface_name,
            self.workers,
            self.processors(),
        )?;
        Ok(())
    }

    /// Analyzes packets from a pcap or pcapng file.
    ///
    /// # Parameters
    /// - `path`: the file.
    /// - `sender`: where the results go.
    /// - `cancel_signal`: stops the analysis once it is `true`.
    ///
    /// # Errors
    /// If the file cannot be opened, its link type is not supported (see
    /// [`LinkType`](crate::LinkType)), a packet cannot be read (for example a truncated file), or a
    /// worker panicked in parallel mode. Packets read before the error are still processed.
    pub fn analyze_file(
        &mut self,
        path: impl AsRef<Path>,
        sender: Sender<FingerprintResult>,
        cancel_signal: Option<Arc<AtomicBool>>,
    ) -> Result<(), HuginnNetError> {
        let mut capture = Capture::file(path)?;
        self.run(&sender, cancel_signal.as_deref()).read(
            &mut capture,
            self.workers,
            self.processors(),
        )?;
        Ok(())
    }

    /// Analyzes one packet. Empty for unreadable or non-TCP packets; a protocol that fails leaves
    /// only its own results empty.
    ///
    /// Follows the connections of the packets that it had before. It does not use the filter or the
    /// workers, and [`Self::stats`] does not count it.
    ///
    /// # Parameters
    /// - `packet`: the raw frame, its link type and when it was captured.
    pub fn analyze_tcp(&mut self, packet: CapturedPacket<'_>) -> FingerprintResult {
        let settings = &self.settings;
        let packets = self
            .packets
            .get_or_insert_with(|| PacketProcessor::new(settings.clone()));
        match packets.fingerprint(packet) {
            Ok((result, errors)) => {
                for error in errors.iter() {
                    debug!("Protocol failed on a packet: {error}");
                }
                result
            }
            Err((_, error)) => {
                debug!("Packet not processed: {error}");
                FingerprintResult::default()
            }
        }
    }
}
