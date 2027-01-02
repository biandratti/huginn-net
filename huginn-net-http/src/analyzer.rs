use crate::error::HuginnNetHttpError;
use crate::filter::FilterConfig;
#[cfg(feature = "keylog")]
use crate::keylog::KeyLog;
use crate::output::HttpAnalysisResult;
use crate::process::{HttpPacketProcessor, SharedHttpMatcher, SharedObservedOsSource};
use crate::shared::link::Capture;
use crate::shared::pool::{InvalidConfig, Run, worker_count};
use crate::shared::stats::{Counters, StatsHandle};
use std::num::NonZeroUsize;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::sync::mpsc::Sender;
use std::time::Duration;

/// An HTTP-focused passive fingerprinting analyzer.
///
/// Extracts HTTP/1.x and HTTP/2 observable signals and optionally matches them
/// against a signature database for browser and web-server identification.
///
/// A result is sent only for packets that complete a request or a response.
///
/// # Examples
///
/// **Sequential: raw HTTP signals, no database:**
///
/// ```no_run
/// use huginn_net_http::HuginnNetHttp;
/// use std::sync::mpsc;
///
/// fn main() -> Result<(), Box<dyn std::error::Error>> {
///     let (tx, rx) = mpsc::channel();
///     HuginnNetHttp::new(1000)?.analyze_file("capture.pcap", tx, None)?;
///     for result in rx {
///         for req in result.http_requests { println!("{req}"); }
///     }
///     Ok(())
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
/// let db = Database::load_default()?;
/// let matcher = Arc::new(SharedHttpSignatureMatcher::from_database(&db));
/// let (tx, rx) = mpsc::channel();
/// HuginnNetHttp::new(1000)?
///     .with_matcher(matcher)
///     .analyze_file("capture.pcap", tx, None)?;
/// ```
///
/// **Parallel, with metrics:**
///
/// ```no_run
/// use huginn_net_http::HuginnNetHttp;
/// use std::sync::mpsc;
///
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// let mut analyzer = HuginnNetHttp::new(1000)?.with_parallel(2)?;
/// let stats = analyzer.stats();
/// let (tx, rx) = mpsc::channel();
/// analyzer.analyze_file("capture.pcap", tx, None)?;
/// println!("{}", stats.snapshot());
/// # Ok(())
/// # }
/// ```
pub struct HuginnNetHttp {
    matcher: Option<SharedHttpMatcher>,
    os_source: Option<SharedObservedOsSource>,
    max_connections: NonZeroUsize,
    workers: Option<NonZeroUsize>,
    filter_config: Option<FilterConfig>,
    #[cfg(any(feature = "p0f-request", feature = "akamai"))]
    all_requests: bool,
    #[cfg(feature = "keylog")]
    keylog: Option<KeyLog>,
    drain_delay: Duration,
    counters: Arc<Counters>,
}

impl HuginnNetHttp {
    /// Creates a new instance of `HuginnNetHttp` in sequential mode.
    ///
    /// # Parameters
    /// - `max_connections`: Maximum number of HTTP flows to track (per worker in parallel mode)
    ///
    /// # Errors
    /// [`InvalidConfig::ZeroMaxConnections`] if `max_connections` is zero.
    pub fn new(max_connections: usize) -> Result<Self, InvalidConfig> {
        let max_connections =
            NonZeroUsize::new(max_connections).ok_or(InvalidConfig::ZeroMaxConnections)?;
        Ok(Self {
            matcher: None,
            os_source: None,
            max_connections,
            workers: None,
            filter_config: None,
            #[cfg(any(feature = "p0f-request", feature = "akamai"))]
            all_requests: false,
            #[cfg(feature = "keylog")]
            keylog: None,
            drain_delay: Duration::ZERO,
            counters: Counters::for_processor::<HttpPacketProcessor>(None),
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
    /// which is hardly faster than sequential mode.
    ///
    /// Resets the metrics: take [`Self::stats`] after this call.
    ///
    /// # Errors
    /// [`InvalidConfig::ZeroWorkers`] if `workers` is zero.
    pub fn with_parallel(mut self, workers: usize) -> Result<Self, InvalidConfig> {
        let workers = worker_count(workers)?;
        self.workers = Some(workers);
        self.counters = Counters::for_processor::<HttpPacketProcessor>(Some(workers));
        Ok(self)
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

    /// Reads every request of a connection, not only the first (builder pattern).
    ///
    /// Also of the connections already open when the capture starts, from their next HTTP/1 request.
    #[cfg(any(feature = "p0f-request", feature = "akamai"))]
    #[cfg_attr(docsrs, doc(cfg(any(feature = "p0f-request", feature = "akamai"))))]
    pub fn with_all_requests(mut self) -> Self {
        self.all_requests = true;
        self
    }

    /// Decrypts the TLS connections whose secrets are in `keylog`, and reads their requests (builder
    /// pattern). Not their responses.
    ///
    /// For live capture, use [`KeyLog::follow`]. The capture needs the start of the connection, from its SYN. What is decrypted is in the results as
    /// any other request, with its cookies and URLs: see [`KeyLog`].
    #[cfg(feature = "keylog")]
    #[cfg_attr(docsrs, doc(cfg(feature = "keylog")))]
    pub fn with_keylog(mut self, keylog: KeyLog) -> Self {
        self.keylog = Some(keylog);
        self
    }

    /// Handle on the analyzer's metrics, cumulative over every `analyze_*` call.
    pub fn stats(&self) -> StatsHandle {
        StatsHandle::new(Arc::clone(&self.counters))
    }

    fn run<'a>(
        &'a self,
        results: &'a Sender<HttpAnalysisResult>,
        cancel: Option<&'a AtomicBool>,
    ) -> Run<'a, HttpPacketProcessor> {
        Run { cancel, drain_delay: self.drain_delay, results, counters: &self.counters }
    }

    /// Makes the processor of each worker, or the only one in sequential mode.
    fn processors(&self) -> impl Fn() -> HttpPacketProcessor + '_ {
        || {
            let processor = HttpPacketProcessor::new(
                self.max_connections.get(),
                self.matcher.as_ref().map(Arc::clone),
                self.os_source.as_ref().map(Arc::clone),
                self.filter_config.clone(),
            );
            #[cfg(any(feature = "p0f-request", feature = "akamai"))]
            let processor = if self.all_requests {
                processor.with_all_requests()
            } else {
                processor
            };
            #[cfg(feature = "keylog")]
            if let Some(keylog) = &self.keylog {
                return processor.with_keylog(keylog.clone());
            }
            processor
        }
    }

    /// Analyzes HTTP packets from a live network interface.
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
        sender: Sender<HttpAnalysisResult>,
        cancel_signal: Option<Arc<AtomicBool>>,
    ) -> Result<(), HuginnNetHttpError> {
        self.run(&sender, cancel_signal.as_deref()).read_interface(
            interface_name,
            self.workers,
            self.processors(),
        )?;
        Ok(())
    }

    /// Analyzes HTTP packets from a pcap or pcapng file.
    ///
    /// # Errors
    ///
    /// If the file cannot be opened, its link type is not supported (see
    /// [`LinkType`](crate::LinkType)), a packet cannot be read (for example a truncated file), or a
    /// worker panicked in parallel mode. Packets read before the error are still processed.
    pub fn analyze_file(
        &mut self,
        path: &str,
        sender: Sender<HttpAnalysisResult>,
        cancel_signal: Option<Arc<AtomicBool>>,
    ) -> Result<(), HuginnNetHttpError> {
        let mut capture = Capture::file(path)?;
        self.run(&sender, cancel_signal.as_deref()).read(
            &mut capture,
            self.workers,
            self.processors(),
        )?;
        Ok(())
    }
}
