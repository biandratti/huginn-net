use crate::error::HuginnNetHttpError;
use crate::filter::FilterConfig;
#[cfg(feature = "keylog")]
use crate::keylog::KeyLog;
use crate::output::HttpAnalysisResult;
use crate::process::{HttpPacketProcessor, SharedHttpMatcher, SharedObservedOsSource};
use crate::shared::link::Capture;
use crate::shared::pool::{self, InvalidConfig, ParallelConfig};
use crate::shared::shutdown::ShutdownConfig;
use crate::shared::stats::{Counters, StatsHandle};
use std::num::NonZeroUsize;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::sync::mpsc::Sender;
use tracing::debug;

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
/// use huginn_net_http::{HuginnNetHttp, ParallelConfig};
/// use std::sync::mpsc;
///
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// let mut analyzer = HuginnNetHttp::new(1000)?.with_parallel(ParallelConfig::new(2)?);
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
    parallel: Option<ParallelConfig>,
    filter_config: Option<FilterConfig>,
    #[cfg(any(feature = "p0f-request", feature = "akamai"))]
    all_requests: bool,
    #[cfg(feature = "keylog")]
    keylog: Option<KeyLog>,
    shutdown_config: ShutdownConfig,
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
            parallel: None,
            filter_config: None,
            #[cfg(any(feature = "p0f-request", feature = "akamai"))]
            all_requests: false,
            #[cfg(feature = "keylog")]
            keylog: None,
            shutdown_config: ShutdownConfig::default(),
            counters: Counters::for_processor::<HttpPacketProcessor>(None),
        })
    }

    /// Configure how analysis stops (builder pattern). See [`ShutdownConfig`].
    pub fn with_shutdown(mut self, config: ShutdownConfig) -> Self {
        self.shutdown_config = config;
        self
    }

    /// Enable parallel processing (builder pattern).
    ///
    /// Packets are routed to workers by connection. Resets the metrics, so call
    /// [`Self::stats`] after this.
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

    /// Runs one analysis, sequentially or with a fresh worker pool.
    fn process_with(
        &mut self,
        mut capture: Capture,
        sender: Sender<HttpAnalysisResult>,
        cancel_signal: Option<Arc<AtomicBool>>,
    ) -> Result<(), HuginnNetHttpError> {
        let processor = || {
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
        };
        pool::run(
            || capture.next_frame(),
            cancel_signal.as_deref(),
            &self.shutdown_config,
            self.parallel.as_ref(),
            processor,
            &sender,
            &self.counters,
        )?;
        Ok(())
    }

    /// Analyzes HTTP packets from a live network interface.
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
        let capture = Capture::interface(interface_name)?;
        debug!("Using network interface: {interface_name}");

        self.process_with(capture, sender, cancel_signal)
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
        let capture = Capture::file(path)?;

        self.process_with(capture, sender, cancel_signal)
    }
}
