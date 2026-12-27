use crate::error::HuginnNetTlsError;
use crate::filter::FilterConfig;
use crate::output::TlsClientOutput;
use crate::process::TlsPacketProcessor;
use crate::shared::link::Capture;
use crate::shared::pool::{self, InvalidConfig, ParallelConfig};
use crate::shared::shutdown::ShutdownConfig;
use crate::shared::stats::{Counters, StatsHandle};
use std::num::NonZeroUsize;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::sync::mpsc::Sender;
use tracing::debug;

/// A TLS-focused passive fingerprinting analyzer using JA4 methodology.
///
/// Extracts JA4 client-hello fingerprints from raw network traffic without
/// decrypting TLS, no database or external matcher is required.
///
/// Extra `JA4_s1` denylist IDs (`stable-v1`): `with_s1_excluded_extensions`.
/// Default is the canonical list.
///
/// # Examples
///
/// **Sequential: JA4 fingerprints from a PCAP file:**
///
/// ```no_run
/// use huginn_net_tls::HuginnNetTls;
/// use std::sync::mpsc;
///
/// fn main() -> Result<(), Box<dyn std::error::Error>> {
///     let (tx, rx) = mpsc::channel();
///     HuginnNetTls::new(1000)?.analyze_pcap("capture.pcap", tx, None)?;
///     for output in rx {
///         println!("{output}");
///     }
///     Ok(())
/// }
/// ```
///
/// **Sequential: live capture on a network interface:**
///
/// ```no_run
/// use huginn_net_tls::HuginnNetTls;
/// use std::sync::mpsc;
///
/// fn main() -> Result<(), Box<dyn std::error::Error>> {
///     let (tx, rx) = mpsc::channel();
///     let mut analyzer = HuginnNetTls::new(1000)?;
///     // Blocks while it captures, so it runs in its own thread
///     std::thread::spawn(move || {
///         if let Err(e) = analyzer.analyze_network("eth0", tx, None) {
///             eprintln!("Analysis error: {e}");
///         }
///     });
///     for output in rx {
///         println!("{output}");
///     }
///     Ok(())
/// }
/// ```
///
/// **Parallel, with statistics:**
///
/// ```no_run
/// use huginn_net_tls::{HuginnNetTls, ParallelConfig};
/// use std::sync::mpsc;
///
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// let mut analyzer = HuginnNetTls::new(1000)?.with_parallel(ParallelConfig::new(4)?);
/// let stats = analyzer.stats();
/// let (tx, rx) = mpsc::channel();
/// analyzer.analyze_pcap("capture.pcap", tx, None)?;
/// println!("{}", stats.snapshot());
/// # Ok(())
/// # }
/// ```
pub struct HuginnNetTls {
    max_connections: NonZeroUsize,
    parallel: Option<ParallelConfig>,
    filter_config: Option<FilterConfig>,
    s1_excluded_extensions: Arc<[u16]>,
    shutdown_config: ShutdownConfig,
    counters: Arc<Counters>,
}

impl HuginnNetTls {
    /// Creates a new instance of `HuginnNetTls` in sequential mode (single-threaded).
    ///
    /// # Parameters
    /// - `max_connections`: Maximum number of TCP flows to track (per worker in parallel mode)
    ///
    /// # Errors
    /// [`InvalidConfig::ZeroMaxConnections`] if `max_connections` is zero.
    pub fn new(max_connections: usize) -> Result<Self, InvalidConfig> {
        let max_connections =
            NonZeroUsize::new(max_connections).ok_or(InvalidConfig::ZeroMaxConnections)?;
        Ok(Self {
            max_connections,
            parallel: None,
            filter_config: None,
            s1_excluded_extensions: Arc::from([]),
            shutdown_config: ShutdownConfig::default(),
            counters: Counters::for_processor::<TlsPacketProcessor>(None),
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
    /// Resets the statistics: call [`Self::stats`] after this.
    pub fn with_parallel(mut self, config: ParallelConfig) -> Self {
        self.parallel = Some(config);
        self.counters = Counters::for_processor::<TlsPacketProcessor>(Some(&config));
        self
    }

    /// Configure packet filtering (builder pattern).
    pub fn with_filter(mut self, config: FilterConfig) -> Self {
        self.filter_config = Some(config);
        self
    }

    /// Workaround: extra IDs dropped from `JA4_s1` until they land on
    /// [`crate::S1_SESSION_EXTENSIONS`].
    ///
    /// Additive. Empty `excluded` is the shared key. A non-empty list is not
    /// comparable across deployments. Parser-only:
    /// [`crate::Signature::generate_ja4_stable_v1_excluding`].
    #[cfg(feature = "stable-v1")]
    #[cfg_attr(docsrs, doc(cfg(feature = "stable-v1")))]
    pub fn with_s1_excluded_extensions(mut self, excluded: impl Into<Arc<[u16]>>) -> Self {
        self.s1_excluded_extensions = excluded.into();
        self
    }

    /// Handle on the analyzer's statistics, cumulative over every `analyze_*` call.
    pub fn stats(&self) -> StatsHandle {
        StatsHandle::new(Arc::clone(&self.counters))
    }

    /// Runs one analysis over `capture`, sequential or with a fresh worker pool.
    fn process_with(
        &mut self,
        mut capture: Capture,
        sender: Sender<TlsClientOutput>,
        cancel_signal: Option<Arc<AtomicBool>>,
    ) -> Result<(), HuginnNetTlsError> {
        let processor = || {
            TlsPacketProcessor::new(
                self.max_connections.get(),
                self.filter_config.clone(),
                Arc::clone(&self.s1_excluded_extensions),
            )
        };
        pool::run(
            || {
                capture
                    .next_frame()
                    .map_err(|e| HuginnNetTlsError::Parse(format!("Error reading packet: {e}")))
            },
            cancel_signal.as_deref(),
            &self.shutdown_config,
            self.parallel.as_ref(),
            processor,
            &sender,
            &self.counters,
        )?;
        Ok(())
    }

    /// Analyzes TLS packets from a live network interface.
    ///
    /// # Errors
    ///
    /// If the interface is not found or cannot be opened, disappears while
    /// capturing, or a worker panicked in parallel mode.
    pub fn analyze_network(
        &mut self,
        interface_name: &str,
        sender: Sender<TlsClientOutput>,
        cancel_signal: Option<Arc<AtomicBool>>,
    ) -> Result<(), HuginnNetTlsError> {
        let capture = Capture::interface(interface_name)
            .map_err(|e| HuginnNetTlsError::Parse(e.to_string()))?;
        debug!("Using network interface: {interface_name}");

        self.process_with(capture, sender, cancel_signal)
    }

    /// Analyzes TLS packets from a pcap or pcapng file.
    ///
    /// # Errors
    ///
    /// If the file cannot be opened, its link type is not supported (see
    /// [`LinkType`](crate::LinkType)), a packet cannot be read (for example a truncated file), or a
    /// worker panicked in parallel mode. Packets read before the error are still processed.
    pub fn analyze_pcap(
        &mut self,
        pcap_path: &str,
        sender: Sender<TlsClientOutput>,
        cancel_signal: Option<Arc<AtomicBool>>,
    ) -> Result<(), HuginnNetTlsError> {
        let capture = Capture::file(pcap_path)
            .map_err(|e| HuginnNetTlsError::Parse(format!("Failed to open capture file: {e}")))?;

        self.process_with(capture, sender, cancel_signal)
    }
}
