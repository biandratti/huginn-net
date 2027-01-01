use crate::error::HuginnNetTlsError;
use crate::filter::FilterConfig;
use crate::output::TlsClientOutput;
use crate::process::TlsPacketProcessor;
use crate::shared::link::Capture;
use crate::shared::pool::{InvalidConfig, Run, worker_count};
use crate::shared::stats::{Counters, StatsHandle};
use std::num::NonZeroUsize;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::sync::mpsc::Sender;
use std::time::Duration;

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
/// **Sequential: JA4 fingerprints from a capture file:**
///
/// ```no_run
/// use huginn_net_tls::HuginnNetTls;
/// use std::sync::mpsc;
///
/// fn main() -> Result<(), Box<dyn std::error::Error>> {
///     let (tx, rx) = mpsc::channel();
///     HuginnNetTls::new(1000)?.analyze_file("capture.pcap", tx, None)?;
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
/// **Parallel, with metrics:**
///
/// ```no_run
/// use huginn_net_tls::HuginnNetTls;
/// use std::sync::mpsc;
///
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// let mut analyzer = HuginnNetTls::new(1000)?.with_parallel(4)?;
/// let stats = analyzer.stats();
/// let (tx, rx) = mpsc::channel();
/// analyzer.analyze_file("capture.pcap", tx, None)?;
/// println!("{}", stats.snapshot());
/// # Ok(())
/// # }
/// ```
pub struct HuginnNetTls {
    max_connections: NonZeroUsize,
    workers: Option<NonZeroUsize>,
    filter_config: Option<FilterConfig>,
    s1_excluded_extensions: Arc<[u16]>,
    drain_delay: Duration,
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
            workers: None,
            filter_config: None,
            s1_excluded_extensions: Arc::from([]),
            drain_delay: Duration::ZERO,
            counters: Counters::for_processor::<TlsPacketProcessor>(None),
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
    /// connections. Otherwise one more thread reads the packets and queues them to the workers.
    ///
    /// Resets the metrics: take [`Self::stats`] after this call.
    ///
    /// # Errors
    /// [`InvalidConfig::ZeroWorkers`] if `workers` is zero.
    pub fn with_parallel(mut self, workers: usize) -> Result<Self, InvalidConfig> {
        let workers = worker_count(workers)?;
        self.workers = Some(workers);
        self.counters = Counters::for_processor::<TlsPacketProcessor>(Some(workers));
        Ok(self)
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
    /// [`crate::ClientHello::generate_ja4_stable_v1_excluding`].
    #[cfg(feature = "stable-v1")]
    #[cfg_attr(docsrs, doc(cfg(feature = "stable-v1")))]
    pub fn with_s1_excluded_extensions(mut self, excluded: impl Into<Arc<[u16]>>) -> Self {
        self.s1_excluded_extensions = excluded.into();
        self
    }

    /// Handle on the analyzer's metrics, cumulative over every `analyze_*` call.
    pub fn stats(&self) -> StatsHandle {
        StatsHandle::new(Arc::clone(&self.counters))
    }

    fn run<'a>(
        &'a self,
        results: &'a Sender<TlsClientOutput>,
        cancel: Option<&'a AtomicBool>,
    ) -> Run<'a, TlsPacketProcessor> {
        Run { cancel, drain_delay: self.drain_delay, results, counters: &self.counters }
    }

    /// Makes the processor of each worker, or the only one in sequential mode.
    fn processors(&self) -> impl Fn() -> TlsPacketProcessor + '_ {
        || {
            TlsPacketProcessor::new(
                self.max_connections.get(),
                self.filter_config.clone(),
                Arc::clone(&self.s1_excluded_extensions),
            )
        }
    }

    /// Analyzes TLS packets from a live network interface.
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
        sender: Sender<TlsClientOutput>,
        cancel_signal: Option<Arc<AtomicBool>>,
    ) -> Result<(), HuginnNetTlsError> {
        self.run(&sender, cancel_signal.as_deref()).read_interface(
            interface_name,
            self.workers,
            self.processors(),
        )?;
        Ok(())
    }

    /// Analyzes TLS packets from a pcap or pcapng file.
    ///
    /// # Errors
    ///
    /// If the file cannot be opened, its link type is not supported (see
    /// [`LinkType`](crate::LinkType)), a packet cannot be read (for example a truncated file), or a
    /// worker panicked in parallel mode. Packets read before the error are still processed.
    pub fn analyze_file(
        &mut self,
        path: &str,
        sender: Sender<TlsClientOutput>,
        cancel_signal: Option<Arc<AtomicBool>>,
    ) -> Result<(), HuginnNetTlsError> {
        let mut capture = Capture::file(path)?;
        self.run(&sender, cancel_signal.as_deref()).read(
            &mut capture,
            self.workers,
            self.processors(),
        )?;
        Ok(())
    }
}
