//! Parallel processing support for HTTP analysis using worker pool architecture.
//!
//! This module provides multi-threaded packet processing with hash-based worker assignment
//! to maintain HTTP flow consistency (request/response tracking). Unlike TCP which hashes
//! only the source IP, HTTP hashes the complete flow (src_ip, dst_ip, src_port, dst_port)
//! to ensure requests and responses from the same connection are processed by the same worker.

use super::flow::{FlowKey, HttpProcessors, TcpFlow};
use super::shutdown::{StopSignal, drain_queue};
use crate::error::HuginnNetHttpError;
use crate::filter::FilterConfig;
use crate::filter::raw as raw_filter;
use crate::http::ObservedOsSource;
use crate::matcher_api::HttpMatcher;
use crate::output::HttpAnalysisResult;
use crate::parser::hash as packet_hash;
use crossbeam_channel::{Sender, bounded};
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;
use tracing::debug;
use ttl_cache::TtlCache;

/// Shared, thread-safe HTTP matcher used by [`WorkerPool`] and
/// [`crate::HuginnNetHttp`]. The reference implementation is provided by
/// `huginn-net-db` (`SharedHttpSignatureMatcher`).
pub type SharedHttpMatcher = Arc<dyn HttpMatcher + Send + Sync>;

/// Shared, thread-safe observed-OS source used by [`WorkerPool`] and
/// [`crate::HuginnNetHttp`]. Mirrors [`SharedHttpMatcher`].
pub type SharedObservedOsSource = Arc<dyn ObservedOsSource + Send + Sync>;

/// Worker configuration parameters
struct WorkerConfig {
    batch_size: usize,
    timeout_ms: u64,
    max_connections: usize,
}

/// Worker pool for parallel HTTP packet processing.
pub struct WorkerPool {
    workers: Mutex<Vec<thread::JoinHandle<u64>>>,
    packet_senders: Arc<Vec<Sender<Vec<u8>>>>,
    result_sender: Arc<Mutex<Option<std::sync::mpsc::Sender<HttpAnalysisResult>>>>,
    stop: Arc<StopSignal>,
    dispatched_count: AtomicU64,
    dropped_count: AtomicU64,
    worker_dropped: Vec<Arc<AtomicU64>>,
    worker_discarded: Vec<AtomicU64>,
    num_workers: std::num::NonZeroUsize,
    pub batch_size: usize,
    pub timeout_ms: u64,
}

/// Statistics for a single worker thread.
#[derive(Debug, Clone)]
pub struct WorkerStats {
    pub id: usize,
    pub queue_size: usize,
    pub dropped: u64,
    /// Packets still queued when the shutdown timeout expired, never processed
    pub discarded: u64,
}

/// Pool-level statistics.
#[derive(Debug, Clone)]
pub struct PoolStats {
    pub total_dispatched: u64,
    pub total_dropped: u64,
    /// Total packets still queued when the shutdown timeout expired, never processed
    pub total_discarded: u64,
    pub workers: Vec<WorkerStats>,
}

/// Result of dispatching a packet to a worker.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DispatchResult {
    /// Packet successfully queued for processing
    Queued,
    /// Worker queue full, packet dropped
    Dropped,
}

impl WorkerPool {
    /// Creates a new worker pool for HTTP analysis.
    ///
    /// # Parameters
    /// - `num_workers`: Number of worker threads
    /// - `queue_size`: Size of each worker's packet queue
    /// - `batch_size`: Maximum packets to process in one batch
    /// - `timeout_ms`: Worker receive timeout in milliseconds
    /// - `result_sender`: Channel to send analysis results
    /// - `matcher`: Optional shared signature matcher
    /// - `os_source`: Optional shared observed-OS source (p0f `NAT_APP_UA`)
    /// - `max_connections`: Maximum HTTP flows to track per worker
    /// - `filter_config`: Optional filter configuration for packet filtering
    ///
    /// # Returns
    /// A new `WorkerPool` or an error if creation fails.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        num_workers: usize,
        queue_size: usize,
        batch_size: usize,
        timeout_ms: u64,
        result_sender: std::sync::mpsc::Sender<HttpAnalysisResult>,
        matcher: Option<SharedHttpMatcher>,
        os_source: Option<SharedObservedOsSource>,
        max_connections: usize,
        filter_config: Option<FilterConfig>,
    ) -> Result<Arc<Self>, HuginnNetHttpError> {
        let num_workers_nz = std::num::NonZeroUsize::new(num_workers).ok_or_else(|| {
            HuginnNetHttpError::Misconfiguration("Worker count must be at least 1".to_string())
        })?;

        let mut packet_senders = Vec::with_capacity(num_workers);
        let worker_dropped: Vec<Arc<AtomicU64>> = (0..num_workers)
            .map(|_| Arc::new(AtomicU64::new(0)))
            .collect();
        let stop = Arc::new(StopSignal::default());
        let mut workers = Vec::with_capacity(num_workers);

        for (worker_id, dropped_slot) in worker_dropped.iter().enumerate() {
            let (tx, rx) = bounded::<Vec<u8>>(queue_size);
            packet_senders.push(tx);

            let result_sender_clone = result_sender.clone();
            let matcher_clone = matcher.clone();
            let os_source_clone = os_source.clone();
            let stop_clone = Arc::clone(&stop);
            let worker_filter = filter_config.clone();
            let dropped_clone = Arc::clone(dropped_slot);

            let handle = thread::Builder::new()
                .name(format!("http-worker-{worker_id}"))
                .spawn(move || {
                    Self::worker_loop(
                        worker_id,
                        rx,
                        result_sender_clone,
                        matcher_clone,
                        os_source_clone,
                        dropped_clone,
                        stop_clone,
                        WorkerConfig { batch_size, timeout_ms, max_connections },
                        worker_filter,
                    )
                })
                .map_err(|e| {
                    HuginnNetHttpError::Misconfiguration(format!(
                        "Failed to spawn worker thread {worker_id}: {e}"
                    ))
                })?;
            workers.push(handle);
        }

        Ok(Arc::new(Self {
            workers: Mutex::new(workers),
            packet_senders: Arc::new(packet_senders),
            result_sender: Arc::new(Mutex::new(Some(result_sender))),
            stop,
            dispatched_count: AtomicU64::new(0),
            dropped_count: AtomicU64::new(0),
            worker_dropped,
            worker_discarded: (0..num_workers).map(|_| AtomicU64::new(0)).collect(),
            num_workers: num_workers_nz,
            batch_size,
            timeout_ms,
        }))
    }

    /// Worker thread main loop with batching support.
    #[allow(clippy::too_many_arguments)]
    fn worker_loop(
        worker_id: usize,
        rx: crossbeam_channel::Receiver<Vec<u8>>,
        result_sender: std::sync::mpsc::Sender<HttpAnalysisResult>,
        matcher: Option<SharedHttpMatcher>,
        os_source: Option<SharedObservedOsSource>,
        dropped: Arc<AtomicU64>,
        stop: Arc<StopSignal>,
        config: WorkerConfig,
        filter_config: Option<FilterConfig>,
    ) -> u64 {
        use crossbeam_channel::RecvTimeoutError;

        debug!("HTTP worker {} started", worker_id);

        let mut http_flows = TtlCache::new(config.max_connections);
        let http_processors = HttpProcessors::new();
        let timeout = Duration::from_millis(config.timeout_ms);
        let mut batch = Vec::with_capacity(config.batch_size);
        let matcher_ref: Option<&dyn HttpMatcher> =
            matcher.as_deref().map(|m| m as &dyn HttpMatcher);
        let os_source_ref: Option<&dyn ObservedOsSource> =
            os_source.as_deref().map(|s| s as &dyn ObservedOsSource);

        // Processes one packet and sends its result. Returns `false` if the result channel is
        // closed.
        let mut process = |packet: Vec<u8>| match Self::process_packet(
            &packet,
            &mut http_flows,
            &http_processors,
            matcher_ref,
            os_source_ref,
            filter_config.as_ref(),
        ) {
            Ok(result) => result_sender.send(result).is_ok(),
            Err(_) => {
                // Packet processing error inside this worker. Feed it into the
                // per-worker drop counter so it is visible via `PoolStats`.
                // (See also `dispatch()` for queue-overflow drops.)
                dropped.fetch_add(1, Ordering::Relaxed);
                true
            }
        };

        loop {
            if stop.is_stopping() {
                // Finish the packets already queued, up to the shutdown deadline.
                let left = drain_queue(&rx, &stop, &mut process);
                debug!("HTTP worker {} stopping, {} packets discarded", worker_id, left);
                return left;
            }

            match rx.recv_timeout(timeout) {
                Ok(packet) => {
                    batch.push(packet);
                    while batch.len() < config.batch_size {
                        match rx.try_recv() {
                            Ok(packet) => batch.push(packet),
                            Err(_) => break,
                        }
                    }
                    for packet in batch.drain(..) {
                        if !process(packet) {
                            debug!("HTTP worker {} result channel closed", worker_id);
                            return 0;
                        }
                    }
                }
                Err(RecvTimeoutError::Timeout) => continue,
                Err(RecvTimeoutError::Disconnected) => {
                    debug!("HTTP worker {} channel disconnected", worker_id);
                    break;
                }
            }
        }

        debug!("HTTP worker {} stopped", worker_id);
        0
    }

    fn process_packet(
        packet: &[u8],
        http_flows: &mut TtlCache<FlowKey, TcpFlow>,
        http_processors: &HttpProcessors,
        matcher: Option<&dyn HttpMatcher>,
        os_source: Option<&dyn ObservedOsSource>,
        filter: Option<&FilterConfig>,
    ) -> Result<HttpAnalysisResult, HuginnNetHttpError> {
        if let Some(filter_cfg) = filter {
            if !raw_filter::apply(packet, filter_cfg) {
                debug!("Filtered out packet before parsing");
                return Ok(HttpAnalysisResult::empty());
            }
        }

        use crate::packet_parser::{IpPacket, parse_packet};
        use crate::process;

        match parse_packet(packet) {
            IpPacket::Ipv4(ipv4) => {
                process::process_ipv4_packet(&ipv4, http_flows, http_processors, matcher, os_source)
            }
            IpPacket::Ipv6(ipv6) => {
                process::process_ipv6_packet(&ipv6, http_flows, http_processors, matcher, os_source)
            }
            IpPacket::None => Ok(HttpAnalysisResult::empty()),
        }
    }

    /// Deterministically computes which worker would process `packet` based
    /// on its flow hash. Useful for tests that want to assert routing
    /// decisions without going through the actual queue.
    pub fn worker_index_for_packet(&self, packet: &[u8]) -> usize {
        packet_hash::hash_flow(packet, self.num_workers.get())
    }

    pub fn dispatch(&self, packet: Vec<u8>) -> DispatchResult {
        if self.stop.is_stopping() {
            self.dropped_count.fetch_add(1, Ordering::Relaxed);
            return DispatchResult::Dropped;
        }

        let worker_id = self.worker_index_for_packet(&packet);

        self.dispatched_count.fetch_add(1, Ordering::Relaxed);

        if let Some(sender) = self.packet_senders.get(worker_id) {
            match sender.try_send(packet) {
                Ok(()) => DispatchResult::Queued,
                Err(_) => {
                    self.dropped_count.fetch_add(1, Ordering::Relaxed);
                    self.worker_dropped[worker_id].fetch_add(1, Ordering::Relaxed);
                    DispatchResult::Dropped
                }
            }
        } else {
            self.dropped_count.fetch_add(1, Ordering::Relaxed);
            DispatchResult::Dropped
        }
    }

    pub fn stats(&self) -> PoolStats {
        let workers = self
            .packet_senders
            .iter()
            .enumerate()
            .map(|(id, sender)| WorkerStats {
                id,
                queue_size: sender.len(),
                dropped: self.worker_dropped[id].load(Ordering::Relaxed),
                discarded: self.worker_discarded[id].load(Ordering::Relaxed),
            })
            .collect::<Vec<_>>();

        PoolStats {
            total_dispatched: self.dispatched_count.load(Ordering::Relaxed),
            total_dropped: self.dropped_count.load(Ordering::Relaxed),
            total_discarded: workers
                .iter()
                .fold(0u64, |total, w| total.saturating_add(w.discarded)),
            workers,
        }
    }

    /// Stops accepting packets. Each worker processes the packets already in its queue and
    /// then stops. Returns at once; use [`Self::shutdown_and_wait`] to wait for the workers.
    pub fn shutdown(&self) {
        self.stop.stop(None);

        if let Ok(mut sender) = self.result_sender.lock() {
            *sender = None;
        }
    }

    /// Stops accepting packets and waits for the workers to finish the packets already in
    /// their queues, for at most `timeout`. Packets still queued at the deadline are not
    /// processed and are counted as `discarded` in [`Self::stats`]. With a zero timeout the
    /// workers stop after the batch they are processing.
    ///
    /// Once this returns, every worker has stopped and [`Self::stats`] is final.
    pub fn shutdown_and_wait(&self, timeout: Duration) {
        self.stop.stop(Some(timeout));
        if let Ok(mut sender) = self.result_sender.lock() {
            *sender = None;
        }
        let handles = match self.workers.lock() {
            Ok(mut workers) => std::mem::take(&mut *workers),
            Err(_) => return,
        };
        for ((handle, sender), discarded) in handles
            .into_iter()
            .zip(self.packet_senders.iter())
            .zip(&self.worker_discarded)
        {
            let left = handle.join().unwrap_or_else(|_| {
                tracing::error!("HTTP worker panicked");
                0
            });
            // A packet dispatched from another thread while the worker was stopping can still
            // be queued: it will never be processed.
            let queued = u64::try_from(sender.len()).unwrap_or(u64::MAX);
            discarded.fetch_add(left.saturating_add(queued), Ordering::Relaxed);
        }
    }
}

impl fmt::Display for PoolStats {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "HTTP Worker Pool Statistics:")?;
        writeln!(f, "  Total dispatched: {}", self.total_dispatched)?;
        writeln!(f, "  Total dropped: {}", self.total_dropped)?;
        writeln!(f, "  Total discarded: {}", self.total_discarded)?;
        writeln!(f, "  Workers: {}", self.workers.len())?;
        for worker in &self.workers {
            writeln!(f, "    {worker}")?;
        }
        Ok(())
    }
}

impl fmt::Display for WorkerStats {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "Worker {}: queue_size={}, dropped={}, discarded={}",
            self.id, self.queue_size, self.dropped, self.discarded
        )
    }
}
