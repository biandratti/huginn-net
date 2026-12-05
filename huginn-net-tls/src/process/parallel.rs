use crate::error::HuginnNetTlsError;
use crate::filter::FilterConfig;
use crate::filter::raw as raw_filter;
use crate::output::TlsClientOutput;
use crate::parser::TlsClientHelloReader;
use crate::parser::hash as packet_hash;
use crate::parser::packet::{IpPacket, parse_packet};
use crossbeam_channel::{Receiver, RecvTimeoutError, Sender, TryRecvError, bounded};
use std::fmt;
use std::num::NonZeroUsize;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;
use tracing::debug;
use ttl_cache::TtlCache;

use super::shutdown::{StopSignal, drain_queue};
use super::{FlowKey, process_ipv4_packet, process_ipv6_packet};

/// Worker configuration parameters
struct WorkerConfig {
    batch_size: usize,
    timeout_ms: u64,
    max_connections: usize,
}

/// Result of dispatching a packet to a worker
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DispatchResult {
    /// Packet successfully queued
    Queued,
    /// Packet dropped (queue full)
    Dropped,
}

/// Statistics for a single worker
#[derive(Debug, Clone, Copy, Default)]
pub struct WorkerStats {
    /// Worker ID
    pub id: usize,
    /// Current queue size (approximate)
    pub queue_size: usize,
    /// Total packets dropped by this worker
    pub dropped: u64,
    /// Packets still queued when the shutdown timeout expired, never processed
    pub abandoned: u64,
}

impl fmt::Display for WorkerStats {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "Worker {}: queue_size={}, dropped={}, abandoned={}",
            self.id, self.queue_size, self.dropped, self.abandoned
        )
    }
}

/// Simple statistics for monitoring
#[derive(Debug, Clone, Default)]
pub struct PoolStats {
    /// Total packets dispatched to workers (accumulated since start)
    pub total_dispatched: u64,
    /// Total packets dropped because queues were full (accumulated since start)
    pub total_dropped: u64,
    /// Total packets still queued when the shutdown timeout expired, never processed
    pub total_abandoned: u64,
    /// Per-worker statistics (current state)
    pub workers: Vec<WorkerStats>,
}

impl fmt::Display for PoolStats {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(
            f,
            "TLS Pool Stats - packets dispatched: {}, packets dropped: {}, packets abandoned: {}",
            self.total_dispatched, self.total_dropped, self.total_abandoned
        )?;
        for worker in &self.workers {
            writeln!(f, "  {worker}")?;
        }
        Ok(())
    }
}

/// Worker pool for parallel TLS processing with early filtering
pub struct WorkerPool {
    workers: Mutex<Vec<thread::JoinHandle<u64>>>,
    packet_senders: Arc<Vec<Sender<Vec<u8>>>>,
    result_sender: Arc<Mutex<Option<std::sync::mpsc::Sender<TlsClientOutput>>>>,
    stop: Arc<StopSignal>,
    pub num_workers: NonZeroUsize,
    pub batch_size: usize,
    pub timeout_ms: u64,
    dispatched_count: Arc<AtomicU64>,
    dropped_count: Arc<AtomicU64>,
    worker_dropped: Vec<Arc<AtomicU64>>,
    worker_abandoned: Vec<AtomicU64>,
}

impl WorkerPool {
    /// Spawn a pool of TLS workers.
    ///
    /// Same TCP flow always lands on the same worker, so ClientHello reassembly
    /// stays local. Each worker has its own flow cache.
    ///
    /// Capture callers should use [`crate::HuginnNetTls::with_parallel`] instead
    /// of constructing this type directly.
    ///
    /// # Parameters
    ///
    /// - `num_workers`: threads to spawn (must be > 0)
    /// - `queue_size`: bounded packet queue per worker
    /// - `batch_size`: packets drained per idle wait
    /// - `timeout_ms`: receive timeout when a queue is empty, in milliseconds
    /// - `result_sender`: completed [`TlsClientOutput`]s
    /// - `max_connections`: per-worker TCP flow cache size
    /// - `filter_config`: optional early drop before parse
    /// - `s1_excluded_extensions`: extra `JA4_s1` denylist IDs when `stable-v1`
    ///   is on (additive on the hardcoded list). `Arc::from([])` is the
    ///   canonical key. Ignored without that feature.
    ///
    /// # Errors
    ///
    /// [`HuginnNetTlsError::Misconfiguration`] if `num_workers` is 0 or a
    /// worker thread cannot be spawned.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        num_workers: usize,
        queue_size: usize,
        batch_size: usize,
        timeout_ms: u64,
        result_sender: std::sync::mpsc::Sender<TlsClientOutput>,
        max_connections: usize,
        filter_config: Option<FilterConfig>,
        s1_excluded_extensions: Arc<[u16]>,
    ) -> Result<Self, HuginnNetTlsError> {
        let num_workers = NonZeroUsize::new(num_workers).ok_or_else(|| {
            HuginnNetTlsError::Misconfiguration("Worker count must be greater than 0".to_string())
        })?;

        debug!(
            "Creating TLS worker pool: {} workers, queue size: {}, batch size: {}, timeout: {}ms",
            num_workers, queue_size, batch_size, timeout_ms
        );

        let num_workers_val = num_workers.get();
        let mut workers = Vec::with_capacity(num_workers_val);
        let mut packet_senders = Vec::with_capacity(num_workers_val);
        let mut worker_dropped = Vec::with_capacity(num_workers_val);
        let stop = Arc::new(StopSignal::default());
        let filter_arc = filter_config.map(Arc::new);
        let dispatched_count = Arc::new(AtomicU64::new(0));
        let dropped_count = Arc::new(AtomicU64::new(0));

        for worker_id in 0..num_workers_val {
            worker_dropped.push(Arc::new(AtomicU64::new(0)));
            let (tx, rx) = bounded::<Vec<u8>>(queue_size);
            packet_senders.push(tx);

            let result_sender_clone = result_sender.clone();
            let stop_clone = Arc::clone(&stop);
            let filter_clone = filter_arc.clone();
            let s1_excluded_extensions_clone = Arc::clone(&s1_excluded_extensions);

            let handle = thread::Builder::new()
                .name(format!("tls-worker-{worker_id}"))
                .spawn(move || {
                    Self::worker_loop(
                        worker_id,
                        rx,
                        result_sender_clone,
                        stop_clone,
                        filter_clone,
                        s1_excluded_extensions_clone,
                        WorkerConfig { batch_size, timeout_ms, max_connections },
                    )
                })
                .map_err(|e| {
                    HuginnNetTlsError::Misconfiguration(format!(
                        "Failed to spawn worker thread: {e}"
                    ))
                })?;

            workers.push(handle);
        }

        let worker_abandoned = (0..num_workers_val).map(|_| AtomicU64::new(0)).collect();

        Ok(Self {
            workers: Mutex::new(workers),
            packet_senders: Arc::new(packet_senders),
            result_sender: Arc::new(Mutex::new(Some(result_sender))),
            stop,
            num_workers,
            batch_size,
            timeout_ms,
            dispatched_count,
            dropped_count,
            worker_dropped,
            worker_abandoned,
        })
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
    /// processed and are counted as `abandoned` in [`Self::stats`]. With a zero timeout the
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
        for ((handle, sender), abandoned) in handles
            .into_iter()
            .zip(self.packet_senders.iter())
            .zip(&self.worker_abandoned)
        {
            let left = handle.join().unwrap_or_else(|_| {
                tracing::error!("TLS worker panicked");
                0
            });
            // A packet dispatched from another thread while the worker was stopping can still
            // be queued: it will never be processed.
            let queued = u64::try_from(sender.len()).unwrap_or(u64::MAX);
            abandoned.fetch_add(left.saturating_add(queued), Ordering::Relaxed);
        }
    }

    /// Dispatch packet to a worker using hash-based flow routing.
    ///
    /// Packets belonging to the same TCP flow (src/dst IP + port) always go to the
    /// same worker, which is required for per-worker TCP reassembly (`TtlCache`).
    /// Packets that cannot be parsed into a valid flow are dropped.
    pub fn dispatch(&self, packet: Vec<u8>) -> DispatchResult {
        if self.stop.is_stopping() {
            return DispatchResult::Dropped;
        }

        let worker_id = match packet_hash::hash_flow(&packet, self.num_workers.get()) {
            Some(id) => id,
            None => {
                self.dropped_count.fetch_add(1, Ordering::Relaxed);
                return DispatchResult::Dropped;
            }
        };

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

    /// Get current statistics
    pub fn stats(&self) -> PoolStats {
        let workers = (0..self.num_workers.get())
            .map(|worker_id| WorkerStats {
                id: worker_id,
                queue_size: self
                    .packet_senders
                    .get(worker_id)
                    .map(|s| s.len())
                    .unwrap_or(0),
                dropped: self.worker_dropped[worker_id].load(Ordering::Relaxed),
                abandoned: self.worker_abandoned[worker_id].load(Ordering::Relaxed),
            })
            .collect::<Vec<_>>();

        PoolStats {
            total_dispatched: self.dispatched_count.load(Ordering::Relaxed),
            total_dropped: self.dropped_count.load(Ordering::Relaxed),
            total_abandoned: workers
                .iter()
                .fold(0u64, |total, w| total.saturating_add(w.abandoned)),
            workers,
        }
    }

    fn worker_loop(
        worker_id: usize,
        rx: Receiver<Vec<u8>>,
        result_sender: std::sync::mpsc::Sender<TlsClientOutput>,
        stop: Arc<StopSignal>,
        filter_config: Option<Arc<FilterConfig>>,
        s1_excluded_extensions: Arc<[u16]>,
        config: WorkerConfig,
    ) -> u64 {
        debug!("TLS worker {} started", worker_id);

        let mut tcp_flows: TtlCache<FlowKey, TlsClientHelloReader> =
            TtlCache::new(config.max_connections);
        let mut batch = Vec::with_capacity(config.batch_size);
        let timeout = Duration::from_millis(config.timeout_ms);

        loop {
            if stop.is_stopping() {
                // Finish the packets already queued, up to the shutdown deadline.
                let left = drain_queue(&rx, &stop, |packet| {
                    Self::process_and_send(
                        &packet,
                        &mut tcp_flows,
                        filter_config.as_deref(),
                        &s1_excluded_extensions,
                        &result_sender,
                    )
                });
                debug!("TLS worker {} stopping, {} packets abandoned", worker_id, left);
                return left;
            }

            let first_packet = match rx.recv_timeout(timeout) {
                Ok(packet) => packet,
                Err(RecvTimeoutError::Timeout) => {
                    batch.clear();
                    continue;
                }
                Err(RecvTimeoutError::Disconnected) => {
                    debug!("TLS worker {} channel disconnected", worker_id);
                    break;
                }
            };

            batch.push(first_packet);

            while batch.len() < config.batch_size {
                match rx.try_recv() {
                    Ok(packet) => batch.push(packet),
                    Err(TryRecvError::Empty) => break,
                    Err(TryRecvError::Disconnected) => break,
                }
            }

            for packet in batch.drain(..) {
                if !Self::process_and_send(
                    &packet,
                    &mut tcp_flows,
                    filter_config.as_deref(),
                    &s1_excluded_extensions,
                    &result_sender,
                ) {
                    debug!("TLS worker {} result channel closed", worker_id);
                    return 0;
                }
            }
        }

        debug!("TLS worker {} stopped", worker_id);
        0
    }

    /// Processes one packet and sends its result, if any. Returns `false` if the result
    /// channel is closed.
    fn process_and_send(
        packet: &[u8],
        tcp_flows: &mut TtlCache<FlowKey, TlsClientHelloReader>,
        filter: Option<&FilterConfig>,
        s1_excluded_extensions: &[u16],
        result_sender: &std::sync::mpsc::Sender<TlsClientOutput>,
    ) -> bool {
        match Self::process_packet(packet, tcp_flows, filter, s1_excluded_extensions) {
            Ok(Some(result)) => result_sender.send(result).is_ok(),
            Ok(None) | Err(_) => true,
        }
    }

    fn process_packet(
        packet: &[u8],
        tcp_flows: &mut TtlCache<FlowKey, TlsClientHelloReader>,
        filter: Option<&FilterConfig>,
        s1_excluded_extensions: &[u16],
    ) -> Result<Option<TlsClientOutput>, HuginnNetTlsError> {
        if let Some(filter_cfg) = filter {
            if !raw_filter::apply(packet, filter_cfg) {
                debug!("Filtered out packet before parsing");
                return Ok(None);
            }
        }

        match parse_packet(packet) {
            IpPacket::Ipv4(ipv4) => process_ipv4_packet(&ipv4, tcp_flows, s1_excluded_extensions),
            IpPacket::Ipv6(ipv6) => process_ipv6_packet(&ipv6, tcp_flows, s1_excluded_extensions),
            IpPacket::None => Ok(None),
        }
    }
}
