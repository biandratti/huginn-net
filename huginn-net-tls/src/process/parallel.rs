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
    /// Packet dropped (queue full or pool stopping)
    Dropped,
}

/// Statistics of one worker of the parallel-mode pool.
///
/// Every packet passed to `dispatch` is counted once, on the worker its flow hash selects, as
/// either `dispatched` or `dropped`. Once the pool has stopped, `dispatched` is the packets
/// processed plus `discarded`.
///
/// - `id`: worker index.
/// - `queue_size`: packets waiting in its queue when the stats were read.
/// - `dispatched`: packets queued to this worker.
/// - `dropped`: packets not queued because its queue was full or the pool was stopping.
/// - `discarded`: packets still in its queue when the shutdown timeout expired, never processed.
#[derive(Debug, Clone, Copy, Default)]
pub struct WorkerStats {
    pub id: usize,
    pub queue_size: usize,
    pub dispatched: u64,
    pub dropped: u64,
    pub discarded: u64,
}

impl fmt::Display for WorkerStats {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "Worker {}: queue_size={}, dispatched={}, dropped={}, discarded={}",
            self.id, self.queue_size, self.dispatched, self.dropped, self.discarded
        )
    }
}

/// Statistics of the parallel-mode worker pool, accumulated since it started. Each total is the
/// sum of that counter over `workers`.
///
/// - `total_dispatched`: packets queued to a worker.
/// - `total_dropped`: packets not queued because a queue was full or the pool was stopping.
/// - `total_discarded`: packets still queued when the shutdown timeout expired, never
///   processed.
/// - `workers`: the counters of each worker.
#[derive(Debug, Clone, Default)]
pub struct PoolStats {
    pub total_dispatched: u64,
    pub total_dropped: u64,
    pub total_discarded: u64,
    pub workers: Vec<WorkerStats>,
}

impl fmt::Display for PoolStats {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(
            f,
            "TLS Pool Stats - packets dispatched: {}, packets dropped: {}, packets discarded: {}",
            self.total_dispatched, self.total_dropped, self.total_discarded
        )?;
        for worker in &self.workers {
            writeln!(f, "  {worker}")?;
        }
        Ok(())
    }
}

/// Counters of one worker. The pool totals in [`PoolStats`] are their sums.
#[derive(Debug, Default)]
struct WorkerCounters {
    dispatched: AtomicU64,
    dropped: AtomicU64,
    discarded: AtomicU64,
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
    counters: Vec<WorkerCounters>,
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
        let stop = Arc::new(StopSignal::default());
        let filter_arc = filter_config.map(Arc::new);

        for worker_id in 0..num_workers_val {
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

        Ok(Self {
            workers: Mutex::new(workers),
            packet_senders: Arc::new(packet_senders),
            result_sender: Arc::new(Mutex::new(Some(result_sender))),
            stop,
            num_workers,
            batch_size,
            timeout_ms,
            counters: (0..num_workers_val)
                .map(|_| WorkerCounters::default())
                .collect(),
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
        for ((handle, sender), counters) in handles
            .into_iter()
            .zip(self.packet_senders.iter())
            .zip(&self.counters)
        {
            let left = handle.join().unwrap_or_else(|_| {
                tracing::error!("TLS worker panicked");
                0
            });
            // A packet dispatched from another thread while the worker was stopping can still
            // be queued: it will never be processed.
            let queued = u64::try_from(sender.len()).unwrap_or(u64::MAX);
            counters
                .discarded
                .fetch_add(left.saturating_add(queued), Ordering::Relaxed);
        }
    }

    /// Returns the worker index that would receive `packet` (same routing as
    /// [`Self::dispatch`]). A packet with no TCP flow (too short, not IP) goes to worker 0, which
    /// finds nothing in it.
    pub fn worker_index_for_packet(&self, packet: &[u8]) -> usize {
        packet_hash::hash_flow(packet, self.num_workers.get()).unwrap_or(0)
    }

    /// Dispatch packet to a worker using hash-based flow routing.
    ///
    /// Packets belonging to the same TCP flow (src/dst IP + port) always go to the
    /// same worker, which is required for per-worker TCP reassembly (`TtlCache`).
    pub fn dispatch(&self, packet: Vec<u8>) -> DispatchResult {
        let worker_id = self.worker_index_for_packet(&packet);
        let (Some(sender), Some(counters)) =
            (self.packet_senders.get(worker_id), self.counters.get(worker_id))
        else {
            // Not reached: the worker index is always below the number of workers.
            return DispatchResult::Dropped;
        };
        if !self.stop.is_stopping() && sender.try_send(packet).is_ok() {
            counters.dispatched.fetch_add(1, Ordering::Relaxed);
            DispatchResult::Queued
        } else {
            counters.dropped.fetch_add(1, Ordering::Relaxed);
            DispatchResult::Dropped
        }
    }

    /// Current statistics of the pool and of each worker.
    pub fn stats(&self) -> PoolStats {
        let workers: Vec<WorkerStats> = self
            .packet_senders
            .iter()
            .zip(&self.counters)
            .enumerate()
            .map(|(id, (sender, counters))| WorkerStats {
                id,
                queue_size: sender.len(),
                dispatched: counters.dispatched.load(Ordering::Relaxed),
                dropped: counters.dropped.load(Ordering::Relaxed),
                discarded: counters.discarded.load(Ordering::Relaxed),
            })
            .collect();
        let total = |count: fn(&WorkerStats) -> u64| {
            workers
                .iter()
                .fold(0u64, |total, w| total.saturating_add(count(w)))
        };
        PoolStats {
            total_dispatched: total(|w| w.dispatched),
            total_dropped: total(|w| w.dropped),
            total_discarded: total(|w| w.discarded),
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
                debug!("TLS worker {} stopping, {} packets discarded", worker_id, left);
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
