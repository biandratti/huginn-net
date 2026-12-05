use super::shutdown::{StopSignal, drain_queue};
use super::{ConnectionTracker, process_ipv4_packet, process_ipv6_packet};
use crate::error::HuginnNetTcpError;
use crate::filter::FilterConfig;
use crate::filter::raw as raw_filter;
use crate::matcher_api::TcpMatcher;
use crate::output::TcpAnalysisResult;
use crate::parser::hash as packet_hash;
use crate::parser::packet::{IpPacket, parse_packet};
use crossbeam_channel::{Sender, bounded};
use std::num::NonZeroUsize;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

type SharedMatcher = Arc<dyn TcpMatcher + Send + Sync>;

/// Worker configuration parameters.
#[derive(Debug, Clone, Copy)]
struct WorkerConfig {
    batch_size: usize,
    timeout_ms: u64,
    max_connections: usize,
}

/// Result of packet dispatch to worker queue.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DispatchResult {
    /// Packet successfully queued for processing
    Queued,
    /// Packet dropped (queue full or pool shutdown)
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
#[derive(Debug, Clone)]
pub struct WorkerStats {
    pub id: usize,
    pub queue_size: usize,
    pub dispatched: u64,
    pub dropped: u64,
    pub discarded: u64,
}

impl std::fmt::Display for WorkerStats {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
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
#[derive(Debug, Clone)]
pub struct PoolStats {
    pub total_dispatched: u64,
    pub total_dropped: u64,
    pub total_discarded: u64,
    pub workers: Vec<WorkerStats>,
}

impl std::fmt::Display for PoolStats {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        writeln!(
            f,
            "TCP Pool Stats - packets dispatched: {}, packets dropped: {}, packets discarded: {}",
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

/// Worker pool for parallel TCP processing with hash-based dispatch.
pub struct WorkerPool {
    workers: Mutex<Vec<thread::JoinHandle<u64>>>,
    packet_senders: Arc<Vec<Sender<Vec<u8>>>>,
    result_sender: Arc<Mutex<Option<std::sync::mpsc::Sender<TcpAnalysisResult>>>>,
    stop: Arc<StopSignal>,
    pub num_workers: NonZeroUsize,
    counters: Vec<WorkerCounters>,
    pub batch_size: usize,
    pub timeout_ms: u64,
}

impl WorkerPool {
    /// Creates a new worker pool for parallel TCP processing.
    ///
    /// # Parameters
    /// - `num_workers`: Number of worker threads
    /// - `queue_size`: Size of each worker's packet queue
    /// - `batch_size`: Number of packets to process before yielding
    /// - `timeout_ms`: Timeout in milliseconds for blocking receive
    /// - `result_sender`: Channel to send TCP analysis results
    /// - `matcher`: Optional matcher implementing [`TcpMatcher`] for OS/MTU
    ///   matching (wrapped in `Arc` for thread sharing).
    /// - `max_connections`: Maximum connections to track per worker
    /// - `filter_config`: Optional filter configuration for packet filtering
    ///
    /// # Errors
    /// Returns error if `num_workers` is 0 or thread creation fails.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        num_workers: usize,
        queue_size: usize,
        batch_size: usize,
        timeout_ms: u64,
        result_sender: std::sync::mpsc::Sender<TcpAnalysisResult>,
        matcher: Option<SharedMatcher>,
        max_connections: usize,
        filter_config: Option<FilterConfig>,
    ) -> Result<Self, HuginnNetTcpError> {
        let num_workers = NonZeroUsize::new(num_workers).ok_or(
            HuginnNetTcpError::Misconfiguration("Worker count must be greater than 0".to_string()),
        )?;

        let mut workers = Vec::new();
        let mut packet_senders = Vec::new();
        let stop = Arc::new(StopSignal::default());

        for worker_id in 0..num_workers.get() {
            let (tx, rx) = bounded::<Vec<u8>>(queue_size);
            packet_senders.push(tx);

            let result_sender_clone = result_sender.clone();
            let stop_clone = Arc::clone(&stop);

            let worker_matcher = matcher.as_ref().map(Arc::clone);
            let worker_filter = filter_config.clone();

            let handle = thread::Builder::new()
                .name(format!("tcp-worker-{worker_id}"))
                .spawn(move || {
                    Self::worker_loop(
                        worker_id,
                        rx,
                        result_sender_clone,
                        worker_matcher,
                        stop_clone,
                        WorkerConfig { batch_size, timeout_ms, max_connections },
                        worker_filter,
                    )
                })
                .map_err(|e| {
                    HuginnNetTcpError::Misconfiguration(format!(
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
            counters: (0..num_workers.get())
                .map(|_| WorkerCounters::default())
                .collect(),
            batch_size,
            timeout_ms,
        })
    }

    fn worker_loop(
        worker_id: usize,
        rx: crossbeam_channel::Receiver<Vec<u8>>,
        result_sender: std::sync::mpsc::Sender<TcpAnalysisResult>,
        matcher: Option<SharedMatcher>,
        stop: Arc<StopSignal>,
        config: WorkerConfig,
        filter_config: Option<FilterConfig>,
    ) -> u64 {
        use crossbeam_channel::RecvTimeoutError;
        use std::time::Duration;

        tracing::debug!("TCP worker {worker_id} starting");

        let matcher_ref: Option<&dyn TcpMatcher> = matcher.as_deref().map(|m| m as &dyn TcpMatcher);

        // Each worker maintains its own connection tracker (state isolation)
        let mut connection_tracker = ConnectionTracker::new(config.max_connections);

        let timeout = Duration::from_millis(config.timeout_ms);

        loop {
            if stop.is_stopping() {
                // Finish the packets already queued, up to the shutdown deadline.
                let left = drain_queue(&rx, &stop, |packet| {
                    Self::process_packet(
                        &packet,
                        &mut connection_tracker,
                        matcher_ref,
                        &result_sender,
                        filter_config.as_ref(),
                    )
                });
                tracing::debug!("TCP worker {worker_id} stopping, {left} packets discarded");
                return left;
            }

            // Blocking receive for first packet in batch
            let first_packet = match rx.recv_timeout(timeout) {
                Ok(packet) => packet,
                Err(RecvTimeoutError::Timeout) => continue,
                Err(RecvTimeoutError::Disconnected) => {
                    tracing::debug!("TCP worker {worker_id}: channel disconnected");
                    break;
                }
            };

            // Process first packet
            if !Self::process_packet(
                &first_packet,
                &mut connection_tracker,
                matcher_ref,
                &result_sender,
                filter_config.as_ref(),
            ) {
                tracing::debug!("TCP worker {worker_id}: result channel closed");
                break;
            }

            // Try to collect more packets for batch processing (non-blocking)
            for _ in 1..config.batch_size {
                match rx.try_recv() {
                    Ok(packet) => {
                        if !Self::process_packet(
                            &packet,
                            &mut connection_tracker,
                            matcher_ref,
                            &result_sender,
                            filter_config.as_ref(),
                        ) {
                            tracing::debug!("TCP worker {worker_id}: result channel closed");
                            return 0;
                        }
                    }
                    Err(_) => break, // No more packets available, continue to next batch
                }
            }
        }

        tracing::debug!("TCP worker {worker_id} exiting");
        0
    }

    /// Processes a single packet and sends the result.
    /// Returns `false` if the result channel is closed (signal to exit).
    fn process_packet(
        packet: &[u8],
        connection_tracker: &mut ConnectionTracker,
        matcher: Option<&dyn TcpMatcher>,
        result_sender: &std::sync::mpsc::Sender<TcpAnalysisResult>,
        filter: Option<&FilterConfig>,
    ) -> bool {
        if let Some(filter_cfg) = filter {
            if !raw_filter::apply(packet, filter_cfg) {
                tracing::debug!("Filtered out packet before parsing");
                return true;
            }
        }

        let result = match parse_packet(packet) {
            IpPacket::Ipv4(ipv4) => process_ipv4_packet(&ipv4, connection_tracker, matcher),
            IpPacket::Ipv6(ipv6) => process_ipv6_packet(&ipv6, connection_tracker, matcher),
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
        };

        match result {
            Ok(analysis_result) => result_sender.send(analysis_result).is_ok(),
            Err(_e) => {
                tracing::debug!("Error processing packet: {_e}");
                true // Continue processing despite error
            }
        }
    }

    /// Returns the worker index that would receive `packet` (same routing as
    /// [`Self::dispatch`]).
    ///
    /// This is deterministic for a given packet and pool size; callers can use
    /// it in tests without relying on queue timing.
    pub fn worker_index_for_packet(&self, packet: &[u8]) -> usize {
        let source_ip_hash = packet_hash::hash_source_ip(packet);
        source_ip_hash
            .checked_rem(self.num_workers.get())
            .unwrap_or(0)
    }

    /// Dispatches a packet to the appropriate worker based on source IP hash.
    ///
    /// Uses hash-based assignment to ensure packets from the same source IP
    /// always go to the same worker, maintaining state consistency.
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

    /// Stops accepting packets. Each worker processes the packets already in its queue and
    /// then stops. Returns at once; use [`Self::shutdown_and_wait`] to wait for the workers.
    pub fn shutdown(&self) {
        self.stop.stop(None);
        // Drop result sender to signal workers
        if let Ok(mut sender) = self.result_sender.lock() {
            *sender = None;
        }
    }

    /// Stops accepting packets and waits for the workers to finish the packets already in
    /// their queues, for at most `timeout`. Packets still queued at the deadline are not
    /// processed and are counted as `discarded` in [`Self::stats`]. With a zero timeout the
    /// workers stop after the packet they are processing.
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
                tracing::error!("TCP worker panicked");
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
}
