//! Analyzer statistics.
//!
//! The analyzer counts what happens to every packet with plain atomic counters. Any thread can
//! take a [`StatsHandle`] and call [`StatsHandle::snapshot`] at any time: nothing is pushed
//! anywhere and no telemetry library is involved. An application that exports metrics
//! (OpenTelemetry, Prometheus, ...) reads [`AnalyzerStats::metrics`] when its backend collects;
//! [`CATALOG`] lists every metric up front, for backends that register instruments first.
//!
//! Every stored value is a monotonic counter: it only grows, over the lifetime of the analyzer,
//! across every `analyze_*` call. Totals and gauges (queue depth) are derived when the snapshot
//! is taken.
//!
//! Counters are read one by one. During a run a snapshot can be slightly off between counters,
//! so derived values saturate at zero; once `analyze_*` has returned the snapshot is exact.

use std::fmt;
use std::num::NonZeroUsize;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

/// Most result kinds a crate can declare. Kinds past this limit are not counted.
pub const MAX_RESULT_KINDS: usize = 8;

/// A monotonic counter written by a single thread.
///
/// Each counter has exactly one writer (the capture thread or one worker), so an increment is a
/// plain load and store instead of a locked read-modify-write. Any thread can read it.
#[derive(Debug, Default)]
pub struct Counter(AtomicU64);

impl Counter {
    /// Adds `n`. Only the counter's single writer may call this.
    #[inline]
    pub fn add(&self, n: u64) {
        let value = self.0.load(Ordering::Relaxed).saturating_add(n);
        self.0.store(value, Ordering::Relaxed);
    }

    /// Adds one. Only the counter's single writer may call this.
    #[inline]
    pub fn incr(&self) {
        self.add(1);
    }

    /// Current value.
    #[inline]
    pub fn get(&self) -> u64 {
        self.0.load(Ordering::Relaxed)
    }
}

/// Counters of one worker written by the capture thread. Aligned to its own cache lines, so the
/// capture thread and the worker never write the same line.
///
/// - `dispatched`: packets queued to the worker.
/// - `dropped`: packets not queued because the worker's queue was full (or the worker had
///   stopped).
#[derive(Debug, Default)]
#[repr(align(128))]
pub struct DispatchSide {
    pub dispatched: Counter,
    pub dropped: Counter,
}

/// Counters of one worker written by that worker (by the capture thread in sequential mode).
/// Aligned to its own cache lines.
///
/// - `processed`: packets that went through processing.
/// - `filtered`: processed packets rejected by the raw filter.
/// - `errors`: processed packets whose processing failed.
/// - `discarded`: packets still queued when the shutdown timeout expired, never processed.
/// - `results`: results sent, one counter per result kind of the crate.
#[derive(Debug, Default)]
#[repr(align(128))]
pub struct WorkSide {
    pub processed: Counter,
    pub filtered: Counter,
    pub errors: Counter,
    pub discarded: Counter,
    pub results: [Counter; MAX_RESULT_KINDS],
}

/// Counters of one worker (or of the whole analyzer in sequential mode).
#[derive(Debug, Default)]
pub struct WorkerCounters {
    /// Written by the capture thread.
    pub dispatch: DispatchSide,
    /// Written by the worker.
    pub work: WorkSide,
}

/// All counters of one analyzer: one [`WorkerCounters`] per worker in parallel mode, a single
/// one in sequential mode.
#[derive(Debug)]
pub struct Counters {
    protocol: &'static str,
    result_kinds: &'static [&'static str],
    parallel: bool,
    workers: Box<[WorkerCounters]>,
}

impl Counters {
    /// Counters for an analyzer of `protocol` that produces results of `result_kinds`.
    /// `workers` is the number of parallel workers, or `None` for sequential mode.
    pub fn new(
        protocol: &'static str,
        result_kinds: &'static [&'static str],
        workers: Option<NonZeroUsize>,
    ) -> Arc<Self> {
        let blocks = workers.map_or(1, NonZeroUsize::get);
        Arc::new(Self {
            protocol,
            result_kinds: result_kinds.get(..MAX_RESULT_KINDS).unwrap_or(result_kinds),
            parallel: workers.is_some(),
            workers: (0..blocks).map(|_| WorkerCounters::default()).collect(),
        })
    }

    /// Protocol label (`tcp`, `http`, `tls`).
    pub fn protocol(&self) -> &'static str {
        self.protocol
    }

    /// Whether these counters belong to a worker pool.
    pub fn is_parallel(&self) -> bool {
        self.parallel
    }

    /// Number of counter blocks: the number of workers, or 1 in sequential mode.
    pub fn worker_count(&self) -> usize {
        self.workers.len()
    }

    /// Counters of worker `id` (block 0 in sequential mode).
    pub fn worker(&self, id: usize) -> Option<&WorkerCounters> {
        self.workers.get(id)
    }

    /// Reads every counter.
    pub fn snapshot(&self) -> AnalyzerStats {
        let workers: Vec<WorkerStats> = self
            .workers
            .iter()
            .enumerate()
            .map(|(id, counters)| read_worker(id, counters, self.result_kinds))
            .collect();
        let total = |count: fn(&WorkerStats) -> u64| {
            workers
                .iter()
                .fold(0u64, |total, w| total.saturating_add(count(w)))
        };
        let processed = total(|w| w.processed);
        let filtered = total(|w| w.filtered);
        let errors = total(|w| w.errors);
        let dispatched = total(|w| w.dispatched);
        let dropped = total(|w| w.dropped);
        let discarded = total(|w| w.discarded);
        let results = self
            .result_kinds
            .iter()
            .enumerate()
            .map(|(index, kind)| ResultCount {
                kind,
                count: workers.iter().fold(0u64, |total, w| {
                    total.saturating_add(w.results.get(index).map_or(0, |r| r.count))
                }),
            })
            .collect();
        let (packets, pool) = if self.parallel {
            let pool = PoolStats { dispatched, dropped, discarded, workers };
            (dispatched.saturating_add(dropped), Some(pool))
        } else {
            (processed, None)
        };
        AnalyzerStats {
            protocol: self.protocol,
            packets,
            processed,
            filtered,
            errors,
            results,
            pool,
        }
    }
}

fn read_worker(
    id: usize,
    counters: &WorkerCounters,
    kinds: &'static [&'static str],
) -> WorkerStats {
    let dispatched = counters.dispatch.dispatched.get();
    let processed = counters.work.processed.get();
    let discarded = counters.work.discarded.get();
    WorkerStats {
        id,
        queued: dispatched
            .saturating_sub(processed)
            .saturating_sub(discarded),
        dispatched,
        dropped: counters.dispatch.dropped.get(),
        discarded,
        processed,
        filtered: counters.work.filtered.get(),
        errors: counters.work.errors.get(),
        results: kinds
            .iter()
            .zip(counters.work.results.iter())
            .map(|(kind, count)| ResultCount { kind, count: count.get() })
            .collect(),
    }
}

/// Read access to an analyzer's statistics, from any thread. Cheap to clone.
#[derive(Debug, Clone)]
pub struct StatsHandle(Arc<Counters>);

impl StatsHandle {
    /// Handle on `counters`.
    pub fn new(counters: Arc<Counters>) -> Self {
        Self(counters)
    }

    /// Current values. During a run the counters are read one by one, so derived values can be
    /// slightly off (they saturate at zero); once `analyze_*` has returned the snapshot is exact.
    pub fn snapshot(&self) -> AnalyzerStats {
        self.0.snapshot()
    }
}

/// Statistics of an analyzer, cumulative over its lifetime.
///
/// - `protocol`: `tcp`, `http` or `tls`.
/// - `packets`: packets read from the capture. Once a run has ended,
///   `packets == processed + dropped + discarded` (the last two only in parallel mode).
/// - `processed`: packets that went through processing.
/// - `filtered`: processed packets rejected by the raw filter.
/// - `errors`: processed packets whose processing failed.
/// - `results`: results sent to the result channel, per result kind.
/// - `pool`: worker pool statistics, `Some` only in parallel mode.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct AnalyzerStats {
    pub protocol: &'static str,
    pub packets: u64,
    pub processed: u64,
    pub filtered: u64,
    pub errors: u64,
    pub results: Vec<ResultCount>,
    pub pool: Option<PoolStats>,
}

/// Results sent for one result kind.
///
/// - `kind`: result kind (TCP: `syn`, `syn_ack`, `mtu`, `uptime`; HTTP: `request`, `response`;
///   TLS: `client_hello`).
/// - `count`: results of that kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct ResultCount {
    pub kind: &'static str,
    pub count: u64,
}

/// Statistics of the parallel-mode worker pool. Each total is the sum over `workers`; once a run
/// has ended, `dispatched == processed + discarded`.
///
/// - `dispatched`: packets queued to a worker.
/// - `dropped`: packets not queued because a queue was full.
/// - `discarded`: packets still queued when the shutdown timeout expired, never processed.
/// - `workers`: the statistics of each worker.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct PoolStats {
    pub dispatched: u64,
    pub dropped: u64,
    pub discarded: u64,
    pub workers: Vec<WorkerStats>,
}

/// Statistics of one worker of the parallel-mode pool.
///
/// - `id`: worker index.
/// - `queued`: packets waiting in its queue (`dispatched - processed - discarded`).
/// - `dispatched`: packets queued to this worker.
/// - `dropped`: packets not queued because its queue was full.
/// - `discarded`: packets still in its queue when the shutdown timeout expired, never processed.
/// - `processed`, `filtered`, `errors`, `results`: as in [`AnalyzerStats`], for this worker.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct WorkerStats {
    pub id: usize,
    pub queued: u64,
    pub dispatched: u64,
    pub dropped: u64,
    pub discarded: u64,
    pub processed: u64,
    pub filtered: u64,
    pub errors: u64,
    pub results: Vec<ResultCount>,
}

/// Description of one metric of the [`CATALOG`].
///
/// - `name`: stable metric name, OpenTelemetry style (`huginn_net.packets.processed`); a
///   Prometheus exporter turns it into `huginn_net_packets_processed_total`.
/// - `description`: one line for the backend.
/// - `unit`: UCUM-style unit (`{packet}`, `{result}`).
/// - `monotonic`: `true` for a counter, `false` for a gauge.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Descriptor {
    pub name: &'static str,
    pub description: &'static str,
    pub unit: &'static str,
    pub monotonic: bool,
}

const fn counter(name: &'static str, description: &'static str, unit: &'static str) -> Descriptor {
    Descriptor { name, description, unit, monotonic: true }
}

/// `huginn_net.packets.processed`
pub const PACKETS_PROCESSED: Descriptor = counter(
    "huginn_net.packets.processed",
    "Packets that went through processing",
    "{packet}",
);
/// `huginn_net.packets.filtered`
pub const PACKETS_FILTERED: Descriptor =
    counter("huginn_net.packets.filtered", "Packets rejected by the raw filter", "{packet}");
/// `huginn_net.packets.errors`
pub const PACKETS_ERRORS: Descriptor =
    counter("huginn_net.packets.errors", "Packets whose processing failed", "{packet}");
/// `huginn_net.packets.dispatched`
pub const PACKETS_DISPATCHED: Descriptor =
    counter("huginn_net.packets.dispatched", "Packets queued to a worker", "{packet}");
/// `huginn_net.packets.dropped`
pub const PACKETS_DROPPED: Descriptor = counter(
    "huginn_net.packets.dropped",
    "Packets not queued because a queue was full",
    "{packet}",
);
/// `huginn_net.packets.discarded`
pub const PACKETS_DISCARDED: Descriptor = counter(
    "huginn_net.packets.discarded",
    "Packets still queued when the shutdown timeout expired",
    "{packet}",
);
/// `huginn_net.queue.depth`
pub const QUEUE_DEPTH: Descriptor = Descriptor {
    name: "huginn_net.queue.depth",
    description: "Packets waiting in a worker queue",
    unit: "{packet}",
    monotonic: false,
};
/// `huginn_net.results`
pub const RESULTS: Descriptor =
    counter("huginn_net.results", "Results sent to the result channel", "{result}");

/// Every metric [`AnalyzerStats::metrics`] can report.
pub const CATALOG: &[Descriptor] = &[
    PACKETS_PROCESSED,
    PACKETS_FILTERED,
    PACKETS_ERRORS,
    PACKETS_DISPATCHED,
    PACKETS_DROPPED,
    PACKETS_DISCARDED,
    QUEUE_DEPTH,
    RESULTS,
];

/// One value of the metric catalog, as reported by [`AnalyzerStats::metrics`].
///
/// Every field is a std type, so one bridge function in the application can export the metrics
/// of every protocol crate.
///
/// - `name`, `description`, `unit`, `monotonic`: from the [`Descriptor`].
/// - `protocol`: attribute, `tcp`, `http` or `tls`.
/// - `worker`: attribute, the worker index in parallel mode, `None` in sequential mode.
/// - `result`: attribute, the result kind, only for `huginn_net.results`.
/// - `value`: the counter or gauge value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Metric {
    pub name: &'static str,
    pub description: &'static str,
    pub unit: &'static str,
    pub monotonic: bool,
    pub protocol: &'static str,
    pub worker: Option<usize>,
    pub result: Option<&'static str>,
    pub value: u64,
}

impl AnalyzerStats {
    /// Every value of the metric catalog. In parallel mode one value per worker (attribute
    /// `worker`); in sequential mode the analyzer totals. Pool-level totals are not reported:
    /// backends sum them.
    pub fn metrics(&self) -> impl Iterator<Item = Metric> {
        let protocol = self.protocol;
        let mut metrics = Vec::new();
        let mut push = |descriptor: &Descriptor, worker, result, value| {
            metrics.push(Metric {
                name: descriptor.name,
                description: descriptor.description,
                unit: descriptor.unit,
                monotonic: descriptor.monotonic,
                protocol,
                worker,
                result,
                value,
            });
        };
        match &self.pool {
            Some(pool) => {
                for w in &pool.workers {
                    let worker = Some(w.id);
                    push(&PACKETS_PROCESSED, worker, None, w.processed);
                    push(&PACKETS_FILTERED, worker, None, w.filtered);
                    push(&PACKETS_ERRORS, worker, None, w.errors);
                    push(&PACKETS_DISPATCHED, worker, None, w.dispatched);
                    push(&PACKETS_DROPPED, worker, None, w.dropped);
                    push(&PACKETS_DISCARDED, worker, None, w.discarded);
                    push(&QUEUE_DEPTH, worker, None, w.queued);
                    for r in &w.results {
                        push(&RESULTS, worker, Some(r.kind), r.count);
                    }
                }
            }
            None => {
                push(&PACKETS_PROCESSED, None, None, self.processed);
                push(&PACKETS_FILTERED, None, None, self.filtered);
                push(&PACKETS_ERRORS, None, None, self.errors);
                for r in &self.results {
                    push(&RESULTS, None, Some(r.kind), r.count);
                }
            }
        }
        metrics.into_iter()
    }
}

fn write_results(f: &mut fmt::Formatter<'_>, results: &[ResultCount]) -> fmt::Result {
    write!(f, " results[")?;
    for (index, r) in results.iter().enumerate() {
        let separator = if index == 0 { "" } else { " " };
        write!(f, "{separator}{}={}", r.kind, r.count)?;
    }
    write!(f, "]")
}

impl fmt::Display for AnalyzerStats {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}: packets={} processed={} filtered={} errors={}",
            self.protocol, self.packets, self.processed, self.filtered, self.errors
        )?;
        write_results(f, &self.results)?;
        if let Some(pool) = &self.pool {
            write!(f, " {pool}")?;
        }
        Ok(())
    }
}

impl fmt::Display for PoolStats {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "dispatched={} dropped={} discarded={}",
            self.dispatched, self.dropped, self.discarded
        )?;
        for worker in &self.workers {
            write!(f, "\n  {worker}")?;
        }
        Ok(())
    }
}

impl fmt::Display for WorkerStats {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "worker {}: queued={} dispatched={} dropped={} discarded={} processed={} filtered={} \
             errors={}",
            self.id,
            self.queued,
            self.dispatched,
            self.dropped,
            self.discarded,
            self.processed,
            self.filtered,
            self.errors
        )?;
        write_results(f, &self.results)
    }
}
