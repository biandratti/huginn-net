//! Analyzer statistics.
//!
//! Plain atomic counters, read on demand with [`StatsHandle::snapshot`]. Exporters read
//! [`AnalyzerStats::metrics`]; [`CATALOG`] lists every metric up front.
//!
//! Stored values are monotonic over the analyzer's lifetime. Totals and queue depth are derived
//! at snapshot time. Counters are read one at a time, so a snapshot taken during a run can be
//! slightly inconsistent; derived values saturate at zero.

use std::fmt;
use std::num::NonZeroUsize;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

/// Max result kinds per crate; extra kinds are not counted.
pub const MAX_RESULT_KINDS: usize = 8;

/// A monotonic counter with a single writer.
///
/// One writer means an increment can be a plain load and store, not an atomic read-modify-write.
#[derive(Debug, Default)]
pub struct Counter(AtomicU64);

impl Counter {
    /// Adds `n`. Single writer only.
    #[inline]
    pub fn add(&self, n: u64) {
        let value = self.0.load(Ordering::Relaxed).saturating_add(n);
        self.0.store(value, Ordering::Relaxed);
    }

    /// Adds one. Single writer only.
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

/// Per-worker counters written by the capture thread. Cache-line aligned to avoid false sharing.
#[derive(Debug, Default)]
#[repr(align(128))]
pub struct DispatchSide {
    /// Packets queued to the worker.
    pub dispatched: Counter,
    /// Packets not queued because the queue was full or the worker stopped.
    pub dropped: Counter,
}

/// Per-worker counters written by the worker (the capture thread in sequential mode).
/// Cache-line aligned.
#[derive(Debug, Default)]
#[repr(align(128))]
pub struct WorkSide {
    /// Packets that went through processing.
    pub processed: Counter,
    /// Processed packets rejected by the raw filter.
    pub filtered: Counter,
    /// Processed packets whose processing failed.
    pub errors: Counter,
    /// Packets left unprocessed at the shutdown deadline.
    pub discarded: Counter,
    /// Results sent, one counter per result kind.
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

/// All counters of one analyzer: one [`WorkerCounters`] per worker, or one in sequential mode.
#[derive(Debug)]
pub struct Counters {
    protocol: &'static str,
    result_kinds: &'static [&'static str],
    parallel: bool,
    workers: Box<[WorkerCounters]>,
}

impl Counters {
    /// Counters for `protocol` with `result_kinds`. `workers` is `None` in sequential mode.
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

    /// Number of counter blocks (workers, or 1 in sequential mode).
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

    /// Reads the current values. Exact once `analyze_*` has returned.
    pub fn snapshot(&self) -> AnalyzerStats {
        self.0.snapshot()
    }
}

/// Statistics of an analyzer, cumulative over its lifetime.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct AnalyzerStats {
    /// `tcp`, `http` or `tls`.
    pub protocol: &'static str,
    /// Packets read. After a run, equals `processed + dropped + discarded`.
    pub packets: u64,
    /// Packets that went through processing.
    pub processed: u64,
    /// Processed packets rejected by the raw filter.
    pub filtered: u64,
    /// Processed packets whose processing failed.
    pub errors: u64,
    /// Results sent to the result channel, per result kind.
    pub results: Vec<ResultCount>,
    /// Worker pool statistics, `Some` only in parallel mode.
    pub pool: Option<PoolStats>,
}

/// Results sent for one result kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct ResultCount {
    /// Result kind, such as `syn` or `client_hello`.
    pub kind: &'static str,
    /// Results of that kind.
    pub count: u64,
}

/// Worker pool statistics. Totals sum over `workers`; after a run,
/// `dispatched == processed + discarded`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct PoolStats {
    /// Packets queued to a worker.
    pub dispatched: u64,
    /// Packets not queued because a queue was full.
    pub dropped: u64,
    /// Packets left unprocessed at the shutdown deadline.
    pub discarded: u64,
    /// Per-worker statistics.
    pub workers: Vec<WorkerStats>,
}

/// Statistics of one pool worker.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct WorkerStats {
    /// Worker index.
    pub id: usize,
    /// Packets waiting in its queue (`dispatched - processed - discarded`).
    pub queued: u64,
    /// Packets queued to this worker.
    pub dispatched: u64,
    /// Packets not queued because its queue was full.
    pub dropped: u64,
    /// Packets left unprocessed at the shutdown deadline.
    pub discarded: u64,
    /// Packets this worker processed.
    pub processed: u64,
    /// Processed packets rejected by the raw filter.
    pub filtered: u64,
    /// Packets whose processing failed.
    pub errors: u64,
    /// Results sent, per result kind.
    pub results: Vec<ResultCount>,
}

/// One metric of the [`CATALOG`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Descriptor {
    /// Stable OpenTelemetry-style name, such as `huginn_net.packets.processed`.
    pub name: &'static str,
    /// One-line description.
    pub description: &'static str,
    /// UCUM-style unit (`{packet}`, `{result}`).
    pub unit: &'static str,
    /// `true` for a counter, `false` for a gauge.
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

/// One value from [`AnalyzerStats::metrics`]. Only std types, so one exporter fits every crate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Metric {
    /// [`Descriptor::name`].
    pub name: &'static str,
    /// [`Descriptor::description`].
    pub description: &'static str,
    /// [`Descriptor::unit`].
    pub unit: &'static str,
    /// [`Descriptor::monotonic`].
    pub monotonic: bool,
    /// Attribute: `tcp`, `http` or `tls`.
    pub protocol: &'static str,
    /// Attribute: worker index, `None` in sequential mode.
    pub worker: Option<usize>,
    /// Attribute: result kind, only for `huginn_net.results`.
    pub result: Option<&'static str>,
    /// Counter or gauge value.
    pub value: u64,
}

impl AnalyzerStats {
    /// Every catalog value: per worker in parallel mode, analyzer totals in sequential mode.
    /// Pool totals are left to the backend.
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
