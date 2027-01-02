//! Live counters, written while packets are processed, and the handle that reads them.

use super::snapshot::{AnalyzerStats, ResultCount, WorkerStats};
use std::io;
use std::num::NonZeroUsize;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

/// The most kinds of results a protocol can have.
pub const MAX_RESULT_KINDS: usize = 8;

/// How many results there are of each kind, in the order of its [`ResultKinds`].
pub type KindCounts = [u64; MAX_RESULT_KINDS];

/// One kind of result: its name in the metrics, and how many of them a `T` has.
pub type ResultKind<T> = (&'static str, fn(&T) -> u64);

/// The kinds of results that a protocol counts in its metrics.
#[derive(Debug)]
pub struct ResultKinds<T: 'static>(&'static [ResultKind<T>]);

impl<T> ResultKinds<T> {
    /// Checks that each kind has a counter. In a `const`, as it is always used, the check is done
    /// when compiling.
    ///
    /// # Panics
    /// If there are more kinds than counters ([`MAX_RESULT_KINDS`]).
    pub const fn new(kinds: &'static [ResultKind<T>]) -> Self {
        assert!(kinds.len() <= MAX_RESULT_KINDS, "too many kinds of results");
        Self(kinds)
    }

    /// Their names.
    pub fn names(&self) -> impl Iterator<Item = &'static str> + use<T> {
        self.0.iter().map(|(name, _)| *name)
    }

    /// How many results of each kind `output` has.
    #[inline]
    pub fn count(&self, output: &T) -> KindCounts {
        let mut counts = KindCounts::default();
        for (count, (_, count_in)) in counts.iter_mut().zip(self.0) {
            *count = count_in(output);
        }
        counts
    }
}

/// A metric of the connections that not every protocol counts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FlowMetric {
    /// [`FlowCounts::repeated`]
    Repeated,
    /// [`FlowCounts::incomplete`]
    Incomplete,
    /// [`FlowCounts::undecrypted`]
    Undecrypted,
}

/// A protocol, as the metrics see it. `T` is what is sent to the result channel.
#[derive(Debug)]
pub struct Protocol<T: 'static> {
    /// `tcp`, `http` or `tls`.
    pub name: &'static str,
    /// The kinds of results that it can have.
    pub result_kinds: ResultKinds<T>,
    /// The metrics of its connections that it counts. The others are not reported.
    pub flow_metrics: &'static [FlowMetric],
}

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

/// The packets that the system lost, if it says how many.
#[derive(Debug, Default)]
pub struct DropCounter {
    count: Counter,
    is_unknown: AtomicBool,
}

impl DropCounter {
    /// Adds the packets lost. After a `None`, the total is not known. Single writer only.
    pub fn add(&self, dropped: Option<u64>) {
        match dropped {
            Some(dropped) => self.count.add(dropped),
            None => self.is_unknown.store(true, Ordering::Relaxed),
        }
    }

    /// Current value.
    pub fn get(&self) -> Option<u64> {
        (!self.is_unknown.load(Ordering::Relaxed)).then(|| self.count.get())
    }
}

/// Per-worker counters written by the thread that reads the packets. In live capture on Linux it is
/// the worker. Otherwise it is the capture thread, which only uses those of the first worker.
/// Cache-line aligned to avoid false sharing.
#[derive(Debug, Default)]
#[repr(align(128))]
pub struct ReadSide {
    /// Packets read but not processed.
    pub ignored: Counter,
    /// Packets whose fragments could not be joined. Reported as processed, with an error.
    pub not_joined: Counter,
    /// Packets that the system lost.
    pub dropped: DropCounter,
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
    /// Copies of a SYN or SYN+ACK.
    pub repeated: Counter,
    /// Connections evicted with results pending.
    pub evicted: Counter,
    /// Messages half read when their connection ended.
    pub incomplete: Counter,
    /// TLS connections without secrets.
    pub undecrypted: Counter,
    /// Results sent of each kind.
    pub results: [Counter; MAX_RESULT_KINDS],
}

/// What following the connections adds to the metrics.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FlowCounts {
    /// Copies of a SYN or SYN+ACK.
    pub repeated: u64,
    /// Connections evicted with results pending.
    pub evicted: u64,
    /// Messages half read when their connection ended.
    pub incomplete: u64,
    /// TLS connections whose secrets are not in the key log.
    pub undecrypted: u64,
}

impl WorkSide {
    /// Adds `counts`.
    pub fn add_flows(&self, counts: FlowCounts) {
        let FlowCounts { repeated, evicted, incomplete, undecrypted } = counts;
        self.repeated.add(repeated);
        self.evicted.add(evicted);
        self.incomplete.add(incomplete);
        self.undecrypted.add(undecrypted);
    }

    /// Adds the results that were sent.
    #[inline]
    pub fn add_results(&self, counts: &KindCounts) {
        for (counter, &count) in self.results.iter().zip(counts) {
            if count > 0 {
                counter.add(count);
            }
        }
    }
}

/// Counters of one worker (or of the whole analyzer in sequential mode).
#[derive(Debug, Default)]
pub struct WorkerCounters {
    /// Written by the thread that reads the packets.
    pub read: ReadSide,
    /// Written by the worker.
    pub work: WorkSide,
}

/// All counters of one analyzer: one [`WorkerCounters`] per worker, or one in sequential mode.
#[derive(Debug)]
pub struct Counters {
    protocol: &'static str,
    result_kinds: Vec<&'static str>,
    flow_metrics: &'static [FlowMetric],
    parallel: bool,
    /// There is always one.
    first: Arc<WorkerCounters>,
    others: Vec<Arc<WorkerCounters>>,
}

impl Counters {
    /// Counters for `protocol`. `workers` is `None` in sequential mode.
    pub fn new<T>(protocol: &Protocol<T>, workers: Option<NonZeroUsize>) -> Arc<Self> {
        let others = workers.map_or(1..1, |workers| 1..workers.get());
        Arc::new(Self {
            protocol: protocol.name,
            result_kinds: protocol.result_kinds.names().collect(),
            flow_metrics: protocol.flow_metrics,
            parallel: workers.is_some(),
            first: Arc::default(),
            others: others.map(|_| Arc::default()).collect(),
        })
    }

    /// Protocol label (`tcp`, `http`, `tls`).
    pub fn protocol(&self) -> &'static str {
        self.protocol
    }

    /// Checks that these counters are for this number of workers, or for sequential mode.
    ///
    /// # Errors
    ///
    /// `InvalidInput`.
    pub(crate) fn check(&self, workers: Option<NonZeroUsize>) -> io::Result<()> {
        let error = match workers {
            Some(workers) if !self.parallel || self.workers().count() != workers.get() => {
                format!("the counters were not built for {workers} workers")
            }
            None if self.parallel => "the counters were built for parallel mode".to_string(),
            Some(_) | None => return Ok(()),
        };
        Err(io::Error::new(io::ErrorKind::InvalidInput, error))
    }

    /// Adds the packets that the system lost, when one thread reads for every worker. Not known for
    /// one is not known for any.
    pub fn add_dropped(&self, packets: Option<u64>) {
        match packets {
            Some(_) => self.first.read.dropped.add(packets),
            None => self
                .workers()
                .for_each(|worker| worker.read.dropped.add(None)),
        }
    }

    /// The counters of the first worker, the only ones in sequential mode.
    pub fn first(&self) -> &Arc<WorkerCounters> {
        &self.first
    }

    /// The counters of each worker, in order.
    pub fn workers(&self) -> impl Iterator<Item = &Arc<WorkerCounters>> {
        std::iter::once(&self.first).chain(&self.others)
    }

    /// Reads every counter.
    pub fn snapshot(&self) -> AnalyzerStats {
        let workers: Vec<WorkerStats> = self
            .workers()
            .enumerate()
            .map(|(id, counters)| self.read_worker(id, counters))
            .collect();
        let total = |count: fn(&WorkerStats) -> u64| {
            workers
                .iter()
                .fold(0u64, |total, w| total.saturating_add(count(w)))
        };
        let total_if_known = |count: fn(&WorkerStats) -> Option<u64>| {
            workers
                .iter()
                .try_fold(0u64, |total, w| Some(total.saturating_add(count(w)?)))
        };
        let ignored = self
            .workers()
            .fold(0u64, |total, w| total.saturating_add(w.read.ignored.get()));
        let processed = total(|w| w.processed);
        let filtered = total(|w| w.filtered);
        let errors = total(|w| w.errors);
        let repeated = total_if_known(|w| w.repeated);
        let evicted = total(|w| w.evicted);
        let incomplete = total_if_known(|w| w.incomplete);
        let undecrypted = total_if_known(|w| w.undecrypted);
        let dropped = total_if_known(|w| w.dropped);
        let mut result_counts = KindCounts::default();
        for worker in &workers {
            for (total, result) in result_counts.iter_mut().zip(&worker.results) {
                *total = total.saturating_add(result.count);
            }
        }
        let results = name_results(&self.result_kinds, result_counts);
        AnalyzerStats {
            protocol: self.protocol,
            packets: processed.saturating_add(ignored),
            dropped,
            ignored,
            processed,
            filtered,
            errors,
            repeated,
            evicted,
            incomplete,
            undecrypted,
            results,
            workers: if self.parallel { workers } else { Vec::new() },
        }
    }

    fn read_worker(&self, id: usize, counters: &WorkerCounters) -> WorkerStats {
        let flow =
            |metric, counter: &Counter| self.flow_metrics.contains(&metric).then(|| counter.get());
        // They did not reach the worker.
        let not_joined = counters.read.not_joined.get();
        let with_not_joined = |counter: &Counter| counter.get().saturating_add(not_joined);
        WorkerStats {
            id,
            dropped: counters.read.dropped.get(),
            processed: with_not_joined(&counters.work.processed),
            filtered: counters.work.filtered.get(),
            errors: with_not_joined(&counters.work.errors),
            repeated: flow(FlowMetric::Repeated, &counters.work.repeated),
            evicted: counters.work.evicted.get(),
            incomplete: flow(FlowMetric::Incomplete, &counters.work.incomplete),
            undecrypted: flow(FlowMetric::Undecrypted, &counters.work.undecrypted),
            results: name_results(
                &self.result_kinds,
                counters.work.results.each_ref().map(Counter::get),
            ),
        }
    }
}

fn name_results(kinds: &[&'static str], counts: KindCounts) -> Vec<ResultCount> {
    kinds
        .iter()
        .zip(counts)
        .map(|(kind, count)| ResultCount { kind, count })
        .collect()
}

/// Read access to an analyzer's metrics, from any thread. Cheap to clone.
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
