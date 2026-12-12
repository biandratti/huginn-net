//! Packet processing for sequential and parallel mode.
//!
//! Each protocol crate implements [`Processor`]; counting, the worker pool and [`run`] are shared.

use super::shutdown::{Next, ShutdownConfig, run_capture};
use super::stats::{Counters, MAX_RESULT_KINDS, WorkSide};
use crossbeam_channel::{Receiver, Sender, bounded};
use std::fmt;
use std::io;
use std::marker::PhantomData;
use std::num::NonZeroUsize;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock, mpsc};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};
use tracing::debug;

const DEFAULT_QUEUE_SIZE: NonZeroUsize = match NonZeroUsize::new(1000) {
    Some(size) => size,
    None => NonZeroUsize::MIN,
};

/// Worker-pool settings for parallel mode.
///
/// - `workers`: worker threads. Packets of one flow always go to the same worker.
/// - `queue_size`: packets per worker queue; packets are dropped when it is full. Default: 1000.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParallelConfig {
    workers: NonZeroUsize,
    queue_size: NonZeroUsize,
}

impl ParallelConfig {
    /// Creates a config with `workers` threads and the default queue size. Fails if zero.
    pub fn new(workers: usize) -> Result<Self, InvalidConfig> {
        let workers = NonZeroUsize::new(workers).ok_or(InvalidConfig::ZeroWorkers)?;
        Ok(Self { workers, queue_size: DEFAULT_QUEUE_SIZE })
    }

    /// Sets the per-worker queue size. Fails if zero.
    pub fn with_queue_size(self, queue_size: usize) -> Result<Self, InvalidConfig> {
        let queue_size = NonZeroUsize::new(queue_size).ok_or(InvalidConfig::ZeroQueueSize)?;
        Ok(Self { queue_size, ..self })
    }

    /// Number of worker threads.
    pub fn workers(&self) -> usize {
        self.workers.get()
    }

    /// Packets each worker can hold.
    pub fn queue_size(&self) -> usize {
        self.queue_size.get()
    }
}

/// Why a [`ParallelConfig`] could not be built.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum InvalidConfig {
    /// `workers` was zero.
    ZeroWorkers,
    /// `queue_size` was zero.
    ZeroQueueSize,
}

impl fmt::Display for InvalidConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ZeroWorkers => write!(f, "parallel mode needs at least one worker"),
            Self::ZeroQueueSize => write!(f, "the worker queue size must be at least 1"),
        }
    }
}

impl std::error::Error for InvalidConfig {}

/// What processing one packet produced.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome<T> {
    /// The raw filter rejected the packet.
    Filtered,
    /// Processed, nothing to report.
    Nothing,
    /// A result to send.
    Result(T),
}

/// Protocol-specific packet processing, used in sequential mode and by every worker.
pub trait Processor: Send + 'static {
    /// Result sent to the result channel.
    type Output: Send + 'static;
    /// Processing error. Counted and logged; processing continues.
    type Error: fmt::Display;
    /// Protocol label (`tcp`, `http`, `tls`).
    const PROTOCOL: &'static str;
    /// Result kind names, indexed like the `results` counters.
    const RESULT_KINDS: &'static [&'static str];

    /// Processes one packet.
    fn process(&mut self, packet: &[u8]) -> Result<Outcome<Self::Output>, Self::Error>;

    /// Calls `kind` with the [`Self::RESULT_KINDS`] index of each kind in `output`.
    fn kinds(output: &Self::Output, kind: impl FnMut(usize));

    /// Worker for `packet`, taken modulo `workers`. Must be the same for every packet of a flow.
    fn route(packet: &[u8], workers: NonZeroUsize) -> usize;
}

impl Counters {
    /// Counters for `P`; `parallel` is `None` in sequential mode.
    pub fn for_processor<P: Processor>(parallel: Option<&ParallelConfig>) -> Arc<Self> {
        Self::new(P::PROTOCOL, P::RESULT_KINDS, parallel.map(|config| config.workers))
    }
}

/// Processes one packet, updates `counters` and sends the result. Returns `false` once the
/// result receiver is gone.
pub fn process_one<P: Processor>(
    processor: &mut P,
    packet: &[u8],
    results: &mpsc::Sender<P::Output>,
    counters: &WorkSide,
) -> bool {
    counters.processed.incr();
    match processor.process(packet) {
        Ok(Outcome::Result(output)) => {
            // Counted once sent: `send` takes the output.
            let mut kinds = [0u64; MAX_RESULT_KINDS];
            P::kinds(&output, |kind| {
                if let Some(n) = kinds.get_mut(kind) {
                    *n = n.saturating_add(1);
                }
            });
            if results.send(output).is_err() {
                return false;
            }
            for (count, n) in counters.results.iter().zip(kinds) {
                if n > 0 {
                    count.add(n);
                }
            }
            true
        }
        Ok(Outcome::Nothing) => true,
        Ok(Outcome::Filtered) => {
            counters.filtered.incr();
            true
        }
        Err(e) => {
            counters.errors.incr();
            debug!("{} packet not processed: {e}", P::PROTOCOL);
            true
        }
    }
}

/// Worker pool for one parallel run.
///
/// `dispatch` takes `&mut self` so the dispatch counters have a single writer. Dropping the pool
/// without [`WorkerPool::finish`] closes the queues; workers drain them and exit.
pub struct WorkerPool<P: Processor> {
    senders: Vec<Sender<Vec<u8>>>,
    handles: Vec<JoinHandle<()>>,
    counters: Arc<Counters>,
    stop: Arc<Stop>,
    workers: NonZeroUsize,
    processor: PhantomData<fn() -> P>,
}

/// Stop state shared by a pool and its workers.
///
/// - `deadline`: set by [`WorkerPool::finish`]; past it, workers discard the rest.
/// - `receiver_gone`: the result receiver is gone; dispatch refuses packets.
#[derive(Debug, Default)]
struct Stop {
    deadline: OnceLock<Instant>,
    receiver_gone: AtomicBool,
}

impl<P: Processor> WorkerPool<P> {
    /// Starts the workers, each with a processor from `make`. `counters` must come from
    /// [`Counters::for_processor`] with the same config.
    ///
    /// # Errors
    ///
    /// `InvalidInput` if `counters` do not match `config`, or the thread spawn error.
    pub fn new(
        config: &ParallelConfig,
        mut make: impl FnMut() -> P,
        results: &mpsc::Sender<P::Output>,
        counters: &Arc<Counters>,
    ) -> io::Result<Self> {
        if !counters.is_parallel() || counters.worker_count() != config.workers() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "the counters were not built for this parallel config",
            ));
        }
        let stop = Arc::new(Stop::default());
        let mut senders = Vec::with_capacity(config.workers());
        let mut handles = Vec::with_capacity(config.workers());
        for id in 0..config.workers() {
            let (sender, receiver) = bounded(config.queue_size());
            let worker = Worker {
                id,
                processor: make(),
                packets: receiver,
                results: results.clone(),
                counters: Arc::clone(counters),
                stop: Arc::clone(&stop),
            };
            let handle = thread::Builder::new()
                .name(format!("{}-worker-{id}", P::PROTOCOL))
                .spawn(move || worker.run())?;
            senders.push(sender);
            handles.push(handle);
        }
        Ok(Self {
            senders,
            handles,
            counters: Arc::clone(counters),
            stop,
            workers: config.workers,
            processor: PhantomData,
        })
    }

    /// Queues `packet` on its worker, or counts it as dropped if the queue is full. Returns
    /// `false` once the result receiver is gone.
    pub fn dispatch(&mut self, packet: Vec<u8>) -> bool {
        let id = P::route(&packet, self.workers)
            .checked_rem(self.workers.get())
            .unwrap_or(0);
        let (Some(sender), Some(counters)) = (self.senders.get(id), self.counters.worker(id))
        else {
            return true;
        };
        let receiver_gone = self.stop.receiver_gone.load(Ordering::Relaxed);
        if !receiver_gone && sender.try_send(packet).is_ok() {
            counters.dispatch.dispatched.incr();
        } else {
            counters.dispatch.dropped.incr();
        }
        !receiver_gone
    }

    /// Closes the queues and joins the workers. Packets still queued after `timeout` are
    /// discarded; a zero timeout stops after the current packet.
    ///
    /// # Errors
    ///
    /// If a worker panicked. The packets left in its queue are counted as discarded.
    pub fn finish(self, timeout: Duration) -> io::Result<()> {
        let Self { senders, handles, stop, .. } = self;
        if let Some(at) = Instant::now().checked_add(timeout) {
            let _ = stop.deadline.set(at);
        }
        drop(senders);
        let panicked = handles
            .into_iter()
            .map(JoinHandle::join)
            .filter(Result::is_err)
            .count();
        if panicked > 0 {
            return Err(io::Error::other(format!("{panicked} {} worker(s) panicked", P::PROTOCOL)));
        }
        Ok(())
    }
}

struct Worker<P: Processor> {
    id: usize,
    processor: P,
    packets: Receiver<Vec<u8>>,
    results: mpsc::Sender<P::Output>,
    counters: Arc<Counters>,
    stop: Arc<Stop>,
}

impl<P: Processor> Worker<P> {
    fn run(mut self) {
        let Some(counters) = self.counters.worker(self.id) else {
            return;
        };
        let counters = &counters.work;
        let _on_panic = DiscardOnPanic { packets: &self.packets, counters };
        // Ends when the queue is closed and empty.
        while let Ok(packet) = self.packets.recv() {
            if self
                .stop
                .deadline
                .get()
                .is_some_and(|at| Instant::now() >= *at)
            {
                debug!("{} worker {} stopping at the shutdown deadline", P::PROTOCOL, self.id);
                counters.discarded.incr();
                discard_rest(&self.packets, counters);
                return;
            }
            if !process_one(&mut self.processor, &packet, &self.results, counters) {
                debug!("{} worker {}: result receiver gone", P::PROTOCOL, self.id);
                self.stop.receiver_gone.store(true, Ordering::Relaxed);
                discard_rest(&self.packets, counters);
                return;
            }
        }
    }
}

/// Counts the remaining packets as discarded until the queue closes.
fn discard_rest(packets: &Receiver<Vec<u8>>, counters: &WorkSide) {
    for _ in packets.iter() {
        counters.discarded.incr();
    }
}

/// If the processor panics, keeps the worker's packets accounted for: the rest of its queue,
/// and what is dispatched to it until the pool finishes, is counted as discarded.
struct DiscardOnPanic<'a> {
    packets: &'a Receiver<Vec<u8>>,
    counters: &'a WorkSide,
}

impl Drop for DiscardOnPanic<'_> {
    fn drop(&mut self) {
        if thread::panicking() {
            discard_rest(self.packets, self.counters);
        }
    }
}

/// Runs one analysis: reads `source` until it ends or `drain_delay` after `cancel`, processing
/// inline (`parallel` is `None`) or in a worker pool. Processors come from `make`.
///
/// # Errors
///
/// `InvalidInput` if `counters` do not match the mode, the thread spawn error, a worker panic,
/// or the error of `Next::Fatal`, returned after the workers finish their queues.
pub fn run<P: Processor, E: fmt::Display + From<io::Error>>(
    source: impl FnMut() -> Next<E>,
    cancel: Option<&AtomicBool>,
    shutdown: &ShutdownConfig,
    parallel: Option<&ParallelConfig>,
    mut make: impl FnMut() -> P,
    results: &mpsc::Sender<P::Output>,
    counters: &Arc<Counters>,
) -> Result<(), E> {
    match parallel {
        Some(config) => {
            let mut pool = WorkerPool::new(config, make, results, counters)?;
            let read =
                run_capture(source, cancel, shutdown.drain_delay, |packet| pool.dispatch(packet));
            pool.finish(shutdown.shutdown_timeout)?;
            read
        }
        None => {
            let counters = match counters.worker(0) {
                Some(block) if !counters.is_parallel() => &block.work,
                _ => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "the counters were built for parallel mode",
                    )
                    .into());
                }
            };
            let mut processor = make();
            run_capture(source, cancel, shutdown.drain_delay, |packet| {
                process_one(&mut processor, &packet, results, counters)
            })
        }
    }
}
