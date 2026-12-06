//! Packet processing shared by sequential and parallel mode.
//!
//! Each protocol crate implements [`Processor`] once: how to process one packet, which result
//! kinds it produces and which worker a packet belongs to. Everything else lives here and is the
//! same for every crate: counting, sending results, the worker pool and the run itself
//! ([`run`]).

use super::shutdown::{Next, ShutdownConfig, run_capture};
use super::stats::{Counters, WorkSide};
use crossbeam_channel::{Receiver, Sender, bounded};
use std::fmt;
use std::io;
use std::marker::PhantomData;
use std::num::NonZeroUsize;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock, mpsc};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};
use tracing::{debug, error};

const DEFAULT_QUEUE_SIZE: NonZeroUsize = match NonZeroUsize::new(1000) {
    Some(size) => size,
    None => NonZeroUsize::MIN,
};

/// Worker-pool settings for parallel mode. Built with [`ParallelConfig::new`], so a config with
/// zero workers or a zero queue cannot exist.
///
/// - `workers`: worker threads. Each one owns its own flow state; packets of one flow always go
///   to the same worker.
/// - `queue_size`: packets each worker can hold; when its queue is full, new packets are
///   dropped. Default: 1000.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParallelConfig {
    workers: NonZeroUsize,
    queue_size: NonZeroUsize,
}

impl ParallelConfig {
    /// `workers` threads with the default queue size (1000). Fails if `workers` is zero.
    pub fn new(workers: usize) -> Result<Self, InvalidConfig> {
        let workers = NonZeroUsize::new(workers).ok_or(InvalidConfig::ZeroWorkers)?;
        Ok(Self { workers, queue_size: DEFAULT_QUEUE_SIZE })
    }

    /// The same config with `queue_size` packets per worker. Fails if `queue_size` is zero.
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
///
/// - `ZeroWorkers`: `workers` was zero.
/// - `ZeroQueueSize`: `queue_size` was zero (every packet would be dropped).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum InvalidConfig {
    ZeroWorkers,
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
///
/// - `Filtered`: the raw filter rejected the packet.
/// - `Nothing`: processed, nothing to report.
/// - `Result`: a result, sent to the result channel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome<T> {
    Filtered,
    Nothing,
    Result(T),
}

/// The protocol-specific part of an analyzer. Each protocol crate implements it once; the
/// sequential path and every worker use the same implementation.
pub trait Processor: Send + 'static {
    /// Result sent to the result channel.
    type Output: Send + 'static;
    /// Processing error. Counted and logged at debug level; processing continues.
    type Error: fmt::Display;
    /// Protocol label for statistics and metrics (`tcp`, `http`, `tls`).
    const PROTOCOL: &'static str;
    /// Result kinds, in a fixed order: the `results` counters.
    const RESULT_KINDS: &'static [&'static str];

    /// Processes one packet.
    fn process(&mut self, packet: &[u8]) -> Result<Outcome<Self::Output>, Self::Error>;

    /// Calls `kind` with the index in [`Self::RESULT_KINDS`] of every kind `output` carries
    /// (one result can carry several, such as a SYN and an MTU).
    fn kinds(output: &Self::Output, kind: impl FnMut(usize));

    /// The worker, below `workers`, that must see `packet`. Packets of one flow must always go to
    /// the same worker.
    fn route(packet: &[u8], workers: NonZeroUsize) -> usize;
}

impl Counters {
    /// Counters for `P`, in parallel mode with `parallel` or in sequential mode with `None`.
    pub fn for_processor<P: Processor>(parallel: Option<&ParallelConfig>) -> Arc<Self> {
        Self::new(P::PROTOCOL, P::RESULT_KINDS, parallel.map(|config| config.workers))
    }
}

/// Processes one packet with `processor`, counts what happened on `counters` and sends the
/// result, if there is one. Returns `false` once the result receiver is gone.
pub fn process_one<P: Processor>(
    processor: &mut P,
    packet: &[u8],
    results: &mpsc::Sender<P::Output>,
    counters: &WorkSide,
) -> bool {
    counters.processed.incr();
    match processor.process(packet) {
        Ok(Outcome::Result(output)) => {
            P::kinds(&output, |kind| {
                if let Some(count) = counters.results.get(kind) {
                    count.incr();
                }
            });
            results.send(output).is_ok()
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
/// [`WorkerPool::dispatch`] takes `&mut self`, so only the owner dispatches and the dispatch
/// counters have a single writer. [`WorkerPool::finish`] consumes the pool, so a pool runs once.
/// Dropping a pool without `finish` closes the queues; the workers then process what is left and
/// exit on their own.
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
/// - `deadline`: set by [`WorkerPool::finish`]; past it, workers discard what is left.
/// - `receiver_gone`: set by a worker once the result receiver is gone; nothing more can be
///   reported, so dispatch refuses new packets and capture stops.
#[derive(Debug, Default)]
struct Stop {
    deadline: OnceLock<Instant>,
    receiver_gone: AtomicBool,
}

impl<P: Processor> WorkerPool<P> {
    /// Starts `config.workers()` workers, each with its own processor from `make`. Results go to
    /// `results`. `counters` must come from [`Counters::for_processor`] with the same config.
    ///
    /// # Errors
    ///
    /// `InvalidInput` if `counters` were not built for this config, or the error of a worker
    /// thread that could not be started.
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

    /// Queues `packet` on the worker [`Processor::route`] selects, or counts it as dropped if
    /// that worker's queue is full. Returns `false` once the result receiver is gone: nothing
    /// more can be reported, so the caller should stop capturing.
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

    /// Closes the queues and waits for the workers. They process the packets already queued, for
    /// at most `timeout`; packets still queued at the deadline are counted as discarded. With a
    /// zero timeout the workers stop after the packet they are processing.
    pub fn finish(self, timeout: Duration) {
        let Self { senders, handles, stop, .. } = self;
        if let Some(at) = Instant::now().checked_add(timeout) {
            let _ = stop.deadline.set(at);
        }
        drop(senders);
        for handle in handles {
            if handle.join().is_err() {
                error!("{} worker panicked", P::PROTOCOL);
            }
        }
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
        // Ends once the queue is closed (the pool finished or was dropped) and empty.
        while let Ok(packet) = self.packets.recv() {
            if self
                .stop
                .deadline
                .get()
                .is_some_and(|at| Instant::now() >= *at)
            {
                debug!("{} worker {} stopping at the shutdown deadline", P::PROTOCOL, self.id);
                counters.discarded.incr();
                self.discard_rest(counters);
                return;
            }
            if !process_one(&mut self.processor, &packet, &self.results, counters) {
                debug!("{} worker {}: result receiver gone", P::PROTOCOL, self.id);
                self.stop.receiver_gone.store(true, Ordering::Relaxed);
                self.discard_rest(counters);
                return;
            }
        }
    }

    /// Counts every packet still queued, and every packet queued until the pool closes the
    /// queue, as discarded.
    fn discard_rest(&self, counters: &WorkSide) {
        for _ in self.packets.iter() {
            counters.discarded.incr();
        }
    }
}

/// Runs one analysis: reads packets from `source` until it ends or until `drain_delay` after
/// `cancel` is set, processes them in sequential mode (`parallel` is `None`) or in a worker
/// pool, and returns once every accepted packet is processed or the shutdown timeout has cut the
/// rest. Processors come from `make` (one per worker in parallel mode).
///
/// # Errors
///
/// `InvalidInput` if `counters` do not match the mode, or the error of a worker thread that
/// could not be started.
pub fn run<P: Processor, E: fmt::Display>(
    source: impl FnMut() -> Next<E>,
    cancel: Option<&AtomicBool>,
    shutdown: &ShutdownConfig,
    parallel: Option<&ParallelConfig>,
    mut make: impl FnMut() -> P,
    results: &mpsc::Sender<P::Output>,
    counters: &Arc<Counters>,
) -> io::Result<()> {
    match parallel {
        Some(config) => {
            let mut pool = WorkerPool::new(config, make, results, counters)?;
            run_capture(source, cancel, shutdown.drain_delay, |packet| pool.dispatch(packet));
            pool.finish(shutdown.shutdown_timeout);
        }
        None => {
            let counters = match counters.worker(0) {
                Some(block) if !counters.is_parallel() => &block.work,
                _ => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "the counters were built for parallel mode",
                    ));
                }
            };
            let mut processor = make();
            run_capture(source, cancel, shutdown.drain_delay, |packet| {
                process_one(&mut processor, &packet, results, counters)
            });
        }
    }
    Ok(())
}
