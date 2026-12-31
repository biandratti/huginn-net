//! The worker pool and its threads.

use super::config::ParallelConfig;
use super::processor::{Processor, finish, process_one};
use crate::shared::link::Frame;
use crate::shared::stats::{Counters, WorkSide, WorkerCounters};
use crossbeam_channel::{Receiver, Sender, bounded};
use std::io;
use std::marker::PhantomData;
use std::num::NonZeroUsize;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock, mpsc};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};
use tracing::debug;

/// Worker pool for one parallel run.
///
/// `dispatch` takes `&mut self` so the dispatch counters have a single writer. Dropping the pool
/// without [`WorkerPool::finish`] closes the queues; workers drain them and exit.
pub struct WorkerPool<P: Processor> {
    /// One per worker.
    lanes: Vec<Lane>,
    handles: Vec<JoinHandle<()>>,
    counters: Arc<Counters>,
    stop: Arc<Stop>,
    workers: NonZeroUsize,
    processor: PhantomData<fn() -> P>,
}

/// The way to one worker.
struct Lane {
    packets: Sender<Frame>,
    counters: Arc<WorkerCounters>,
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
        if !counters.is_parallel() || counters.workers().count() != config.workers() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "the counters were not built for this parallel config",
            ));
        }
        let stop = Arc::new(Stop::default());
        let mut lanes = Vec::with_capacity(config.workers());
        let mut handles = Vec::with_capacity(config.workers());
        for (id, counters) in counters.workers().enumerate() {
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
            lanes.push(Lane { packets: sender, counters: Arc::clone(counters) });
            handles.push(handle);
        }
        Ok(Self {
            lanes,
            handles,
            counters: Arc::clone(counters),
            stop,
            workers: config.workers,
            processor: PhantomData,
        })
    }

    /// Queues `packet` on its worker, or counts it as dropped if the queue is full. A packet
    /// without a route is only counted, as ignored. Returns `false` once the result receiver is
    /// gone.
    pub fn dispatch(&mut self, packet: Frame) -> bool {
        let receiver_gone = self.stop.receiver_gone.load(Ordering::Relaxed);
        let Some(route) = P::route(&packet) else {
            self.counters.ignored().incr();
            return !receiver_gone;
        };
        let Lane { packets, counters } = &self.lanes[route % self.workers];
        if !receiver_gone && packets.try_send(packet).is_ok() {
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
        self.close(timeout).join()
    }

    /// The first half of [`WorkerPool::finish`]: sets the deadline and closes the queues, without
    /// waiting for the workers.
    #[doc(hidden)]
    pub fn close(self, timeout: Duration) -> ClosedPool<P> {
        let Self { lanes, handles, stop, .. } = self;
        if let Some(at) = Instant::now().checked_add(timeout) {
            let _ = stop.deadline.set(at);
        }
        drop(lanes);
        ClosedPool { handles, processor: PhantomData }
    }
}

/// A pool that takes no more packets and whose workers are stopping.
#[doc(hidden)]
pub struct ClosedPool<P: Processor> {
    handles: Vec<JoinHandle<()>>,
    processor: PhantomData<fn() -> P>,
}

impl<P: Processor> ClosedPool<P> {
    /// Waits for the workers.
    ///
    /// # Errors
    ///
    /// If a worker panicked.
    pub fn join(self) -> io::Result<()> {
        let panicked = self
            .handles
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
    packets: Receiver<Frame>,
    results: mpsc::Sender<P::Output>,
    counters: Arc<WorkerCounters>,
    stop: Arc<Stop>,
}

impl<P: Processor> Worker<P> {
    fn run(mut self) {
        let counters = Arc::clone(&self.counters);
        let counters = &counters.work;
        self.process_queue(counters);
        finish(&mut self.processor, counters);
    }

    fn process_queue(&mut self, counters: &WorkSide) {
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
fn discard_rest(packets: &Receiver<Frame>, counters: &WorkSide) {
    for _ in packets.iter() {
        counters.discarded.incr();
    }
}

/// If the processor panics, keeps the worker's packets accounted for: the rest of its queue,
/// and what is dispatched to it until the pool finishes, is counted as discarded.
struct DiscardOnPanic<'a> {
    packets: &'a Receiver<Frame>,
    counters: &'a WorkSide,
}

impl Drop for DiscardOnPanic<'_> {
    fn drop(&mut self) {
        if thread::panicking() {
            discard_rest(self.packets, self.counters);
        }
    }
}
