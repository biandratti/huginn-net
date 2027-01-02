//! The worker pool and its threads, when one thread reads the packets for all of them.

use super::error::{RunError, ended};
use super::processor::{Processor, by_worker, finish, ignore, process_one};
use crate::shared::link::Frame;
use crate::shared::stats::{Counters, WorkerCounters};
use crossbeam_channel::{Receiver, Sender, bounded};
use std::io;
use std::marker::PhantomData;
use std::num::NonZeroUsize;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, mpsc};
use std::thread::{self, JoinHandle};
use tracing::debug;

/// Packets that can wait for a worker.
const QUEUE_SIZE: usize = 1000;

/// Worker pool for one parallel run.
///
/// `dispatch` takes `&mut self` so the read counters have a single writer. Dropping the pool
/// without [`WorkerPool::finish`] closes the queues; workers drain them and exit.
pub struct WorkerPool<P: Processor> {
    /// The queue of each worker.
    queues: Vec<Sender<Frame>>,
    handles: Vec<JoinHandle<()>>,
    /// One for each protocol.
    counters: Vec<Arc<Counters>>,
    /// A worker ended before its queue was closed.
    stopped: Arc<AtomicBool>,
    workers: NonZeroUsize,
    processor: PhantomData<fn() -> P>,
}

impl<P: Processor> WorkerPool<P> {
    /// Starts `workers`, each with a processor from `make`. `counters` are one for each
    /// of [`Processor::PROTOCOLS`], built for the same number.
    ///
    /// # Errors
    ///
    /// `InvalidInput` if `counters` are not for these protocols and `workers`, or the thread spawn error.
    pub fn new(
        workers: NonZeroUsize,
        mut make: impl FnMut() -> P,
        results: &mpsc::Sender<P::Output>,
        counters: &[Arc<Counters>],
    ) -> io::Result<Self> {
        let by_worker = by_worker::<P>(counters, Some(workers))?;
        let stopped = Arc::new(AtomicBool::new(false));
        let mut queues = Vec::with_capacity(workers.get());
        let mut handles = Vec::with_capacity(workers.get());
        for (id, counters) in by_worker.into_iter().enumerate() {
            let (sender, receiver) = bounded(QUEUE_SIZE);
            let worker = Worker {
                processor: make(),
                packets: receiver,
                results: results.clone(),
                counters,
                stopped: Stopped(Arc::clone(&stopped)),
            };
            let handle = thread::Builder::new()
                .name(format!("{}-worker-{id}", P::NAME))
                .spawn(move || worker.run())?;
            queues.push(sender);
            handles.push(handle);
        }
        Ok(Self {
            queues,
            handles,
            counters: counters.to_vec(),
            stopped,
            workers,
            processor: PhantomData,
        })
    }

    /// Queues `packet` on its worker, and waits while the queue is full: no packet is lost. A packet
    /// without a route is only counted, as ignored. Returns `false` once a worker has stopped: the
    /// result receiver is gone, or it panicked.
    pub fn dispatch(&mut self, packet: Frame) -> bool {
        match P::route(&packet) {
            Some(route) => self.queues[route % self.workers].send(packet).is_ok(),
            None => {
                ignore(self.counters.iter().map(|counters| counters.first()));
                !self.stopped.load(Ordering::Relaxed)
            }
        }
    }

    /// Closes the queues and waits until the workers have processed what is in them.
    ///
    /// # Errors
    ///
    /// [`RunError::WorkerPanic`]. What was left in its queue is not processed.
    pub fn finish(self) -> Result<(), RunError> {
        drop(self.queues);
        // The workers do not read: the only way to fail is a panic.
        let workers = self.handles.into_iter().map(JoinHandle::join);
        ended(workers.map(|worker| worker.map(Ok)))
    }
}

struct Worker<P: Processor> {
    processor: P,
    packets: Receiver<Frame>,
    results: mpsc::Sender<P::Output>,
    counters: Vec<Arc<WorkerCounters>>,
    stopped: Stopped,
}

impl<P: Processor> Worker<P> {
    fn run(mut self) {
        // Ends when the queue is closed and empty.
        while let Ok(packet) = self.packets.recv() {
            if !process_one(&mut self.processor, &packet, &self.results, &self.counters) {
                debug!("{} worker: result receiver gone", P::NAME);
                break;
            }
        }
        finish(&mut self.processor, &self.counters);
        drop(self.stopped);
    }
}

/// Tells that the worker has ended, also if it panics.
struct Stopped(Arc<AtomicBool>);

impl Drop for Stopped {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Relaxed);
    }
}
