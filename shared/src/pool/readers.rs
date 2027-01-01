//! Parallel mode when each worker reads its own packets.

use super::processor::{Processor, finish, process_one};
use super::runner::Run;
use crate::shared::link::{Next, Source};
use crate::shared::shutdown::run_capture;
use crate::shared::stats::WorkerCounters;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, mpsc};
use std::time::Duration;
use std::{io, thread};

impl<P: Processor> Run<'_, P> {
    /// Reads each of `sources` in its own worker, which processes its packets. Processors come from
    /// `make`.
    ///
    /// Every packet of a connection must be in the same source. The sources are closed when every
    /// worker has ended.
    ///
    /// # Errors
    ///
    /// `InvalidInput` if the counters do not match `sources`, the thread spawn error, a worker panic,
    /// or the error of a source. Any of them stops the other workers.
    pub fn read_each(
        &self,
        mut sources: Vec<impl Source + Send>,
        mut make: impl FnMut() -> P,
    ) -> io::Result<()> {
        self.counters.check(sources.len())?;
        let (cancel, drain_delay) = (self.cancel, self.drain_delay);
        let stop = AtomicBool::new(false);
        thread::scope(|scope| {
            let mut handles = Vec::with_capacity(sources.len());
            let workers = sources.iter_mut().zip(self.counters.workers());
            for (id, (source, counters)) in workers.enumerate() {
                let worker = Worker {
                    processor: make(),
                    results: self.results.clone(),
                    counters: Arc::clone(counters),
                    stop: StopOthers(&stop),
                };
                let spawned = thread::Builder::new()
                    .name(format!("{}-worker-{id}", P::PROTOCOL))
                    .spawn_scoped(scope, move || worker.run(source, cancel, drain_delay));
                match spawned {
                    Ok(handle) => handles.push(handle),
                    Err(e) => {
                        stop.store(true, Ordering::Relaxed);
                        return Err(e);
                    }
                }
            }
            let mut panicked = 0usize;
            let mut read = Ok(());
            for handle in handles {
                match handle.join() {
                    Ok(ended) => read = read.and(ended),
                    Err(_) => panicked = panicked.saturating_add(1),
                }
            }
            if panicked > 0 {
                let error = format!("{panicked} {} worker(s) panicked", P::PROTOCOL);
                return Err(io::Error::other(error));
            }
            read
        })
    }
}

struct Worker<'a, P: Processor> {
    processor: P,
    results: mpsc::Sender<P::Output>,
    counters: Arc<WorkerCounters>,
    stop: StopOthers<'a>,
}

impl<P: Processor> Worker<'_, P> {
    fn run(
        mut self,
        source: &mut impl Source,
        cancel: Option<&AtomicBool>,
        drain_delay: Duration,
    ) -> io::Result<()> {
        let WorkerCounters { read, work } = &*self.counters;
        let stop = self.stop.0;
        let process = |packet| {
            if !P::accepts(&packet) {
                read.ignored.incr();
                return true;
            }
            let delivered = process_one(&mut self.processor, &packet, &self.results, work);
            if !delivered {
                stop.store(true, Ordering::Relaxed);
            }
            delivered
        };
        let dropped = |packets| read.dropped.add(packets);
        let mut source = Stoppable { source, stop };
        let ended = run_capture(&mut source, cancel, drain_delay, process, dropped);
        if ended.is_err() {
            stop.store(true, Ordering::Relaxed);
        }
        finish(&mut self.processor, work);
        ended
    }
}

/// A source that ends when another worker says so.
struct Stoppable<'a, S> {
    source: &'a mut S,
    stop: &'a AtomicBool,
}

impl<S: Source> Source for Stoppable<'_, S> {
    fn next_frame(&mut self) -> io::Result<Next> {
        if self.stop.load(Ordering::Relaxed) {
            return Ok(Next::End);
        }
        self.source.next_frame()
    }

    fn dropped(&mut self) -> Option<u64> {
        self.source.dropped()
    }
}

/// Stops every worker if the processor of this one panics.
struct StopOthers<'a>(&'a AtomicBool);

impl Drop for StopOthers<'_> {
    fn drop(&mut self) {
        if thread::panicking() {
            self.0.store(true, Ordering::Relaxed);
        }
    }
}
