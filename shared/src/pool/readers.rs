//! Parallel mode when each worker reads its own packets.

use super::error::{RunError, ended};
use super::processor::{Processor, by_worker, finish, ignore, process_one};
use super::runner::Run;
use crate::shared::link::{Next, Source};
use crate::shared::shutdown::run_capture;
use crate::shared::stats::WorkerCounters;
use std::io;
use std::num::NonZeroUsize;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, mpsc};
use std::thread::{self, ScopedJoinHandle};
use std::time::Duration;

impl<P: Processor> Run<'_, P> {
    /// Reads each of `sources` in its own worker, which processes its packets. Processors come from
    /// `make`.
    ///
    /// Every packet of a connection must be in the same source. The sources are closed when every
    /// worker has ended.
    ///
    /// # Errors
    ///
    /// [`RunError::WorkerPanic`], or [`RunError::Io`]: `InvalidInput` if the counters do not match
    /// `sources`, the thread spawn error, or the error of a source. Any of them stops the other workers.
    pub fn read_each(
        &self,
        mut sources: Vec<impl Source + Send>,
        mut make: impl FnMut() -> P,
    ) -> Result<(), RunError> {
        let Some(workers) = NonZeroUsize::new(sources.len()) else {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "there are no sources").into());
        };
        let counters = by_worker::<P>(self.counters, Some(workers))?;
        let (cancel, drain_delay) = (self.cancel, self.drain_delay);
        let stop = AtomicBool::new(false);
        thread::scope(|scope| {
            let mut handles = Vec::with_capacity(sources.len());
            let mut started = Ok(());
            let workers = sources.iter_mut().zip(counters);
            for (id, (source, counters)) in workers.enumerate() {
                let worker = Worker {
                    processor: make(),
                    results: self.results.clone(),
                    counters,
                    stop: StopOthers(&stop),
                };
                let spawned = thread::Builder::new()
                    .name(format!("{}-worker-{id}", P::NAME))
                    .spawn_scoped(scope, move || worker.run(source, cancel, drain_delay));
                match spawned {
                    Ok(handle) => handles.push(handle),
                    Err(e) => {
                        stop.store(true, Ordering::Relaxed);
                        started = Err(e);
                        break;
                    }
                }
            }
            // Also after an error: the panic of a worker that is not joined would go on here.
            ended(handles.into_iter().map(ScopedJoinHandle::join))?;
            Ok(started?)
        })
    }
}

struct Worker<'a, P: Processor> {
    processor: P,
    results: mpsc::Sender<P::Output>,
    counters: Vec<Arc<WorkerCounters>>,
    stop: StopOthers<'a>,
}

impl<P: Processor> Worker<'_, P> {
    fn run(
        mut self,
        source: &mut impl Source,
        cancel: Option<&AtomicBool>,
        drain_delay: Duration,
    ) -> io::Result<()> {
        let counters = &self.counters;
        let stop = self.stop.0;
        let process = |packet| {
            if !P::accepts(&packet) {
                ignore(counters);
                return true;
            }
            let delivered = process_one(&mut self.processor, &packet, &self.results, counters);
            if !delivered {
                stop.store(true, Ordering::Relaxed);
            }
            delivered
        };
        let dropped = |packets| {
            for counters in counters {
                counters.read.dropped.add(packets);
            }
        };
        let mut source = Stoppable { source, stop };
        let ended = run_capture(&mut source, cancel, drain_delay, process, dropped);
        if ended.is_err() {
            stop.store(true, Ordering::Relaxed);
        }
        finish(&mut self.processor, counters);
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
