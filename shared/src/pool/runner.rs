//! One analysis run, inline or in a worker pool.

use super::error::RunError;
use super::processor::{Processor, by_worker, finish, ignore, process_one};
use super::worker::WorkerPool;
use crate::shared::link::Source;
use crate::shared::shutdown::run_capture;
use crate::shared::stats::Counters;
use std::num::NonZeroUsize;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, mpsc};
use std::time::Duration;

/// What does not change between the ways to run an analysis.
pub struct Run<'a, P: Processor> {
    /// Stops the capture once it is `true`.
    pub cancel: Option<&'a AtomicBool>,
    /// How long the capture goes on after that.
    pub drain_delay: Duration,
    /// Where the results go.
    pub results: &'a mpsc::Sender<P::Output>,
    /// What is counted: one for each of [`Processor::PROTOCOLS`].
    pub counters: &'a [Arc<Counters>],
}

impl<P: Processor> Run<'_, P> {
    /// Reads `source` until it ends or it is cancelled, processing inline (`workers` is `None`) or in
    /// a worker pool. Processors come from `make`.
    ///
    /// # Errors
    ///
    /// [`RunError::WorkerPanic`], or [`RunError::Io`]: `InvalidInput` if the counters do not match the
    /// mode, the thread spawn error, or the error of `source`, returned after the workers finish their
    /// queues.
    pub fn read(
        &self,
        source: &mut impl Source,
        workers: Option<NonZeroUsize>,
        mut make: impl FnMut() -> P,
    ) -> Result<(), RunError> {
        let counters = self.counters;
        let dropped = |packets| {
            for counters in counters {
                counters.add_dropped(packets);
            }
        };
        match workers {
            Some(workers) => {
                let mut pool = WorkerPool::new(workers, make, self.results, counters)?;
                let dispatch = |packet| pool.dispatch(packet);
                let read = run_capture(source, self.cancel, self.drain_delay, dispatch, dropped);
                pool.finish()?;
                Ok(read?)
            }
            None => {
                // There is only one worker.
                let first: Vec<_> = by_worker::<P>(counters, None)?
                    .into_iter()
                    .flatten()
                    .collect();
                let mut processor = make();
                let process = |packet| {
                    if !P::accepts(&packet) {
                        ignore(&first);
                        return true;
                    }
                    process_one(&mut processor, &packet, self.results, &first)
                };
                let read = run_capture(source, self.cancel, self.drain_delay, process, dropped);
                finish(&mut processor, &first);
                Ok(read?)
            }
        }
    }
}
