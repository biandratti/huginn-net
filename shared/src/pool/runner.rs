//! One analysis run, inline or in a worker pool.

use super::config::ParallelConfig;
use super::processor::{Processor, finish, process_one};
use super::worker::WorkerPool;
use crate::shared::link::Next;
use crate::shared::shutdown::{ShutdownConfig, run_capture};
use crate::shared::stats::Counters;
use std::fmt;
use std::io;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, mpsc};

/// Runs one analysis: reads `source` until it ends or `drain_delay` after `cancel`, processing
/// inline (`parallel` is `None`) or in a worker pool. Processors come from `make`.
///
/// # Errors
///
/// `InvalidInput` if `counters` do not match the mode, the thread spawn error, a worker panic,
/// or the error of `source`, returned after the workers finish their queues.
pub fn run<P: Processor, E: fmt::Display + From<io::Error>>(
    source: impl FnMut() -> Result<Next, E>,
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
            let work = match counters.worker(0) {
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
            let read = run_capture(source, cancel, shutdown.drain_delay, |packet| {
                if !P::accepts(&packet) {
                    counters.ignored().incr();
                    return true;
                }
                process_one(&mut processor, &packet, results, work)
            });
            finish(&mut processor, work);
            read
        }
    }
}
