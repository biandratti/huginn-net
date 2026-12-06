//! Analyzer lifecycle. The lifecycle itself lives in [`crate::shared::shutdown`]; what is left
//! here is the stop state of the current worker pool.

use crossbeam_channel::Receiver;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

pub use crate::shared::shutdown::{CAPTURE_POLL_INTERVAL, Next, ShutdownConfig, run_capture};

/// Stop state shared by a worker pool and its workers.
#[doc(hidden)]
#[derive(Debug, Default)]
pub struct StopSignal {
    stopping: AtomicBool,
    deadline: OnceLock<Instant>,
}

impl StopSignal {
    /// Asks the workers to stop once their queue is empty, or at `now + timeout` if a timeout
    /// is given. The first deadline set wins.
    pub fn stop(&self, timeout: Option<Duration>) {
        if let Some(deadline) = timeout.and_then(|t| Instant::now().checked_add(t)) {
            let _ = self.deadline.set(deadline);
        }
        // Release: a worker that sees `stopping` also sees the deadline.
        self.stopping.store(true, Ordering::Release);
    }

    /// Whether stop was requested.
    pub fn is_stopping(&self) -> bool {
        self.stopping.load(Ordering::Acquire)
    }

    /// Whether the stop deadline has passed.
    pub fn past_deadline(&self) -> bool {
        self.deadline
            .get()
            .is_some_and(|deadline| Instant::now() >= *deadline)
    }
}

/// Processes what is left in `rx` after stop was requested, until the queue is empty or the
/// deadline passes. Stops early if `process` returns `false`. Returns the number of packets
/// left unprocessed.
#[doc(hidden)]
pub fn drain_queue<T>(
    rx: &Receiver<T>,
    stop: &StopSignal,
    mut process: impl FnMut(T) -> bool,
) -> u64 {
    loop {
        if stop.past_deadline() {
            break;
        }
        match rx.try_recv() {
            Ok(item) => {
                if !process(item) {
                    break;
                }
            }
            Err(_) => return 0,
        }
    }
    let mut discarded = 0u64;
    while rx.try_recv().is_ok() {
        discarded = discarded.saturating_add(1);
    }
    discarded
}
