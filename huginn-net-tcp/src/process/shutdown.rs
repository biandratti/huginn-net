//! Analyzer lifecycle: how an analyzer stops, in sequential and in parallel mode.
//!
//! ```text
//!   RUNNING      capture and process packets
//!      |
//!      | cancel signal                               end of input (pcap)
//!      v                                                    |
//!   DRAINING     keep capturing and processing              |
//!      |         for drain_delay                            |
//!      |                                                    |
//!      | drain_delay elapsed, or end of input               |
//!      v                                                    |
//!   FINISHING    capture stopped; workers finish the  <-----+
//!      |         packets already in their queues
//!      |
//!      | queues empty, or shutdown_timeout elapsed
//!      | (packets still queued are discarded)
//!      v
//!   STOPPED      analyze_network / analyze_pcap returns
//! ```
//!
//! - DRAINING is skipped when `drain_delay` is zero.
//! - FINISHING is immediate in sequential mode, which has no queue.
//! - Packets discarded at the `shutdown_timeout` deadline are not processed and are counted in
//!   the pool statistics (`total_discarded`).
//!
//! The same phases apply to every analyzer, so a capture stopped by a cancel signal and a pcap
//! that reached its end both report every packet that was accepted, unless the timeout cuts the
//! work short.

use crossbeam_channel::Receiver;
use std::fmt::Display;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};
use tracing::{debug, error};

/// How often live capture wakes up when no packet arrives, to check the cancel signal.
pub const CAPTURE_POLL_INTERVAL: Duration = Duration::from_millis(100);

/// How an analyzer stops. Set with `with_shutdown` on the analyzer.
///
/// - `drain_delay`: after the cancel signal is set, keep capturing and processing for this long,
///   so connections in progress can complete. Default: zero (stop capturing at once).
/// - `shutdown_timeout`: once capture has stopped (cancel plus `drain_delay`, or end of a pcap),
///   how long parallel workers may keep processing the packets already in their queues. Packets
///   still queued at the deadline are not processed and are counted as `discarded` in the pool
///   statistics. Zero stops at once. Default: 5 seconds. Sequential mode has no queue, so the
///   timeout does not apply to it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShutdownConfig {
    /// Time to keep capturing after the cancel signal.
    pub drain_delay: Duration,
    /// Time for workers to finish the packets already queued once capture has stopped.
    pub shutdown_timeout: Duration,
}

impl Default for ShutdownConfig {
    fn default() -> Self {
        Self { drain_delay: Duration::ZERO, shutdown_timeout: Duration::from_secs(5) }
    }
}

/// What a packet source returned.
#[doc(hidden)]
pub enum Next<E> {
    /// A captured packet.
    Packet(Vec<u8>),
    /// No packet within the poll interval (live capture only).
    Idle,
    /// End of input (end of a pcap file).
    End,
    /// The source failed to read a packet; capture continues.
    Error(E),
}

/// Reads packets from `source` and passes each one to `handle`.
///
/// Stops at end of input, when `handle` returns `false`, or `drain_delay` after `cancel` is
/// set. Read errors are logged and capture continues.
#[doc(hidden)]
pub fn run_capture<E: Display>(
    mut source: impl FnMut() -> Next<E>,
    cancel: Option<&AtomicBool>,
    drain_delay: Duration,
    mut handle: impl FnMut(Vec<u8>) -> bool,
) {
    // `None` while running; once cancelled, the time capture stops (or `None` inside if the
    // delay is too large to represent, which means capture runs until end of input).
    let mut stop_at: Option<Option<Instant>> = None;
    loop {
        if stop_at.is_none() && cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
            debug!("Cancel signal received, capturing for {drain_delay:?} more");
            stop_at = Some(Instant::now().checked_add(drain_delay));
        }
        if let Some(Some(deadline)) = stop_at {
            if Instant::now() >= deadline {
                debug!("Capture stopped");
                return;
            }
        }
        match source() {
            Next::Packet(packet) => {
                if !handle(packet) {
                    error!("Receiver dropped, stopping packet processing");
                    return;
                }
            }
            Next::Idle => {}
            Next::End => return,
            Next::Error(e) => error!("Failed to read packet: {e}"),
        }
    }
}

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
