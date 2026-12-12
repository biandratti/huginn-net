//! How an analyzer stops, in sequential and parallel mode.
//!
//! ```text
//!   RUNNING      capture and process packets
//!      |
//!      | cancel signal                    end of input or read error (pcap)
//!      v                                                    |
//!   DRAINING     keep capturing and processing              |
//!      |         for drain_delay                            |
//!      |                                                    |
//!      | drain_delay elapsed, end of input or read error    |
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
//! - FINISHING is immediate in sequential mode (no queue).
//! - Packets cut at the `shutdown_timeout` deadline are counted as `discarded`.
//! - After a pcap read error, `analyze_pcap` returns that error once STOPPED.

use std::fmt::Display;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};
use tracing::{debug, error};

/// Live capture read timeout, so the cancel signal is checked when idle.
pub const CAPTURE_POLL_INTERVAL: Duration = Duration::from_millis(100);

/// How an analyzer stops. Set with `with_shutdown` on the analyzer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShutdownConfig {
    /// Time to keep capturing after the cancel signal. Default: zero.
    pub drain_delay: Duration,
    /// Time for parallel workers to finish queued packets after capture stops; the rest are
    /// counted as `discarded`. Default: 5 seconds.
    pub shutdown_timeout: Duration,
}

impl Default for ShutdownConfig {
    fn default() -> Self {
        Self { drain_delay: Duration::ZERO, shutdown_timeout: Duration::from_secs(5) }
    }
}

/// What a packet source returned.
pub enum Next<E> {
    /// A captured packet.
    Packet(Vec<u8>),
    /// No packet within the poll interval (live capture only).
    Idle,
    /// End of input.
    End,
    /// Read error; capture continues.
    Error(E),
    /// Read error the source cannot recover from; capture stops.
    Fatal(E),
}

/// Passes packets from `source` to `handle` until end of input, `handle` returns `false`, or
/// `drain_delay` after `cancel`. `Next::Error` is logged and skipped.
///
/// # Errors
///
/// The error of `Next::Fatal`.
pub fn run_capture<E: Display>(
    mut source: impl FnMut() -> Next<E>,
    cancel: Option<&AtomicBool>,
    drain_delay: Duration,
    mut handle: impl FnMut(Vec<u8>) -> bool,
) -> Result<(), E> {
    // Set on cancel. Inner `None`: the delay overflowed, capture runs until end of input.
    let mut stop_at: Option<Option<Instant>> = None;
    loop {
        if stop_at.is_none() && cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
            debug!("Cancel signal received, capturing for {drain_delay:?} more");
            stop_at = Some(Instant::now().checked_add(drain_delay));
        }
        if let Some(Some(deadline)) = stop_at {
            if Instant::now() >= deadline {
                debug!("Capture stopped");
                return Ok(());
            }
        }
        match source() {
            Next::Packet(packet) => {
                if !handle(packet) {
                    error!("Receiver dropped, stopping packet processing");
                    return Ok(());
                }
            }
            Next::Idle => {}
            Next::End => return Ok(()),
            Next::Error(e) => error!("Failed to read packet: {e}"),
            Next::Fatal(e) => return Err(e),
        }
    }
}
