//! The capture loop: reads packets until the end of input or the cancel signal.

use crate::shared::link::Frame;
use std::fmt::Display;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};
use tracing::{debug, error};

/// Live capture read timeout, so the cancel signal is checked when idle.
pub const CAPTURE_POLL_INTERVAL: Duration = Duration::from_millis(100);

/// What a packet source returned.
pub enum Next<E> {
    /// A captured frame.
    Packet(Frame),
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
    mut handle: impl FnMut(Frame) -> bool,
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
