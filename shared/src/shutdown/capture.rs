//! The capture loop: reads packets until the end of input or the cancel signal.

use crate::shared::link::{Frame, Next, Source};
use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, SystemTime};
use tracing::{debug, error};

/// Live capture read timeout, so the cancel signal is checked when idle.
pub const CAPTURE_POLL_INTERVAL: Duration = Duration::from_millis(100);

/// How often the packets that the system dropped are counted.
const DROPS_INTERVAL: Duration = Duration::from_secs(1);

/// Passes packets from `source` to `handle` until end of input, `handle` returns `false`, or
/// `drain_delay` after `cancel`.
///
/// `dropped` gets the packets lost since its last call, as [`Source::dropped`]: each second, and at
/// the end.
///
/// # Errors
///
/// The error of `source`.
pub fn run_capture(
    source: &mut impl Source,
    cancel: Option<&AtomicBool>,
    drain_delay: Duration,
    handle: impl FnMut(Frame) -> bool,
    mut dropped: impl FnMut(Option<u64>),
) -> io::Result<()> {
    let read = read(source, cancel, drain_delay, handle, &mut dropped);
    dropped(source.dropped());
    read
}

fn read(
    source: &mut impl Source,
    cancel: Option<&AtomicBool>,
    drain_delay: Duration,
    mut handle: impl FnMut(Frame) -> bool,
    dropped: &mut impl FnMut(Option<u64>),
) -> io::Result<()> {
    // Set on cancel. Inner `None`: the delay overflowed, capture runs until end of input.
    let mut stop_at: Option<Option<Instant>> = None;
    // The time of the packets, which is already known.
    let mut counted_at = SystemTime::UNIX_EPOCH;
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
        match source.next_frame()? {
            Next::Packet(packet) => {
                let received = packet.received;
                if !handle(packet) {
                    error!("Receiver dropped, stopping packet processing");
                    return Ok(());
                }
                // Also if the clock went back.
                let age = received.duration_since(counted_at);
                if !matches!(age, Ok(age) if age < DROPS_INTERVAL) {
                    counted_at = received;
                    dropped(source.dropped());
                }
            }
            Next::Idle => dropped(source.dropped()),
            Next::End => return Ok(()),
        }
    }
}
