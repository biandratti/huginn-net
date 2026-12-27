//! `run_capture` tests.

use crate::lib::shared::link::{Frame, LinkType, Next};
use crate::lib::shared::shutdown::run_capture;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant, SystemTime};

fn frame(byte: u8) -> Frame {
    Frame { link: LinkType::RawIp, received: SystemTime::UNIX_EPOCH, data: Box::new([byte]) }
}

#[test]
fn test_run_capture_stops_at_end_of_input() {
    let mut packets = vec![frame(1), frame(2), frame(3)].into_iter();
    let mut seen = Vec::new();
    let read = run_capture::<String>(
        || Ok(packets.next().map_or(Next::End, Next::Packet)),
        None,
        Duration::ZERO,
        |packet| {
            seen.push(packet);
            true
        },
    );
    assert_eq!(read, Ok(()));
    assert_eq!(seen, vec![frame(1), frame(2), frame(3)]);
}

#[test]
fn test_run_capture_continues_after_idle() {
    let mut steps = vec![Next::Packet(frame(1)), Next::Idle, Next::Packet(frame(2))].into_iter();
    let mut seen = 0usize;
    let read = run_capture::<String>(
        || Ok(steps.next().unwrap_or(Next::End)),
        None,
        Duration::ZERO,
        |_| {
            seen = seen.saturating_add(1);
            true
        },
    );
    assert_eq!(read, Ok(()));
    assert_eq!(seen, 2);
}

#[test]
fn test_run_capture_stops_when_handler_refuses() {
    let mut handled = 0usize;
    let read = run_capture::<String>(
        || Ok(Next::Packet(frame(0))),
        None,
        Duration::ZERO,
        |_| {
            handled = handled.saturating_add(1);
            handled < 3
        },
    );
    assert_eq!(read, Ok(()));
    assert_eq!(handled, 3);
}

/// Cancel stops a capture that only sees `Idle`.
#[test]
fn test_run_capture_sees_cancel_without_traffic() {
    let cancel = Arc::new(AtomicBool::new(false));
    let canceller = Arc::clone(&cancel);
    let setter = thread::spawn(move || {
        thread::sleep(Duration::from_millis(50));
        canceller.store(true, Ordering::Relaxed);
    });

    let start = Instant::now();
    let read = run_capture::<String>(
        || {
            thread::sleep(Duration::from_millis(1));
            Ok(Next::Idle)
        },
        Some(&cancel),
        Duration::ZERO,
        |_| true,
    );
    assert_eq!(read, Ok(()));
    let _ = setter.join();
    assert!(start.elapsed() < Duration::from_secs(5), "capture did not stop on cancel");
}

/// After cancel, packets keep being handled for `drain_delay`, then capture stops.
#[test]
fn test_run_capture_keeps_capturing_for_drain_delay() {
    let cancel = AtomicBool::new(true);
    let drain_delay = Duration::from_millis(100);
    let mut handled = 0usize;
    let start = Instant::now();
    let read = run_capture::<String>(
        || {
            thread::sleep(Duration::from_millis(5));
            Ok(Next::Packet(frame(0)))
        },
        Some(&cancel),
        drain_delay,
        |_| {
            handled = handled.saturating_add(1);
            true
        },
    );
    assert_eq!(read, Ok(()));
    let elapsed = start.elapsed();
    assert!(elapsed >= drain_delay, "stopped before the drain delay: {elapsed:?}");
    assert!(elapsed < Duration::from_secs(5), "did not stop after the drain delay");
    assert!(handled > 1, "packets after cancel were not handled: {handled}");
}

#[test]
fn test_run_capture_without_drain_delay_stops_at_once() {
    let cancel = AtomicBool::new(true);
    let mut handled = 0usize;
    let read = run_capture::<String>(
        || Ok(Next::Packet(frame(0))),
        Some(&cancel),
        Duration::ZERO,
        |_| {
            handled = handled.saturating_add(1);
            true
        },
    );
    assert_eq!(read, Ok(()));
    assert_eq!(handled, 0);
}

#[test]
fn test_run_capture_stops_on_fatal_read_error() {
    let mut steps = vec![
        Ok(Next::Packet(frame(1))),
        Err("truncated".to_string()),
        Ok(Next::Packet(frame(2))),
    ]
    .into_iter();
    let mut seen = Vec::new();
    let read = run_capture(
        || steps.next().unwrap_or(Ok(Next::End)),
        None,
        Duration::ZERO,
        |packet| {
            seen.push(packet);
            true
        },
    );
    assert_eq!(read, Err("truncated".to_string()));
    assert_eq!(seen, vec![frame(1)]);
}
