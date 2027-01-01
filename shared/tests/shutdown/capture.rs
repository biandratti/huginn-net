//! `run_capture` tests.

use crate::cases::support::source;
use crate::lib::shared::link::{Frame, LinkType, Next, Source};
use crate::lib::shared::shutdown::run_capture;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, SystemTime};
use std::{io, thread};

fn frame(byte: u8) -> Frame {
    Frame { link: LinkType::RawIp, received: SystemTime::UNIX_EPOCH, data: Box::new([byte]) }
}

/// Reads without a cancel signal. Gives how it ended, and the frames until `limit`.
fn read(mut source: impl Source, limit: usize) -> (io::Result<()>, Vec<Frame>) {
    let mut seen = Vec::new();
    let handle = |packet| {
        seen.push(packet);
        seen.len() < limit
    };
    let ended = run_capture(&mut source, None, Duration::ZERO, handle, |_| {});
    (ended, seen)
}

#[test]
fn test_run_capture_stops_at_end_of_input() {
    let (ended, seen) = read(source(vec![frame(1), frame(2), frame(3)]), usize::MAX);
    assert!(ended.is_ok());
    assert_eq!(seen, vec![frame(1), frame(2), frame(3)]);
}

#[test]
fn test_run_capture_continues_after_idle() {
    let mut steps = vec![Next::Packet(frame(1)), Next::Idle, Next::Packet(frame(2))].into_iter();
    let (ended, seen) = read(
        move || match steps.next() {
            Some(step) => Ok(step),
            None => Ok(Next::End),
        },
        usize::MAX,
    );
    assert!(ended.is_ok());
    assert_eq!(seen, vec![frame(1), frame(2)]);
}

#[test]
fn test_run_capture_stops_when_handler_refuses() {
    let (ended, seen) = read(|| Ok(Next::Packet(frame(0))), 3);
    assert!(ended.is_ok());
    assert_eq!(seen.len(), 3);
}

/// Cancel stops a capture that only sees `Idle`.
#[test]
fn test_run_capture_sees_cancel_without_traffic() {
    let cancel = AtomicBool::new(false);
    let start = Instant::now();
    let mut idle = || {
        thread::sleep(Duration::from_millis(1));
        Ok(Next::Idle)
    };
    let ended = thread::scope(|scope| {
        scope.spawn(|| {
            thread::sleep(Duration::from_millis(50));
            cancel.store(true, Ordering::Relaxed);
        });
        run_capture(&mut idle, Some(&cancel), Duration::ZERO, |_| true, |_| {})
    });
    assert!(ended.is_ok());
    assert!(start.elapsed() < Duration::from_secs(5), "capture did not stop on cancel");
}

/// After cancel, packets keep being handled for `drain_delay`, then capture stops.
#[test]
fn test_run_capture_keeps_capturing_for_drain_delay() {
    let cancel = AtomicBool::new(true);
    let drain_delay = Duration::from_millis(100);
    let mut handled = 0usize;
    let start = Instant::now();
    let mut slow = || {
        thread::sleep(Duration::from_millis(5));
        Ok(Next::Packet(frame(0)))
    };
    let handle = |_| {
        handled = handled.saturating_add(1);
        true
    };
    let ended = run_capture(&mut slow, Some(&cancel), drain_delay, handle, |_| {});
    assert!(ended.is_ok());
    let elapsed = start.elapsed();
    assert!(elapsed >= drain_delay, "stopped before the drain delay: {elapsed:?}");
    assert!(elapsed < Duration::from_secs(5), "did not stop after the drain delay");
    assert!(handled > 1, "packets after cancel were not handled: {handled}");
}

#[test]
fn test_run_capture_without_drain_delay_stops_at_once() {
    let cancel = AtomicBool::new(true);
    let mut handled = 0usize;
    let handle = |_| {
        handled = handled.saturating_add(1);
        true
    };
    let mut endless = || Ok(Next::Packet(frame(0)));
    let ended = run_capture(&mut endless, Some(&cancel), Duration::ZERO, handle, |_| {});
    assert!(ended.is_ok());
    assert_eq!(handled, 0);
}

#[test]
fn test_run_capture_stops_on_fatal_read_error() {
    let mut packets = vec![frame(1)].into_iter();
    let (ended, seen) = read(
        move || match packets.next() {
            Some(packet) => Ok(Next::Packet(packet)),
            None => Err(io::Error::other("truncated")),
        },
        usize::MAX,
    );
    match ended {
        Err(e) => assert_eq!(e.to_string(), "truncated"),
        Ok(()) => panic!("fatal read error not returned"),
    }
    assert_eq!(seen, vec![frame(1)]);
}

/// A source that has lost one more packet each time it is asked.
struct Lossy {
    steps: std::vec::IntoIter<io::Result<Next>>,
    asked: u64,
}

impl Source for Lossy {
    fn next_frame(&mut self) -> io::Result<Next> {
        match self.steps.next() {
            Some(step) => step,
            None => Ok(Next::End),
        }
    }

    fn dropped(&mut self) -> Option<u64> {
        self.asked = self.asked.saturating_add(1);
        Some(self.asked)
    }
}

/// How many times the packets lost are counted.
fn times_counted(steps: Vec<io::Result<Next>>) -> usize {
    let mut counted = Vec::new();
    let mut source = Lossy { steps: steps.into_iter(), asked: 0 };
    let dropped = |packets| counted.push(packets);
    let _ = run_capture(&mut source, None, Duration::ZERO, |_| true, dropped);
    counted.len()
}

/// Each second of the capture, when there are no packets, and always at the end.
#[test]
fn test_run_capture_counts_the_packets_lost() {
    let at = |millis: u64| {
        let received = SystemTime::UNIX_EPOCH + Duration::from_millis(10_000 + millis);
        Ok(Next::Packet(Frame { received, ..frame(0) }))
    };
    assert_eq!(times_counted(vec![]), 1, "at the end");
    assert_eq!(times_counted(vec![Err(io::Error::other("gone"))]), 1, "after an error");
    assert_eq!(times_counted(vec![Ok(Next::Idle)]), 2, "without packets");
    assert_eq!(times_counted(vec![at(0), at(1), at(999)]), 2, "once for each second");
    assert_eq!(times_counted(vec![at(0), at(1_000), at(1_001)]), 3, "the next second");
    assert_eq!(times_counted(vec![at(5_000), at(0)]), 3, "the clock goes back");
}
