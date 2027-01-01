//! `Run::read_each` tests: each worker reads its own packets.

use super::{assert_accounted, assert_invalid_input, counts, workers};
use crate::cases::support::{
    ERROR, FLOWS, IGNORED, NOTHING, PANIC, RESULT_A, RESULT_AB, TestProcessor, packet, source,
    wait_until,
};
use crate::lib::shared::link::{Frame, Next, Source};
use crate::lib::shared::pool::Run;
use crate::lib::shared::stats::{AnalyzerStats, Counters};
use std::io;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, mpsc};
use std::thread;
use std::time::{Duration, Instant};

type Packets = Box<dyn FnMut() -> io::Result<Next> + Send>;

fn packets(packets: Vec<Frame>) -> Packets {
    Box::new(source(packets))
}

/// An interface without packets.
fn idle() -> Packets {
    Box::new(|| {
        thread::sleep(Duration::from_millis(1));
        Ok(Next::Idle)
    })
}

/// Gives the same packet again and again.
fn endless(route: u8, code: u8) -> Packets {
    Box::new(move || Ok(Next::Packet(packet(route, code))))
}

/// Runs a worker for each source. Gives how it ended, the metrics and how many results were sent.
fn run(
    sources: Vec<impl Source + Send>,
    cancel: Option<&AtomicBool>,
    drain_delay: Duration,
) -> (io::Result<()>, AnalyzerStats, usize) {
    let counters = Counters::for_processor::<TestProcessor>(Some(workers(sources.len())));
    let (tx, rx) = mpsc::channel();
    let ended = Run { cancel, drain_delay, results: &tx, counters: &counters }
        .read_each(sources, TestProcessor::new);
    drop(tx);
    let stats = counters.snapshot();
    assert_accounted(&stats);
    (ended, stats, rx.iter().count())
}

#[test]
fn test_each_worker_processes_what_it_reads() {
    let first = vec![
        packet(0, RESULT_A),
        packet(0, ERROR),
        packet(IGNORED, RESULT_A),
        packet(0, FLOWS),
    ];
    let second = vec![packet(IGNORED, NOTHING), packet(0, RESULT_AB), packet(IGNORED, NOTHING)];
    let (ended, stats, results) = run(vec![packets(first), packets(second)], None, Duration::ZERO);

    ended.unwrap_or_else(|e| panic!("run failed: {e}"));
    assert_eq!((stats.packets, stats.ignored, stats.processed, stats.errors), (7, 3, 4, 1));
    assert_eq!(counts(&stats.results), vec![("a", 2), ("b", 1)]);
    // Each processor ends its connections: one more incomplete.
    assert_eq!((stats.evicted, stats.incomplete), (3, Some(6)));
    let workers: Vec<_> = stats.workers.iter().map(|w| w.processed).collect();
    assert_eq!(workers, [3, 1]);
    assert_eq!(results, 2);
}

#[test]
fn test_cancel_stops_every_reader_after_the_drain_delay() {
    let cancel = AtomicBool::new(true);
    let drain_delay = Duration::from_millis(50);
    let start = Instant::now();
    let (ended, stats, _) =
        run(vec![idle(), endless(0, NOTHING), idle()], Some(&cancel), drain_delay);

    ended.unwrap_or_else(|e| panic!("run failed: {e}"));
    assert!(start.elapsed() >= drain_delay, "did not wait for the drain delay");
    assert!(stats.processed > 0, "nothing was read while draining");
}

/// The other reader has no packets, so it cannot find out by sending a result.
#[test]
fn test_readers_without_packets_stop_when_the_receiver_is_gone() {
    let counters = Counters::for_processor::<TestProcessor>(Some(workers(2)));
    let (tx, rx) = mpsc::channel();
    drop(rx);
    Run { cancel: None, drain_delay: Duration::ZERO, results: &tx, counters: &counters }
        .read_each(vec![idle(), endless(0, RESULT_A)], TestProcessor::new)
        .unwrap_or_else(|e| panic!("run failed: {e}"));
    let stats = counters.snapshot();
    assert_accounted(&stats);
    assert_eq!(counts(&stats.results), vec![("a", 0), ("b", 0)], "undelivered results counted");
}

#[test]
fn test_a_read_error_stops_every_reader_and_is_returned() {
    for broken_first in [true, false] {
        let broken: Packets = Box::new(|| Err(io::Error::from(io::ErrorKind::NotConnected)));
        let sources = if broken_first {
            vec![broken, idle()]
        } else {
            vec![idle(), broken]
        };
        match run(sources, None, Duration::ZERO).0 {
            Err(e) => assert_eq!(e.kind(), io::ErrorKind::NotConnected),
            Ok(()) => panic!("the error of the source was not returned"),
        }
    }
}

#[test]
fn test_a_panic_stops_every_reader_and_is_an_error() {
    let (ended, stats, _) =
        run(vec![idle(), packets(vec![packet(0, PANIC)])], None, Duration::ZERO);
    match ended {
        Err(e) => assert_eq!(e.to_string(), "1 test worker(s) panicked"),
        Ok(()) => panic!("worker panic not reported"),
    }
    assert_eq!(stats.processed, 1);
}

/// The kernel shares the connections again when a capture is closed.
#[test]
fn test_no_source_is_closed_while_another_is_read() {
    struct Closed(Arc<AtomicUsize>);
    impl Drop for Closed {
        fn drop(&mut self) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    let closed = Arc::new(AtomicUsize::new(0));
    let first_ended = Arc::new(AtomicBool::new(false));
    let first: Packets = {
        let (socket, ended) = (Closed(Arc::clone(&closed)), Arc::clone(&first_ended));
        Box::new(move || {
            let _ = &socket;
            ended.store(true, Ordering::SeqCst);
            Ok(Next::End)
        })
    };
    let second: Packets = {
        let closed = Arc::clone(&closed);
        Box::new(move || {
            wait_until(|| first_ended.load(Ordering::SeqCst));
            thread::sleep(Duration::from_millis(20));
            assert_eq!(closed.load(Ordering::SeqCst), 0, "closed while another is read");
            Ok(Next::End)
        })
    };
    let (ended, ..) = run(vec![first, second], None, Duration::ZERO);
    ended.unwrap_or_else(|e| panic!("run failed: {e}"));
    assert_eq!(closed.load(Ordering::SeqCst), 1, "not closed at the end");
}

#[test]
fn test_readers_reject_other_counters() {
    let (tx, _rx) = mpsc::channel();
    let sequential = Counters::for_processor::<TestProcessor>(None);
    let of_three = Counters::for_processor::<TestProcessor>(Some(workers(3)));
    for counters in [&sequential, &of_three] {
        let run = Run { cancel: None, drain_delay: Duration::ZERO, results: &tx, counters };
        assert_invalid_input(run.read_each(vec![idle(), idle()], TestProcessor::new));
    }
}

/// Each worker counts what its own socket loses.
#[test]
fn test_packets_dropped_are_of_the_worker_that_did_not_read_them() {
    struct Lossy(Option<u64>);
    impl Source for Lossy {
        fn next_frame(&mut self) -> io::Result<Next> {
            Ok(Next::End)
        }
        fn dropped(&mut self) -> Option<u64> {
            self.0
        }
    }

    for (lost, total) in [([Some(3), Some(4)], Some(7)), ([Some(3), None], None)] {
        let (ended, stats, _) = run(lost.map(Lossy).into(), None, Duration::ZERO);
        ended.unwrap_or_else(|e| panic!("run failed: {e}"));
        let dropped: Vec<_> = stats.workers.iter().map(|w| w.dropped).collect();
        assert_eq!((dropped, stats.dropped), (lost.to_vec(), total));
    }
}
