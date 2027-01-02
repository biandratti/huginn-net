//! `Run::read` tests, sequential and parallel.

use super::{assert_accounted, assert_io_error, assert_one_panic, counts, workers};
use crate::cases::support::{
    ERROR, FILTERED, FLOWS, IGNORED, NOTHING, PANIC, PROTOCOL, RESULT_A, RESULT_AB,
    RESULT_AND_ERROR, TestProcessor, packet, source,
};
use crate::lib::shared::link::{Frame, LinkType, Next, Source};
use crate::lib::shared::pool::{Run, RunError};
use crate::lib::shared::stats::{AnalyzerStats, Counters, WorkerStats};
use std::num::NonZeroUsize;
use std::sync::{Arc, mpsc};
use std::time::Duration;
use std::{io, slice};

/// Both modes.
fn modes() -> [Option<NonZeroUsize>; 2] {
    [None, Some(workers(2))]
}

fn read(
    source: &mut impl Source,
    workers: Option<NonZeroUsize>,
    results: &mpsc::Sender<Vec<usize>>,
    counters: &Arc<Counters>,
) -> Result<(), RunError> {
    Run {
        cancel: None,
        drain_delay: Duration::ZERO,
        results,
        counters: slice::from_ref(counters),
    }
    .read(source, workers, TestProcessor::new)
}

/// One run. Gives how it ended, the metrics and the results sent.
fn run(
    mut source: impl Source,
    workers: Option<NonZeroUsize>,
) -> (Result<(), RunError>, AnalyzerStats, Vec<Vec<usize>>) {
    let counters = Counters::new(&PROTOCOL, workers);
    let (tx, rx) = mpsc::channel();
    let ended = read(&mut source, workers, &tx, &counters);
    let stats = counters.snapshot();
    assert_accounted(&stats);
    (ended, stats, rx.try_iter().collect())
}

/// As [`run`], for a run that must not fail.
fn run_ok(source: impl Source, workers: Option<NonZeroUsize>) -> (AnalyzerStats, Vec<Vec<usize>>) {
    let (ended, stats, results) = run(source, workers);
    ended.unwrap_or_else(|e| panic!("run failed: {e}"));
    (stats, results)
}

fn every_outcome(route: u8) -> Vec<Frame> {
    [NOTHING, FILTERED, ERROR, RESULT_A, RESULT_AB]
        .into_iter()
        .map(|code| packet(route, code))
        .collect()
}

#[test]
fn test_sequential_run_counts_every_outcome() {
    let (stats, results) = run_ok(source(every_outcome(0)), None);
    assert_eq!(stats.protocol, "test");
    assert_eq!((stats.packets, stats.processed, stats.filtered, stats.errors), (5, 5, 1, 1));
    assert_eq!(counts(&stats.results), vec![("a", 2), ("b", 1)]);
    assert!(stats.workers.is_empty());
    assert_eq!(results, vec![vec![0], vec![0, 1]]);
}

#[test]
fn test_a_result_with_an_error_counts_as_both() {
    let (stats, results) = run_ok(source(vec![packet(0, RESULT_AND_ERROR)]), None);
    assert_eq!((stats.processed, stats.errors), (1, 1));
    assert_eq!(counts(&stats.results), vec![("a", 1), ("b", 0)]);
    assert_eq!(results, vec![vec![0]]);
}

/// Many more packets than fit in the queues.
#[test]
fn test_parallel_run_processes_every_packet() {
    let packets: Vec<Frame> = (0..20_000u32)
        .flat_map(|i| every_outcome(u8::from(i % 2 == 1)))
        .collect();
    let (stats, results) = run_ok(source(packets), Some(workers(2)));
    assert_eq!(
        (stats.packets, stats.processed, stats.filtered, stats.errors),
        (100_000, 100_000, 20_000, 20_000)
    );
    assert_eq!(stats.dropped, Some(0));
    assert_eq!(counts(&stats.results), vec![("a", 40_000), ("b", 20_000)]);
    assert_eq!(stats.workers.len(), 2);
    for w in &stats.workers {
        assert_eq!(w.processed, 50_000, "worker {}", w.id);
        assert_eq!(counts(&w.results), vec![("a", 20_000), ("b", 10_000)], "worker {}", w.id);
    }
    assert_eq!(results.len(), 40_000);
}

#[test]
fn test_what_the_connections_lose_is_counted() {
    for mode in modes() {
        let packets =
            vec![packet(0, FLOWS), packet(1, FLOWS), packet(1, NOTHING), packet(1, FLOWS)];
        let (stats, _) = run_ok(source(packets), mode);
        assert_eq!((stats.processed, stats.errors), (4, 0));
        // At the end, one more incomplete for each processor.
        let ends = if mode.is_some() { 2 } else { 1 };
        assert_eq!(
            (stats.repeated, stats.evicted, stats.incomplete, stats.undecrypted),
            (Some(6), 9, Some(12 + ends), Some(15))
        );
        if mode.is_some() {
            let counts = |w: &WorkerStats| (w.repeated, w.evicted, w.incomplete, w.undecrypted);
            let workers: Vec<_> = stats.workers.iter().map(counts).collect();
            assert_eq!(workers, [(Some(2), 3, Some(5), Some(5)), (Some(4), 6, Some(9), Some(10))]);
        }
    }
}

/// Ignored packets are counted the same in both modes, and never reach a worker.
#[test]
fn test_ignored_packets_are_counted_but_not_processed() {
    for mode in modes() {
        let packets = vec![packet(IGNORED, RESULT_A), packet(0, RESULT_A), packet(IGNORED, ERROR)];
        let (stats, results) = run_ok(source(packets), mode);
        assert_eq!((stats.packets, stats.ignored, stats.processed, stats.errors), (3, 2, 1, 0));
        assert_eq!(results.len(), 1);
    }
}

/// Its first fragment is in the capture, and the others are not. The reader counts it, for every
/// processor.
#[test]
fn test_a_packet_that_cannot_be_joined_is_an_error() {
    let mut first = vec![0u8; 28];
    first[0] = 0x45;
    first[3] = 28;
    first[6] = 0x20;
    first[9] = 6;
    for mode in modes() {
        let fragment = Frame::new(LinkType::RawIp, first.clone());
        let (stats, results) =
            run_ok(source(vec![fragment.clone(), fragment, packet(1, RESULT_A)]), mode);
        assert_eq!((stats.packets, stats.processed, stats.errors), (2, 2, 1));
        assert_eq!(results.len(), 1);
        if mode.is_some() {
            let workers: Vec<_> = stats
                .workers
                .iter()
                .map(|w| (w.processed, w.errors))
                .collect();
            assert_eq!(workers, [(1, 1), (1, 0)]);
        }
    }
}

/// A source that loses packets before each frame, if the system says how many.
struct Lossy {
    frames: usize,
    lost: Option<u64>,
}

impl Source for Lossy {
    fn next_frame(&mut self) -> io::Result<Next> {
        match self.frames.checked_sub(1) {
            Some(left) => {
                self.frames = left;
                Ok(Next::Packet(packet(1, NOTHING)))
            }
            None => Ok(Next::End),
        }
    }

    fn dropped(&mut self) -> Option<u64> {
        let lost = self.lost?;
        self.lost = Some(0);
        Some(lost)
    }
}

/// One thread reads for every worker, so the packets lost are in the first one.
#[test]
fn test_packets_dropped_by_the_system_are_counted() {
    for mode in modes() {
        let (stats, _) = run_ok(Lossy { frames: 3, lost: Some(7) }, mode);
        assert_eq!((stats.packets, stats.processed, stats.dropped), (3, 3, Some(7)));
        if mode.is_some() {
            let dropped: Vec<_> = stats.workers.iter().map(|w| w.dropped).collect();
            assert_eq!(dropped, [Some(7), Some(0)]);
        }
    }
}

/// Not a zero, which would say that nothing was lost.
#[test]
fn test_packets_dropped_are_unknown_if_the_system_does_not_say_it() {
    for mode in modes() {
        let (stats, _) = run_ok(Lossy { frames: 3, lost: None }, mode);
        assert_eq!((stats.processed, stats.dropped), (3, None));
        assert!(stats.workers.iter().all(|w| w.dropped.is_none()));
    }
}

/// A worker panic makes the run fail instead of returning `Ok` with packets missing.
#[test]
fn test_parallel_run_reports_a_worker_panic() {
    let packets = vec![packet(0, PANIC), packet(0, RESULT_A), packet(1, RESULT_A)];
    let (ended, ..) = run(source(packets), Some(workers(2)));
    assert_one_panic(&ended);
}

/// An endless capture stops once the result receiver is gone.
#[test]
fn test_run_stops_when_receiver_gone() {
    for mode in modes() {
        let (tx, rx) = mpsc::channel();
        drop(rx);
        let counters = Counters::new(&PROTOCOL, mode);
        let mut route = 0u8;
        let mut endless = move || {
            route ^= 1;
            Ok(Next::Packet(packet(route, RESULT_A)))
        };
        read(&mut endless, mode, &tx, &counters).unwrap_or_else(|e| panic!("run failed: {e}"));
        let stats = counters.snapshot();
        assert_accounted(&stats);
        assert_eq!(counts(&stats.results), [("a", 0), ("b", 0)], "undelivered results counted");
        if mode.is_none() {
            assert_eq!(stats.processed, 1);
        }
    }
}

/// A fatal read error stops capture; packets read before it are still processed.
#[test]
fn test_fatal_read_error_ends_the_run_after_the_queues() {
    for mode in modes() {
        let mut packets = vec![packet(0, RESULT_A), packet(1, RESULT_A)].into_iter();
        let broken = move || match packets.next() {
            Some(packet) => Ok(Next::Packet(packet)),
            None => Err(io::Error::from(io::ErrorKind::UnexpectedEof)),
        };
        let (ended, stats, results) = run(broken, mode);
        assert_io_error(&ended, io::ErrorKind::UnexpectedEof);
        assert_eq!((stats.processed, results.len()), (2, 2));
    }
}

/// Counters are cumulative over every run of an analyzer.
#[test]
fn test_counters_accumulate_across_runs() {
    for mode in modes() {
        let (tx, _rx) = mpsc::channel();
        let counters = Counters::new(&PROTOCOL, mode);
        for _ in 0..2 {
            read(&mut source(every_outcome(0)), mode, &tx, &counters)
                .unwrap_or_else(|e| panic!("run failed: {e}"));
        }
        let stats = counters.snapshot();
        assert_accounted(&stats);
        assert_eq!((stats.packets, stats.processed), (10, 10));
        assert_eq!(counts(&stats.results), vec![("a", 4), ("b", 2)]);
    }
}

#[test]
fn test_run_rejects_counters_of_the_other_mode() {
    let (tx, _rx) = mpsc::channel();
    let [sequential, parallel] = modes();
    for (mode, counted) in [(sequential, parallel), (parallel, sequential)] {
        let counters = Counters::new(&PROTOCOL, counted);
        let ended = read(&mut source(vec![]), mode, &tx, &counters);
        assert_io_error(&ended, io::ErrorKind::InvalidInput);
    }
}
