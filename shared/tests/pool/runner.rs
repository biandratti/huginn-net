//! `run` tests, sequential and parallel.

use super::{LONG, assert_accounted, assert_invalid_input, counts, parallel};
use crate::cases::support::{
    ERROR, FILTERED, FLOWS, IGNORED, NOTHING, PANIC, RESULT_A, RESULT_AB, RESULT_AND_ERROR,
    TestProcessor, packet, source,
};
use crate::lib::shared::link::{Frame, Next};
use crate::lib::shared::pool::run;
use crate::lib::shared::shutdown::ShutdownConfig;
use crate::lib::shared::stats::{Counters, WorkerStats};
use std::io;
use std::sync::mpsc;
use std::time::Duration;

fn shutdown(timeout: Duration) -> ShutdownConfig {
    ShutdownConfig { shutdown_timeout: timeout, ..ShutdownConfig::default() }
}

fn every_outcome(route: u8) -> Vec<Frame> {
    [NOTHING, FILTERED, ERROR, RESULT_A, RESULT_AB]
        .into_iter()
        .map(|code| packet(route, code))
        .collect()
}

#[test]
fn test_sequential_run_counts_every_outcome() {
    let (tx, rx) = mpsc::channel();
    let counters = Counters::for_processor::<TestProcessor>(None);
    run(
        source(every_outcome(0)),
        None,
        &shutdown(LONG),
        None,
        TestProcessor::new,
        &tx,
        &counters,
    )
    .unwrap_or_else(|e| panic!("run failed: {e}"));

    let stats = counters.snapshot();
    assert_eq!(stats.protocol, "test");
    assert_eq!((stats.packets, stats.processed, stats.filtered, stats.errors), (5, 5, 1, 1));
    assert_eq!(counts(&stats.results), vec![("a", 2), ("b", 1)]);
    assert!(stats.pool.is_none());
    assert_eq!(rx.try_iter().collect::<Vec<_>>(), vec![vec![0], vec![0, 1]]);
}

#[test]
fn test_a_result_with_an_error_counts_as_both() {
    let (tx, rx) = mpsc::channel();
    let counters = Counters::for_processor::<TestProcessor>(None);
    run(
        source(vec![packet(0, RESULT_AND_ERROR)]),
        None,
        &shutdown(LONG),
        None,
        TestProcessor::new,
        &tx,
        &counters,
    )
    .unwrap_or_else(|e| panic!("run failed: {e}"));
    let stats = counters.snapshot();
    assert_eq!((stats.processed, stats.errors), (1, 1));
    assert_eq!(counts(&stats.results), vec![("a", 1), ("b", 0)]);
    assert_eq!(rx.try_iter().collect::<Vec<_>>(), vec![vec![0]]);
}

#[test]
fn test_parallel_run_processes_every_packet() {
    let packets: Vec<Frame> = (0..200u8).flat_map(|i| every_outcome(i % 2)).collect();
    let config = parallel(2, 1000);
    let (tx, rx) = mpsc::channel();
    let counters = Counters::for_processor::<TestProcessor>(Some(&config));
    run(
        source(packets),
        None,
        &shutdown(LONG),
        Some(&config),
        TestProcessor::new,
        &tx,
        &counters,
    )
    .unwrap_or_else(|e| panic!("run failed: {e}"));

    let stats = counters.snapshot();
    assert_accounted(&stats);
    assert_eq!(
        (stats.packets, stats.processed, stats.filtered, stats.errors),
        (1000, 1000, 200, 200)
    );
    assert_eq!(counts(&stats.results), vec![("a", 400), ("b", 200)]);
    let Some(pool) = &stats.pool else {
        panic!("parallel stats without pool")
    };
    assert_eq!((pool.dispatched, pool.dropped, pool.discarded), (1000, 0, 0));
    for w in &pool.workers {
        assert_eq!((w.dispatched, w.processed), (500, 500), "worker {}", w.id);
        assert_eq!(counts(&w.results), vec![("a", 200), ("b", 100)], "worker {}", w.id);
    }
    assert_eq!(rx.try_iter().count(), 400);
}

#[test]
fn test_what_the_connections_lose_is_counted() {
    for parallel_config in [None, Some(parallel(2, 1000))] {
        let (tx, _rx) = mpsc::channel();
        let counters = Counters::for_processor::<TestProcessor>(parallel_config.as_ref());
        let packets =
            vec![packet(0, FLOWS), packet(1, FLOWS), packet(1, NOTHING), packet(1, FLOWS)];
        run(
            source(packets),
            None,
            &shutdown(LONG),
            parallel_config.as_ref(),
            TestProcessor::new,
            &tx,
            &counters,
        )
        .unwrap_or_else(|e| panic!("run failed: {e}"));

        let stats = counters.snapshot();
        assert_eq!((stats.processed, stats.errors), (4, 0));
        // At the end, one more incomplete for each processor.
        let ends = if stats.pool.is_some() { 2 } else { 1 };
        assert_eq!(
            (stats.repeated, stats.evicted, stats.incomplete, stats.undecrypted),
            (Some(6), 9, Some(12 + ends), Some(15))
        );
        if let Some(pool) = &stats.pool {
            let counts = |w: &WorkerStats| (w.repeated, w.evicted, w.incomplete, w.undecrypted);
            let workers: Vec<_> = pool.workers.iter().map(counts).collect();
            assert_eq!(workers, [(Some(2), 3, Some(5), Some(5)), (Some(4), 6, Some(9), Some(10))]);
        }
    }
}

/// Ignored packets are counted the same in both modes, and never reach a worker.
#[test]
fn test_ignored_packets_are_counted_but_not_processed() {
    for parallel_config in [None, Some(parallel(2, 1000))] {
        let (tx, rx) = mpsc::channel();
        let counters = Counters::for_processor::<TestProcessor>(parallel_config.as_ref());
        let packets = vec![packet(IGNORED, RESULT_A), packet(0, RESULT_A), packet(IGNORED, ERROR)];
        run(
            source(packets),
            None,
            &shutdown(LONG),
            parallel_config.as_ref(),
            TestProcessor::new,
            &tx,
            &counters,
        )
        .unwrap_or_else(|e| panic!("run failed: {e}"));

        let stats = counters.snapshot();
        assert_accounted(&stats);
        assert_eq!((stats.packets, stats.ignored, stats.processed, stats.errors), (3, 2, 1, 0));
        if let Some(pool) = &stats.pool {
            assert_eq!((pool.dispatched, pool.dropped), (1, 0));
        }
        assert_eq!(rx.try_iter().count(), 1);
    }
}

/// A worker panic makes the run fail instead of returning `Ok` with packets missing.
#[test]
fn test_parallel_run_reports_a_worker_panic() {
    let config = parallel(2, 100);
    let (tx, _rx) = mpsc::channel();
    let counters = Counters::for_processor::<TestProcessor>(Some(&config));
    let packets = vec![packet(0, PANIC), packet(0, RESULT_A), packet(1, RESULT_A)];
    let result = run(
        source(packets),
        None,
        &shutdown(LONG),
        Some(&config),
        TestProcessor::new,
        &tx,
        &counters,
    );

    assert!(result.is_err(), "worker panic not reported");
    assert_accounted(&counters.snapshot());
}

/// With a zero timeout every packet is still accounted for.
#[test]
fn test_zero_timeout_accounts_for_every_packet() {
    let packets: Vec<Frame> = (0..2000u32)
        .map(|i| packet(u8::try_from(i % 4).unwrap_or(0), RESULT_A))
        .collect();
    let config = parallel(4, 1000);
    let (tx, rx) = mpsc::channel();
    let counters = Counters::for_processor::<TestProcessor>(Some(&config));
    run(
        source(packets),
        None,
        &shutdown(Duration::ZERO),
        Some(&config),
        TestProcessor::new,
        &tx,
        &counters,
    )
    .unwrap_or_else(|e| panic!("run failed: {e}"));

    let stats = counters.snapshot();
    assert_accounted(&stats);
    assert_eq!(stats.packets, 2000);
    let sent = u64::try_from(rx.try_iter().count()).unwrap_or(u64::MAX);
    assert_eq!(counts(&stats.results), vec![("a", sent), ("b", 0)]);
}

/// An endless capture stops once the result receiver is gone.
#[test]
fn test_parallel_run_stops_when_receiver_gone() {
    let config = parallel(2, 10);
    let (tx, rx) = mpsc::channel();
    drop(rx);
    let counters = Counters::for_processor::<TestProcessor>(Some(&config));
    let mut route = 0u8;
    let endless = move || {
        route ^= 1;
        Ok::<_, io::Error>(Next::Packet(packet(route, RESULT_A)))
    };
    run(
        endless,
        None,
        &shutdown(LONG),
        Some(&config),
        TestProcessor::new,
        &tx,
        &counters,
    )
    .unwrap_or_else(|e| panic!("run failed: {e}"));

    let stats = counters.snapshot();
    assert_accounted(&stats);
    assert_eq!(counts(&stats.results), vec![("a", 0), ("b", 0)], "undelivered results counted");
}

#[test]
fn test_sequential_run_stops_when_receiver_gone() {
    let (tx, rx) = mpsc::channel();
    drop(rx);
    let counters = Counters::for_processor::<TestProcessor>(None);
    let endless = || Ok::<_, io::Error>(Next::Packet(packet(0, RESULT_A)));
    run(endless, None, &shutdown(LONG), None, TestProcessor::new, &tx, &counters)
        .unwrap_or_else(|e| panic!("run failed: {e}"));

    let stats = counters.snapshot();
    assert_eq!(stats.processed, 1);
    assert_eq!(counts(&stats.results), vec![("a", 0), ("b", 0)], "undelivered result counted");
}

/// A fatal read error stops capture; packets read before it are still processed.
#[test]
fn test_fatal_read_error_ends_the_run_after_the_queues() {
    for parallel_config in [None, Some(parallel(2, 1000))] {
        let (tx, rx) = mpsc::channel();
        let counters = Counters::for_processor::<TestProcessor>(parallel_config.as_ref());
        let mut steps = vec![
            Ok(Next::Packet(packet(0, RESULT_A))),
            Ok(Next::Packet(packet(1, RESULT_A))),
            Err(io::Error::from(io::ErrorKind::UnexpectedEof)),
            Ok(Next::Packet(packet(0, RESULT_A))),
        ]
        .into_iter();
        let result = run(
            || steps.next().unwrap_or(Ok(Next::End)),
            None,
            &shutdown(LONG),
            parallel_config.as_ref(),
            TestProcessor::new,
            &tx,
            &counters,
        );

        match result {
            Err(e) => assert_eq!(e.kind(), io::ErrorKind::UnexpectedEof),
            Ok(()) => panic!("fatal read error not returned"),
        }
        let stats = counters.snapshot();
        assert_accounted(&stats);
        assert_eq!(stats.processed, 2);
        assert_eq!(rx.try_iter().count(), 2);
    }
}

/// Counters are cumulative over every run of an analyzer.
#[test]
fn test_counters_accumulate_across_runs() {
    let config = parallel(2, 100);
    let (tx, _rx) = mpsc::channel();
    let counters = Counters::for_processor::<TestProcessor>(Some(&config));
    for _ in 0..2 {
        run(
            source(every_outcome(0)),
            None,
            &shutdown(LONG),
            Some(&config),
            TestProcessor::new,
            &tx,
            &counters,
        )
        .unwrap_or_else(|e| panic!("run failed: {e}"));
    }
    let stats = counters.snapshot();
    assert_accounted(&stats);
    assert_eq!((stats.packets, stats.processed), (10, 10));
    assert_eq!(counts(&stats.results), vec![("a", 4), ("b", 2)]);
}

#[test]
fn test_run_rejects_counters_of_the_other_mode() {
    let config = parallel(2, 10);
    let (tx, _rx) = mpsc::channel();
    let sequential = Counters::for_processor::<TestProcessor>(None);
    let pooled = Counters::for_processor::<TestProcessor>(Some(&config));
    let cfg = shutdown(LONG);
    assert_invalid_input(run(
        source(vec![]),
        None,
        &cfg,
        Some(&config),
        TestProcessor::new,
        &tx,
        &sequential,
    ));
    assert_invalid_input(run(source(vec![]), None, &cfg, None, TestProcessor::new, &tx, &pooled));
}
