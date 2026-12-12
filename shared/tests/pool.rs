use super::support::{
    ERROR, FILTERED, GATE, NOTHING, PANIC, RESULT_A, RESULT_AB, TestProcessor, packet, source,
    wait_until,
};
use crate::lib::shared::pool::{ParallelConfig, WorkerPool, run};
use crate::lib::shared::shutdown::{Next, ShutdownConfig};
use crate::lib::shared::stats::{AnalyzerStats, Counters, ResultCount};
use std::io;
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

const LONG: Duration = Duration::from_secs(60);

fn parallel(workers: usize, queue_size: usize) -> ParallelConfig {
    ParallelConfig::new(workers)
        .and_then(|c| c.with_queue_size(queue_size))
        .unwrap_or_else(|e| panic!("invalid config: {e}"))
}

fn shutdown(timeout: Duration) -> ShutdownConfig {
    ShutdownConfig { shutdown_timeout: timeout, ..ShutdownConfig::default() }
}

fn counts(results: &[ResultCount]) -> Vec<(&'static str, u64)> {
    results.iter().map(|r| (r.kind, r.count)).collect()
}

/// Every packet read is accounted for once a run has ended.
fn assert_accounted(stats: &AnalyzerStats) {
    let (dropped, discarded) = stats
        .pool
        .as_ref()
        .map_or((0, 0), |p| (p.dropped, p.discarded));
    let accounted = stats
        .processed
        .saturating_add(dropped)
        .saturating_add(discarded);
    assert_eq!(stats.packets, accounted, "packets != processed + dropped + discarded: {stats}");
    if let Some(pool) = &stats.pool {
        for w in &pool.workers {
            assert_eq!(w.queued, 0, "worker {} still has queued packets", w.id);
            assert_eq!(w.dispatched, w.processed.saturating_add(w.discarded), "worker {}", w.id);
        }
    }
}

fn every_outcome(route: u8) -> Vec<Vec<u8>> {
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
fn test_parallel_run_processes_every_packet() {
    let packets: Vec<Vec<u8>> = (0..200u8).flat_map(|i| every_outcome(i % 2)).collect();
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

/// A route past the last worker wraps around instead of being lost.
#[test]
fn test_route_past_last_worker_wraps() {
    let config = parallel(2, 10);
    let (tx, _rx) = mpsc::channel();
    let counters = Counters::for_processor::<TestProcessor>(Some(&config));
    let mut pool = WorkerPool::new(&config, TestProcessor::new, &tx, &counters)
        .unwrap_or_else(|e| panic!("pool failed: {e}"));
    assert!(pool.dispatch(packet(3, NOTHING)));
    pool.finish(LONG)
        .unwrap_or_else(|e| panic!("finish failed: {e}"));

    let workers = counters
        .snapshot()
        .pool
        .map(|p| p.workers)
        .unwrap_or_default();
    let dispatched: Vec<u64> = workers.iter().map(|w| w.dispatched).collect();
    assert_eq!(dispatched, vec![0, 1]);
}

/// A packet that does not fit in its worker's queue is dropped, not blocked on.
#[test]
fn test_full_queue_drops() {
    let config = parallel(1, 2);
    let (tx, _rx) = mpsc::channel();
    let (open, gate) = mpsc::channel();
    let counters = Counters::for_processor::<TestProcessor>(Some(&config));
    let mut pool = WorkerPool::new(&config, TestProcessor::gated(gate), &tx, &counters)
        .unwrap_or_else(|e| panic!("pool failed: {e}"));

    // The worker takes the gate packet and blocks; the queue is empty again.
    pool.dispatch(packet(0, GATE));
    wait_until(|| counters.snapshot().processed == 1);
    for _ in 0..5 {
        pool.dispatch(packet(0, NOTHING));
    }
    drop(open);
    pool.finish(LONG)
        .unwrap_or_else(|e| panic!("finish failed: {e}"));

    let stats = counters.snapshot();
    assert_accounted(&stats);
    let Some(pool) = &stats.pool else {
        panic!("parallel stats without pool")
    };
    assert_eq!((pool.dispatched, pool.dropped, pool.discarded), (3, 3, 0));
    assert_eq!(stats.processed, 3);
}

/// After a processor panic, the packets queued on that worker are still accounted for.
#[test]
fn test_worker_panic_accounts_for_its_queue() {
    let config = parallel(1, 100);
    let (tx, _rx) = mpsc::channel();
    let (open, gate) = mpsc::channel::<()>();
    let counters = Counters::for_processor::<TestProcessor>(Some(&config));
    let mut pool = WorkerPool::new(&config, TestProcessor::gated(gate), &tx, &counters)
        .unwrap_or_else(|e| panic!("pool failed: {e}"));

    pool.dispatch(packet(0, GATE));
    wait_until(|| counters.snapshot().processed == 1);
    pool.dispatch(packet(0, PANIC));
    for _ in 0..5 {
        pool.dispatch(packet(0, RESULT_A));
    }
    drop(open);
    assert!(pool.finish(LONG).is_err(), "worker panic not reported");

    let stats = counters.snapshot();
    assert_accounted(&stats);
    let Some(pool) = &stats.pool else {
        panic!("parallel stats without pool")
    };
    assert_eq!((pool.dispatched, pool.dropped, pool.discarded), (7, 0, 5));
    assert_eq!(stats.processed, 2);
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

/// Packets still queued at the shutdown deadline are discarded, each one counted once.
#[test]
fn test_deadline_discards_queued_packets() {
    let config = parallel(1, 100);
    let (tx, _rx) = mpsc::channel();
    let (open, gate) = mpsc::channel::<()>();
    let counters = Counters::for_processor::<TestProcessor>(Some(&config));
    let mut pool = WorkerPool::new(&config, TestProcessor::gated(gate), &tx, &counters)
        .unwrap_or_else(|e| panic!("pool failed: {e}"));

    pool.dispatch(packet(0, GATE));
    wait_until(|| counters.snapshot().processed == 1);
    for _ in 0..5 {
        pool.dispatch(packet(0, RESULT_A));
    }
    // Deadline passes while the worker is blocked; it then discards the rest.
    let opener = thread::spawn(move || {
        thread::sleep(Duration::from_millis(20));
        drop(open);
    });
    pool.finish(Duration::ZERO)
        .unwrap_or_else(|e| panic!("finish failed: {e}"));
    let _ = opener.join();

    let stats = counters.snapshot();
    assert_accounted(&stats);
    let Some(pool) = &stats.pool else {
        panic!("parallel stats without pool")
    };
    assert_eq!((pool.dispatched, pool.discarded), (6, 5));
    assert_eq!(stats.processed, 1);
    assert_eq!(counts(&stats.results), vec![("a", 0), ("b", 0)]);
}

/// With a zero timeout every packet is still accounted for.
#[test]
fn test_zero_timeout_accounts_for_every_packet() {
    let packets: Vec<Vec<u8>> = (0..2000u32)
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
        Next::<io::Error>::Packet(packet(route, RESULT_A))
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
    let endless = || Next::<io::Error>::Packet(packet(0, RESULT_A));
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
            Next::Packet(packet(0, RESULT_A)),
            Next::Packet(packet(1, RESULT_A)),
            Next::Fatal(io::Error::from(io::ErrorKind::UnexpectedEof)),
            Next::Packet(packet(0, RESULT_A)),
        ]
        .into_iter();
        let result = run(
            || steps.next().unwrap_or(Next::End),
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

fn assert_invalid_input(result: io::Result<()>) {
    match result {
        Err(e) => assert_eq!(e.kind(), io::ErrorKind::InvalidInput),
        Ok(()) => panic!("mismatched counters accepted"),
    }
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

#[test]
fn test_pool_rejects_counters_of_another_size() {
    let (tx, _rx) = mpsc::channel();
    let counters = Counters::for_processor::<TestProcessor>(Some(&parallel(3, 10)));
    let pool = WorkerPool::new(&parallel(2, 10), TestProcessor::new, &tx, &counters);
    assert_invalid_input(pool.map(|_| ()));
}
