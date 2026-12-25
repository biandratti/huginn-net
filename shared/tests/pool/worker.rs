//! `WorkerPool` tests.

use super::{LONG, assert_accounted, assert_invalid_input, counts, parallel};
use crate::cases::support::{
    GATE, IGNORED, NOTHING, PANIC, RESULT_A, TestProcessor, packet, wait_until,
};
use crate::lib::shared::pool::WorkerPool;
use crate::lib::shared::stats::Counters;
use std::sync::mpsc;
use std::time::Duration;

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

/// Ignored packets take no place in a queue: they never make a packet of a flow be dropped.
#[test]
fn test_ignored_packets_do_not_fill_a_queue() {
    let config = parallel(1, 2);
    let (tx, _rx) = mpsc::channel();
    let (open, gate) = mpsc::channel();
    let counters = Counters::for_processor::<TestProcessor>(Some(&config));
    let mut pool = WorkerPool::new(&config, TestProcessor::gated(gate), &tx, &counters)
        .unwrap_or_else(|e| panic!("pool failed: {e}"));

    pool.dispatch(packet(0, GATE));
    wait_until(|| counters.snapshot().processed == 1);
    for _ in 0..100 {
        assert!(pool.dispatch(packet(IGNORED, NOTHING)));
    }
    pool.dispatch(packet(0, NOTHING));
    pool.dispatch(packet(0, NOTHING));
    drop(open);
    pool.finish(LONG)
        .unwrap_or_else(|e| panic!("finish failed: {e}"));

    let stats = counters.snapshot();
    assert_accounted(&stats);
    assert_eq!((stats.ignored, stats.processed), (100, 3));
    assert_eq!(stats.pool.map(|p| p.dropped), Some(0));
}

/// A capture of ignored packets only also stops once the result receiver is gone.
#[test]
fn test_dispatch_of_ignored_packets_reports_a_gone_receiver() {
    let config = parallel(1, 10);
    let (tx, rx) = mpsc::channel();
    drop(rx);
    let counters = Counters::for_processor::<TestProcessor>(Some(&config));
    let mut pool = WorkerPool::new(&config, TestProcessor::new, &tx, &counters)
        .unwrap_or_else(|e| panic!("pool failed: {e}"));
    pool.dispatch(packet(0, RESULT_A));
    wait_until(|| !pool.dispatch(packet(IGNORED, NOTHING)));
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
    // The deadline passes while the worker is blocked; it then discards the rest.
    let closed = pool.close(Duration::ZERO);
    drop(open);
    closed
        .join()
        .unwrap_or_else(|e| panic!("finish failed: {e}"));

    let stats = counters.snapshot();
    assert_accounted(&stats);
    let Some(pool) = &stats.pool else {
        panic!("parallel stats without pool")
    };
    assert_eq!((pool.dispatched, pool.discarded), (6, 5));
    assert_eq!(stats.processed, 1);
    assert_eq!(counts(&stats.results), vec![("a", 0), ("b", 0)]);
}

#[test]
fn test_pool_rejects_counters_of_another_size() {
    let (tx, _rx) = mpsc::channel();
    let counters = Counters::for_processor::<TestProcessor>(Some(&parallel(3, 10)));
    let pool = WorkerPool::new(&parallel(2, 10), TestProcessor::new, &tx, &counters);
    assert_invalid_input(pool.map(|_| ()));
}
