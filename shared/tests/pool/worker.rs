//! `WorkerPool` tests.

use super::{assert_accounted, assert_io_error, assert_one_panic, workers};
use crate::cases::support::{
    GATE, IGNORED, NOTHING, PANIC, PROTOCOL, RESULT_A, TestProcessor, packet, wait_until,
};
use crate::lib::shared::pool::{RunError, WorkerPool};
use crate::lib::shared::stats::Counters;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, mpsc};
use std::thread;
use std::time::Duration;
use std::{io, slice};

/// More packets than a worker can have waiting.
const MORE_THAN_A_QUEUE: u64 = 5_000;

fn pool(
    count: usize,
    make: impl FnMut() -> TestProcessor,
    results: &mpsc::Sender<Vec<usize>>,
) -> (WorkerPool<TestProcessor>, Arc<Counters>) {
    let counters = Counters::new(&PROTOCOL, Some(workers(count)));
    let pool = WorkerPool::new(workers(count), make, results, slice::from_ref(&counters))
        .unwrap_or_else(|e| panic!("pool failed: {e}"));
    (pool, counters)
}

/// A route past the last worker wraps around instead of being lost.
#[test]
fn test_route_past_last_worker_wraps() {
    let (tx, _rx) = mpsc::channel();
    let (mut pool, counters) = pool(2, TestProcessor::new, &tx);
    assert!(pool.dispatch(packet(3, NOTHING)));
    pool.finish()
        .unwrap_or_else(|e| panic!("finish failed: {e}"));

    let stats = counters.snapshot();
    let processed: Vec<u64> = stats.workers.iter().map(|w| w.processed).collect();
    assert_eq!(processed, vec![0, 1]);
}

/// With its queue full, a worker makes the reader wait, and then every packet is processed.
#[test]
fn test_a_full_queue_waits_and_loses_nothing() {
    let (tx, _rx) = mpsc::channel();
    let (open, gate) = mpsc::channel::<()>();
    let (mut pool, counters) = pool(1, TestProcessor::gated(gate), &tx);
    let queued = AtomicU64::new(0);
    thread::scope(|scope| {
        let queued = &queued;
        scope.spawn(move || {
            assert!(pool.dispatch(packet(0, GATE)));
            for _ in 0..MORE_THAN_A_QUEUE {
                assert!(pool.dispatch(packet(0, NOTHING)));
                queued.fetch_add(1, Ordering::SeqCst);
            }
            pool.finish()
                .unwrap_or_else(|e| panic!("finish failed: {e}"));
        });
        // Until the queue is full: nothing more gets in.
        wait_until(|| {
            let before = queued.load(Ordering::SeqCst);
            thread::sleep(Duration::from_millis(20));
            before > 0 && before == queued.load(Ordering::SeqCst)
        });
        assert!(queued.load(Ordering::SeqCst) < MORE_THAN_A_QUEUE, "the queue has no limit");
        drop(open);
    });

    let stats = counters.snapshot();
    assert_accounted(&stats);
    assert_eq!((stats.processed, stats.dropped), (MORE_THAN_A_QUEUE + 1, Some(0)));
}

/// Ignored packets take no place in a queue.
#[test]
fn test_ignored_packets_do_not_fill_a_queue() {
    let (tx, _rx) = mpsc::channel();
    let (open, gate) = mpsc::channel::<()>();
    let (mut pool, counters) = pool(1, TestProcessor::gated(gate), &tx);
    pool.dispatch(packet(0, GATE));
    for _ in 0..MORE_THAN_A_QUEUE {
        assert!(pool.dispatch(packet(IGNORED, NOTHING)));
    }
    drop(open);
    pool.finish()
        .unwrap_or_else(|e| panic!("finish failed: {e}"));

    let stats = counters.snapshot();
    assert_accounted(&stats);
    assert_eq!((stats.ignored, stats.processed), (MORE_THAN_A_QUEUE, 1));
}

/// A capture of ignored packets only also stops once the result receiver is gone.
#[test]
fn test_dispatch_of_ignored_packets_reports_a_gone_receiver() {
    let (tx, rx) = mpsc::channel();
    drop(rx);
    let (mut pool, _) = pool(1, TestProcessor::new, &tx);
    pool.dispatch(packet(0, RESULT_A));
    wait_until(|| !pool.dispatch(packet(IGNORED, NOTHING)));
}

/// The reader does not wait for ever for a worker that is gone.
#[test]
fn test_a_worker_panic_ends_a_dispatch_that_waits() {
    let (tx, _rx) = mpsc::channel();
    let (mut pool, _) = pool(1, TestProcessor::new, &tx);
    pool.dispatch(packet(0, PANIC));
    wait_until(|| !pool.dispatch(packet(0, NOTHING)));
    assert_one_panic(&pool.finish());
}

#[test]
fn test_pool_rejects_counters_of_another_size() {
    let (tx, _rx) = mpsc::channel();
    let counters = Counters::new(&PROTOCOL, Some(workers(3)));
    let pool = WorkerPool::new(workers(2), TestProcessor::new, &tx, slice::from_ref(&counters));
    let started = pool.map(|_| ()).map_err(RunError::from);
    assert_io_error(&started, io::ErrorKind::InvalidInput);
}
