//! Snapshot values and text output tests.

use super::parallel_counters;
use crate::lib::shared::stats::{Counters, MAX_RESULT_KINDS, ResultCount};

fn results(stats: &[ResultCount]) -> Vec<(&'static str, u64)> {
    stats.iter().map(|r| (r.kind, r.count)).collect()
}

#[test]
fn test_sequential_snapshot() {
    let counters = Counters::new("test", &["a", "b"], None);
    let Some(block) = counters.worker(0) else {
        panic!("block 0 missing")
    };
    counters.ignored().add(4);
    block.work.processed.add(5);
    block.work.filtered.add(1);
    block.work.errors.add(2);
    block.work.evicted.add(6);
    block.work.results[1].add(3);

    let stats = counters.snapshot();
    assert_eq!(stats.protocol, "test");
    assert_eq!(stats.packets, 9, "packets = ignored + processed");
    assert_eq!(stats.ignored, 4);
    assert_eq!(stats.processed, 5);
    assert_eq!(stats.filtered, 1);
    assert_eq!(stats.errors, 2);
    assert_eq!(stats.evicted, 6);
    assert_eq!(results(&stats.results), vec![("a", 0), ("b", 3)]);
    assert!(stats.pool.is_none());
}

#[test]
fn test_parallel_snapshot() {
    let stats = parallel_counters().snapshot();
    assert_eq!(stats.packets, 22, "packets = ignored + dispatched + dropped");
    assert_eq!(stats.ignored, 7);
    assert_eq!(stats.processed, 11);
    assert_eq!(stats.filtered, 1);
    assert_eq!(stats.errors, 0);
    assert_eq!(stats.evicted, 8, "of both workers");
    assert_eq!(results(&stats.results), vec![("a", 4)]);

    let Some(pool) = stats.pool else {
        panic!("parallel stats without pool")
    };
    assert_eq!((pool.dispatched, pool.dropped, pool.discarded), (13, 2, 1));
    assert_eq!(pool.workers.len(), 2);
    let (w0, w1) = (&pool.workers[0], &pool.workers[1]);
    assert_eq!(w0.id, 0);
    assert_eq!(w0.queued, 3, "queued = dispatched - processed - discarded");
    assert_eq!(results(&w0.results), vec![("a", 4)]);
    assert_eq!(w1.id, 1);
    assert_eq!(w1.queued, 0, "queued saturates at zero");
}

#[test]
fn test_result_kinds_past_the_limit_are_not_counted() {
    const KINDS: &[&str] = &["k0", "k1", "k2", "k3", "k4", "k5", "k6", "k7", "k8"];
    let counters = Counters::new("test", KINDS, None);
    assert_eq!(counters.snapshot().results.len(), MAX_RESULT_KINDS);
}

#[test]
fn test_sequential_display() {
    let counters = Counters::new("test", &["a", "b"], None);
    if let Some(block) = counters.worker(0) {
        block.work.processed.add(5);
        block.work.filtered.add(1);
        block.work.errors.add(1);
        block.work.results[0].add(2);
        block.work.results[1].add(1);
    }
    assert_eq!(
        counters.snapshot().to_string(),
        "test: packets=5 ignored=0 processed=5 filtered=1 errors=1 evicted=0 results[a=2 b=1]"
    );
}

#[test]
fn test_parallel_display() {
    let expected = "test: packets=22 ignored=7 processed=11 filtered=1 errors=0 evicted=8 results[a=4] \
                    dispatched=13 dropped=2 discarded=1\n  \
                    worker 0: queued=3 dispatched=10 dropped=2 discarded=1 processed=6 \
                    filtered=1 errors=0 evicted=5 results[a=4]\n  \
                    worker 1: queued=0 dispatched=3 dropped=0 discarded=0 processed=5 \
                    filtered=0 errors=0 evicted=3 results[a=0]";
    assert_eq!(parallel_counters().snapshot().to_string(), expected);
}
