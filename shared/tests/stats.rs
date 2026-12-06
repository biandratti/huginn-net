use crate::lib::shared::stats::{
    CATALOG, Counter, Counters, DispatchSide, MAX_RESULT_KINDS, QUEUE_DEPTH, RESULTS, ResultCount,
    StatsHandle, WorkSide,
};
use std::collections::HashSet;
use std::num::NonZeroUsize;
use std::sync::Arc;

fn results(stats: &[ResultCount]) -> Vec<(&'static str, u64)> {
    stats.iter().map(|r| (r.kind, r.count)).collect()
}

/// Two workers with known values. Worker 1 reads as processed > dispatched, which a snapshot
/// taken during a run can see.
fn parallel_counters() -> Arc<Counters> {
    let counters = Counters::new("test", &["a"], NonZeroUsize::new(2));
    let Some(w0) = counters.worker(0) else {
        panic!("worker 0 missing")
    };
    w0.dispatch.dispatched.add(10);
    w0.dispatch.dropped.add(2);
    w0.work.processed.add(6);
    w0.work.discarded.add(1);
    w0.work.filtered.add(1);
    w0.work.results[0].add(4);
    let Some(w1) = counters.worker(1) else {
        panic!("worker 1 missing")
    };
    w1.dispatch.dispatched.add(3);
    w1.work.processed.add(5);
    counters
}

#[test]
fn test_counter_add_incr_get() {
    let counter = Counter::default();
    assert_eq!(counter.get(), 0);
    counter.incr();
    counter.add(41);
    assert_eq!(counter.get(), 42);
    counter.add(u64::MAX);
    assert_eq!(counter.get(), u64::MAX, "a counter saturates instead of wrapping");
}

/// The capture thread and the worker write different blocks; each block must own its cache
/// lines (128 bytes covers adjacent-line prefetch).
#[test]
fn test_counter_blocks_are_cache_line_aligned() {
    assert!(align_of::<DispatchSide>() >= 128);
    assert!(align_of::<WorkSide>() >= 128);
}

#[test]
fn test_sequential_counters_shape() {
    let counters = Counters::new("test", &["a", "b"], None);
    assert_eq!(counters.protocol(), "test");
    assert!(!counters.is_parallel());
    assert_eq!(counters.worker_count(), 1);
    assert!(counters.worker(0).is_some());
    assert!(counters.worker(1).is_none());
}

#[test]
fn test_parallel_counters_shape() {
    let counters = Counters::new("test", &["a"], NonZeroUsize::new(3));
    assert!(counters.is_parallel());
    assert_eq!(counters.worker_count(), 3);
    assert!(counters.worker(2).is_some());
    assert!(counters.worker(3).is_none());
}

#[test]
fn test_sequential_snapshot() {
    let counters = Counters::new("test", &["a", "b"], None);
    let Some(block) = counters.worker(0) else {
        panic!("block 0 missing")
    };
    block.work.processed.add(5);
    block.work.filtered.add(1);
    block.work.errors.add(2);
    block.work.results[1].add(3);

    let stats = counters.snapshot();
    assert_eq!(stats.protocol, "test");
    assert_eq!(stats.packets, 5, "sequential mode reads every packet it processes");
    assert_eq!(stats.processed, 5);
    assert_eq!(stats.filtered, 1);
    assert_eq!(stats.errors, 2);
    assert_eq!(results(&stats.results), vec![("a", 0), ("b", 3)]);
    assert!(stats.pool.is_none());
}

#[test]
fn test_parallel_snapshot() {
    let stats = parallel_counters().snapshot();
    assert_eq!(stats.packets, 15, "packets = dispatched + dropped");
    assert_eq!(stats.processed, 11);
    assert_eq!(stats.filtered, 1);
    assert_eq!(stats.errors, 0);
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
fn test_stats_handle_reads_live_counters() {
    let counters = Counters::new("test", &["a"], None);
    let handle = StatsHandle::new(Arc::clone(&counters));
    let copy = handle.clone();
    assert_eq!(handle.snapshot().processed, 0);
    if let Some(block) = counters.worker(0) {
        block.work.processed.add(7);
    }
    assert_eq!(copy.snapshot().processed, 7);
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
        "test: packets=5 processed=5 filtered=1 errors=1 results[a=2 b=1]"
    );
}

#[test]
fn test_parallel_display() {
    let expected = "test: packets=15 processed=11 filtered=1 errors=0 results[a=4] \
                    dispatched=13 dropped=2 discarded=1\n  \
                    worker 0: queued=3 dispatched=10 dropped=2 discarded=1 processed=6 \
                    filtered=1 errors=0 results[a=4]\n  \
                    worker 1: queued=0 dispatched=3 dropped=0 discarded=0 processed=5 \
                    filtered=0 errors=0 results[a=0]";
    assert_eq!(parallel_counters().snapshot().to_string(), expected);
}

#[test]
fn test_catalog_names_are_unique_and_prefixed() {
    let mut names = HashSet::new();
    for descriptor in CATALOG {
        assert!(descriptor.name.starts_with("huginn_net."), "{}", descriptor.name);
        assert!(!descriptor.description.is_empty(), "{}", descriptor.name);
        assert!(!descriptor.unit.is_empty(), "{}", descriptor.name);
        assert!(names.insert(descriptor.name), "duplicate metric {}", descriptor.name);
    }
    const { assert!(!QUEUE_DEPTH.monotonic, "queue depth is a gauge") };
    const { assert!(RESULTS.monotonic) };
}

#[test]
fn test_sequential_metrics() {
    let counters = Counters::new("test", &["a", "b"], None);
    if let Some(block) = counters.worker(0) {
        block.work.processed.add(5);
        block.work.results[1].add(2);
    }
    let metrics: Vec<_> = counters.snapshot().metrics().collect();
    // processed, filtered, errors and one results value per kind.
    assert_eq!(metrics.len(), 5);
    for metric in &metrics {
        assert_eq!(metric.protocol, "test");
        assert_eq!(metric.worker, None);
        assert!(CATALOG.iter().any(|d| d.name == metric.name), "{} not in catalog", metric.name);
    }
    let processed = metrics
        .iter()
        .find(|m| m.name == "huginn_net.packets.processed");
    assert_eq!(processed.map(|m| m.value), Some(5));
    let b = metrics
        .iter()
        .find(|m| m.name == RESULTS.name && m.result == Some("b"));
    assert_eq!(b.map(|m| m.value), Some(2));
}

#[test]
fn test_parallel_metrics() {
    let metrics: Vec<_> = parallel_counters().snapshot().metrics().collect();
    // Per worker: seven packet and queue values plus one results value per kind.
    assert_eq!(metrics.len(), 16);
    for metric in &metrics {
        assert!(metric.worker.is_some(), "{} without worker", metric.name);
        assert!(CATALOG.iter().any(|d| d.name == metric.name), "{} not in catalog", metric.name);
    }
    let depth = metrics
        .iter()
        .find(|m| m.name == QUEUE_DEPTH.name && m.worker == Some(0));
    assert_eq!(depth.map(|m| (m.value, m.monotonic)), Some((3, false)));
}
