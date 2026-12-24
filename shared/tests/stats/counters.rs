//! Counter and `StatsHandle` tests.

use crate::lib::shared::stats::{Counter, Counters, DispatchSide, StatsHandle, WorkSide};
use std::num::NonZeroUsize;
use std::sync::Arc;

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

/// Each counter block owns its cache lines (128 bytes covers adjacent-line prefetch).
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
