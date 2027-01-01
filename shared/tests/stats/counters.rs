//! Counter and `StatsHandle` tests.

use super::KINDS;
use crate::cases::support::{FLOW_METRICS, RESULT_KINDS};
use crate::lib::shared::stats::{
    Counter, Counters, DispatchSide, MAX_RESULT_KINDS, ResultKind, ResultKinds, StatsHandle,
    WorkSide,
};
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
    let counters = Counters::new("test", &RESULT_KINDS, FLOW_METRICS, None);
    assert_eq!(counters.protocol(), "test");
    assert!(!counters.is_parallel());
    assert_eq!(counters.workers().count(), 1);
}

#[test]
fn test_parallel_counters_shape() {
    let counters = Counters::new("test", &KINDS, FLOW_METRICS, NonZeroUsize::new(3));
    assert!(counters.is_parallel());
    assert_eq!(counters.workers().count(), 3);
}

#[test]
fn test_stats_handle_reads_live_counters() {
    let counters = Counters::new("test", &KINDS, FLOW_METRICS, None);
    let handle = StatsHandle::new(Arc::clone(&counters));
    let copy = handle.clone();
    assert_eq!(handle.snapshot().processed, 0);
    counters.first().work.processed.add(7);
    assert_eq!(copy.snapshot().processed, 7);
}

/// The names and the counts of a result are in the same order.
#[test]
fn test_result_kinds_count() {
    assert_eq!(RESULT_KINDS.names().collect::<Vec<_>>(), ["a", "b"]);
    assert_eq!(RESULT_KINDS.count(&vec![1, 0, 1]), [1, 2, 0, 0, 0, 0, 0, 0]);
}

/// More kinds than counters would lose results.
#[test]
#[should_panic(expected = "too many kinds of results")]
fn test_too_many_result_kinds_are_refused() {
    static KINDS: [ResultKind<()>; MAX_RESULT_KINDS + 1] = [("a", |()| 1); MAX_RESULT_KINDS + 1];
    let _ = ResultKinds::new(&KINDS);
}
