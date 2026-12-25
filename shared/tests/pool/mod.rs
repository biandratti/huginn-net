//! `shared::pool` tests and their common helpers.

mod config;
mod route;
mod runner;
mod worker;

use crate::lib::shared::pool::ParallelConfig;
use crate::lib::shared::stats::{AnalyzerStats, ResultCount};
use std::io;
use std::time::Duration;

const LONG: Duration = Duration::from_secs(60);

fn parallel(workers: usize, queue_size: usize) -> ParallelConfig {
    ParallelConfig::new(workers)
        .and_then(|c| c.with_queue_size(queue_size))
        .unwrap_or_else(|e| panic!("invalid config: {e}"))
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
        .ignored
        .saturating_add(stats.processed)
        .saturating_add(dropped)
        .saturating_add(discarded);
    assert_eq!(
        stats.packets, accounted,
        "packets != ignored + processed + dropped + discarded: {stats}"
    );
    if let Some(pool) = &stats.pool {
        for w in &pool.workers {
            assert_eq!(w.queued, 0, "worker {} still has queued packets", w.id);
            assert_eq!(w.dispatched, w.processed.saturating_add(w.discarded), "worker {}", w.id);
        }
    }
}

fn assert_invalid_input(result: io::Result<()>) {
    match result {
        Err(e) => assert_eq!(e.kind(), io::ErrorKind::InvalidInput),
        Ok(()) => panic!("mismatched counters accepted"),
    }
}
