//! `shared::pool` tests and their common helpers.

mod config;
mod readers;
mod route;
mod runner;
mod worker;

use crate::lib::shared::pool::worker_count;
use crate::lib::shared::stats::{AnalyzerStats, ResultCount};
use std::io;
use std::num::NonZeroUsize;

fn workers(workers: usize) -> NonZeroUsize {
    worker_count(workers).unwrap_or_else(|e| panic!("invalid number of workers: {e}"))
}

fn counts(results: &[ResultCount]) -> Vec<(&'static str, u64)> {
    results.iter().map(|r| (r.kind, r.count)).collect()
}

/// Every packet read is accounted for once a run has ended.
fn assert_accounted(stats: &AnalyzerStats) {
    assert_eq!(stats.packets, stats.ignored.saturating_add(stats.processed), "{stats}");
    if !stats.workers.is_empty() {
        let processed: u64 = stats.workers.iter().map(|w| w.processed).sum();
        assert_eq!(stats.processed, processed, "{stats}");
    }
}

fn assert_invalid_input(result: io::Result<()>) {
    match result {
        Err(e) => assert_eq!(e.kind(), io::ErrorKind::InvalidInput),
        Ok(()) => panic!("mismatched counters accepted"),
    }
}
