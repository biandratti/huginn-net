//! `shared::stats` tests and their common helpers.

mod counters;
mod metrics;
mod snapshot;

use crate::cases::support::FLOW_METRICS;
use crate::lib::shared::stats::{Counters, FlowCounts, ResultKinds};
use std::num::NonZeroUsize;
use std::sync::Arc;

/// Only the kind `a`.
const KINDS: ResultKinds<()> = ResultKinds::new(&[("a", |()| 1)]);

/// Two workers with known values. Worker 1 has processed > dispatched, as seen mid-run.
fn parallel_counters() -> Arc<Counters> {
    let counters = Counters::new("test", &KINDS, FLOW_METRICS, NonZeroUsize::new(2));
    counters.ignored().add(7);
    let mut workers = counters.workers();
    let (Some(w0), Some(w1)) = (workers.next(), workers.next()) else {
        panic!("a worker is missing")
    };
    w0.dispatch.dispatched.add(10);
    w0.dispatch.dropped.add(2);
    w0.work.processed.add(6);
    w0.work.discarded.add(1);
    w0.work.filtered.add(1);
    w0.work
        .add_flows(FlowCounts { repeated: 9, evicted: 5, incomplete: 2, undecrypted: 3 });
    w0.work.results[0].add(4);
    w1.dispatch.dispatched.add(3);
    w1.work.processed.add(5);
    w1.work
        .add_flows(FlowCounts { repeated: 1, evicted: 3, incomplete: 4, undecrypted: 8 });
    drop(workers);
    counters
}
