//! Snapshot values and text output tests.

use super::parallel_counters;
use crate::cases::support::{PROTOCOL, RESULT_KINDS};
use crate::lib::shared::stats::{Counters, FlowCounts, FlowMetric, Protocol, ResultCount};
use std::num::NonZeroUsize;

fn results(stats: &[ResultCount]) -> Vec<(&'static str, u64)> {
    stats.iter().map(|r| (r.kind, r.count)).collect()
}

#[test]
fn test_sequential_snapshot() {
    let counters = Counters::new(&PROTOCOL, None);
    let block = counters.first();
    counters.first().read.ignored.add(4);
    counters.first().read.dropped.add(Some(3));
    block.work.processed.add(5);
    block.work.filtered.add(1);
    block.work.errors.add(2);
    block
        .work
        .add_flows(FlowCounts { repeated: 7, evicted: 6, incomplete: 8, undecrypted: 9 });
    block.work.results[1].add(3);

    let stats = counters.snapshot();
    assert_eq!(stats.protocol, "test");
    assert_eq!(stats.packets, 9, "packets = ignored + processed");
    assert_eq!((stats.ignored, stats.dropped), (4, Some(3)));
    assert_eq!(stats.processed, 5);
    assert_eq!(stats.filtered, 1);
    assert_eq!(stats.errors, 2);
    assert_eq!((stats.repeated, stats.evicted), (Some(7), 6));
    assert_eq!((stats.incomplete, stats.undecrypted), (Some(8), Some(9)));
    assert_eq!(results(&stats.results), vec![("a", 0), ("b", 3)]);
    assert!(stats.workers.is_empty());
}

#[test]
fn test_parallel_snapshot() {
    let stats = parallel_counters().snapshot();
    assert_eq!(stats.packets, 18, "packets = ignored + processed");
    assert_eq!((stats.ignored, stats.dropped), (7, Some(3)));
    assert_eq!(stats.processed, 11);
    assert_eq!(stats.filtered, 1);
    assert_eq!(stats.errors, 0);
    let flows = (stats.repeated, stats.evicted, stats.incomplete, stats.undecrypted);
    assert_eq!(flows, (Some(10), 8, Some(6), Some(11)), "of both workers");
    assert_eq!(results(&stats.results), vec![("a", 4)]);

    let [w0, w1] = stats.workers.as_slice() else {
        panic!("not two workers: {stats}")
    };
    assert_eq!((w0.id, w0.dropped, w0.processed), (0, Some(2), 6));
    assert_eq!(results(&w0.results), vec![("a", 4)]);
    assert_eq!((w1.id, w1.dropped, w1.processed), (1, Some(1), 5));
}

#[test]
fn test_sequential_display() {
    let counters = Counters::new(&PROTOCOL, None);
    let work = &counters.first().work;
    work.processed.add(5);
    work.filtered.add(1);
    work.errors.add(1);
    work.results[0].add(2);
    work.results[1].add(1);
    assert_eq!(
        counters.snapshot().to_string(),
        "test: packets=5 ignored=0 processed=5 filtered=1 errors=1 dropped=0 repeated=0 evicted=0 \
         incomplete=0 undecrypted=0 results[a=2 b=1]"
    );
}

#[test]
fn test_parallel_display() {
    let expected = "test: packets=18 ignored=7 processed=11 filtered=1 errors=0 dropped=3 \
                    repeated=10 evicted=8 incomplete=6 undecrypted=11 results[a=4]\n  \
                    worker 0: dropped=2 processed=6 filtered=1 errors=0 repeated=9 evicted=5 \
                    incomplete=2 undecrypted=3 results[a=4]\n  \
                    worker 1: dropped=1 processed=5 filtered=0 errors=0 repeated=1 evicted=3 \
                    incomplete=4 undecrypted=8 results[a=0]";
    assert_eq!(parallel_counters().snapshot().to_string(), expected);
}

/// What is not counted is not a zero.
#[test]
fn test_only_the_metrics_of_the_protocol_are_reported() {
    let every = [
        (FlowMetric::Repeated, "huginn_net.packets.repeated", " repeated=7"),
        (FlowMetric::Incomplete, "huginn_net.messages.incomplete", " incomplete=7"),
        (FlowMetric::Undecrypted, "huginn_net.connections.undecrypted", " undecrypted=7"),
    ];
    let counted: [&[FlowMetric]; 4] = [
        &[],
        &[FlowMetric::Repeated],
        &[FlowMetric::Incomplete],
        &[FlowMetric::Incomplete, FlowMetric::Undecrypted],
    ];
    let workers = [None, NonZeroUsize::new(2)];
    for (metrics, workers) in counted.iter().flat_map(|m| workers.map(|w| (*m, w))) {
        let counters = Counters::new(
            &Protocol { name: "test", result_kinds: RESULT_KINDS, flow_metrics: metrics },
            workers,
        );
        counters.first().work.add_flows(FlowCounts {
            repeated: 7,
            evicted: 6,
            incomplete: 7,
            undecrypted: 7,
        });
        let stats = counters.snapshot();
        let value = |metric| metrics.contains(&metric).then_some(7);
        assert_eq!(stats.repeated, value(FlowMetric::Repeated));
        assert_eq!(stats.incomplete, value(FlowMetric::Incomplete));
        assert_eq!(stats.undecrypted, value(FlowMetric::Undecrypted));
        assert_eq!(stats.evicted, 6);
        for (metric, name, text) in every {
            let is_counted = metrics.contains(&metric);
            assert_eq!(stats.metrics().any(|m| m.name == name), is_counted, "{name}");
            assert_eq!(stats.to_string().contains(text), is_counted, "{stats}");
        }
    }
}

#[test]
fn test_packets_dropped_are_left_out_if_they_are_not_known() {
    for workers in [None, NonZeroUsize::new(2)] {
        let counters = Counters::new(&PROTOCOL, workers);
        counters.add_dropped(Some(2));
        counters.add_dropped(None);
        let stats = counters.snapshot();
        assert_eq!(stats.dropped, None);
        assert!(!stats.to_string().contains("dropped"), "{stats}");
        assert!(
            stats
                .metrics()
                .all(|m| m.name != "huginn_net.packets.dropped")
        );
    }
}
