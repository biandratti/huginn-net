//! Metric catalog and `AnalyzerStats::metrics` tests.

use super::parallel_counters;
use crate::cases::support::{FLOW_METRICS, RESULT_KINDS};
use crate::lib::shared::stats::{CATALOG, Counters, PACKETS_IGNORED, RESULTS};
use std::collections::HashSet;

#[test]
fn test_catalog_names_are_unique_and_prefixed() {
    let mut names = HashSet::new();
    for descriptor in CATALOG {
        assert!(descriptor.name.starts_with("huginn_net."), "{}", descriptor.name);
        assert!(!descriptor.description.is_empty(), "{}", descriptor.name);
        assert!(!descriptor.unit.is_empty(), "{}", descriptor.name);
        assert!(names.insert(descriptor.name), "duplicate metric {}", descriptor.name);
    }
    assert!(CATALOG.iter().all(|descriptor| descriptor.monotonic));
}

#[test]
fn test_sequential_metrics() {
    let counters = Counters::new("test", &RESULT_KINDS, FLOW_METRICS, None);
    let work = &counters.first().work;
    work.processed.add(5);
    work.results[1].add(2);
    let metrics: Vec<_> = counters.snapshot().metrics().collect();
    // ignored, processed, filtered, errors, dropped, repeated, evicted, incomplete, undecrypted and one
    // results value per kind.
    assert_eq!(metrics.len(), 11);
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
    // The ignored packets. Per worker, the others: eight and one results value per kind.
    assert_eq!(metrics.len(), 19);
    let values = |name: &str| -> Vec<_> {
        let named = metrics.iter().filter(|m| m.name == name);
        named.map(|m| (m.worker, m.value)).collect()
    };
    assert_eq!(values("huginn_net.packets.dropped"), [(Some(0), 2), (Some(1), 1)]);
    assert_eq!(values("huginn_net.packets.repeated"), [(Some(0), 9), (Some(1), 1)]);
    assert_eq!(values("huginn_net.connections.evicted"), [(Some(0), 5), (Some(1), 3)]);
    assert_eq!(values("huginn_net.messages.incomplete"), [(Some(0), 2), (Some(1), 4)]);
    assert_eq!(values("huginn_net.connections.undecrypted"), [(Some(0), 3), (Some(1), 8)]);
    for metric in &metrics {
        let total = metric.name == PACKETS_IGNORED.name;
        assert_eq!(metric.worker.is_none(), total, "{}: {:?}", metric.name, metric.worker);
        assert!(CATALOG.iter().any(|d| d.name == metric.name), "{} not in catalog", metric.name);
    }
}
