//! Analyzer metrics in sequential and parallel mode.

use huginn_net_tls::{
    AnalyzerStats, HuginnNetTls, HuginnNetTlsError, InvalidConfig, ParallelConfig, TlsClientOutput,
};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, mpsc};
use std::thread;

const PCAP: &str = "../pcap/sigalg-grease.pcap";
const PCAP_PACKETS: u64 = 37;

fn run(analyzer: &mut HuginnNetTls) -> Vec<TlsClientOutput> {
    let (sender, receiver) = mpsc::channel();
    analyzer
        .analyze_file(PCAP, sender, None)
        .unwrap_or_else(|e| panic!("analysis failed: {e}"));
    receiver.try_iter().collect()
}

fn kind(stats: &AnalyzerStats, kind: &str) -> u64 {
    stats
        .results
        .iter()
        .find(|r| r.kind == kind)
        .map_or(0, |r| r.count)
}

fn parallel(workers: usize) -> ParallelConfig {
    ParallelConfig::new(workers).unwrap_or_else(|e| panic!("invalid config: {e}"))
}

fn assert_results_match(stats: &AnalyzerStats, results: &[TlsClientOutput]) {
    let sent = u64::try_from(results.len()).unwrap_or(u64::MAX);
    assert_eq!(kind(stats, "client_hello"), sent);
}

#[test]
fn test_sequential_stats_account_for_every_packet() {
    let mut analyzer = HuginnNetTls::new(1000).unwrap_or_else(|e| panic!("invalid analyzer: {e}"));
    let results = run(&mut analyzer);
    let stats = analyzer.stats().snapshot();

    assert_eq!(stats.protocol, "tls");
    assert_eq!((stats.packets, stats.processed), (PCAP_PACKETS, PCAP_PACKETS));
    assert_eq!((stats.filtered, stats.errors), (0, 0));
    assert!(stats.pool.is_none());
    assert_eq!(kind(&stats, "client_hello"), 1);
    assert_results_match(&stats, &results);
}

#[test]
fn test_parallel_stats_account_for_every_packet() {
    let mut analyzer = HuginnNetTls::new(1000)
        .unwrap_or_else(|e| panic!("invalid analyzer: {e}"))
        .with_parallel(parallel(2));
    let results = run(&mut analyzer);
    let stats = analyzer.stats().snapshot();

    let pool = stats
        .pool
        .as_ref()
        .unwrap_or_else(|| panic!("parallel stats without pool"));
    assert_eq!(pool.workers.len(), 2);
    assert_eq!((pool.dispatched, pool.dropped, pool.discarded), (PCAP_PACKETS, 0, 0));
    assert_eq!(stats.processed, PCAP_PACKETS);
    assert_results_match(&stats, &results);
}

#[test]
fn test_counters_accumulate_over_runs() {
    for mut analyzer in [
        HuginnNetTls::new(1000).unwrap_or_else(|e| panic!("invalid analyzer: {e}")),
        HuginnNetTls::new(1000)
            .unwrap_or_else(|e| panic!("invalid analyzer: {e}"))
            .with_parallel(parallel(2)),
    ] {
        let first = run(&mut analyzer);
        let second = run(&mut analyzer);
        let stats = analyzer.stats().snapshot();

        assert_eq!(first.len(), second.len(), "a second run reports the same results");
        assert_eq!(stats.packets, PCAP_PACKETS.saturating_mul(2));
        assert_eq!(kind(&stats, "client_hello"), 2);
    }
}

/// Counters never go backwards and end at the final values.
#[test]
fn test_stats_readable_from_another_thread() {
    let mut analyzer = HuginnNetTls::new(1000)
        .unwrap_or_else(|e| panic!("invalid analyzer: {e}"))
        .with_parallel(parallel(2));
    let handle = analyzer.stats();
    let done = Arc::new(AtomicBool::new(false));
    let reader = {
        let done = Arc::clone(&done);
        thread::spawn(move || {
            let mut last = 0u64;
            while !done.load(Ordering::Relaxed) {
                let processed = handle.snapshot().processed;
                assert!(processed >= last, "processed went from {last} to {processed}");
                last = processed;
            }
            handle.snapshot()
        })
    };
    const RUNS: u64 = 20;
    for _ in 0..RUNS {
        run(&mut analyzer);
    }
    done.store(true, Ordering::Relaxed);
    let seen = reader
        .join()
        .unwrap_or_else(|_| panic!("reader thread panicked"));

    assert_eq!(seen, analyzer.stats().snapshot());
    assert_eq!(seen.packets, PCAP_PACKETS.saturating_mul(RUNS));
}

#[test]
fn test_no_connections_is_refused() {
    assert!(matches!(HuginnNetTls::new(0), Err(InvalidConfig::ZeroMaxConnections)));
    assert!(HuginnNetTls::new(1).is_ok());
}

#[test]
fn test_invalid_parallel_config_converts_to_analyzer_error() {
    let error = match ParallelConfig::new(0) {
        Ok(_) => panic!("zero workers accepted"),
        Err(e) => HuginnNetTlsError::from(e),
    };
    assert!(matches!(error, HuginnNetTlsError::InvalidConfig(InvalidConfig::ZeroWorkers)));
}

/// What this crate does not count is not reported, not even as zero.
#[test]
fn test_only_what_is_counted_is_reported() {
    let analyzer = HuginnNetTls::new(1000).unwrap_or_else(|e| panic!("invalid analyzer: {e}"));
    for analyzer in [
        analyzer,
        HuginnNetTls::new(1000)
            .unwrap_or_else(|e| panic!("invalid analyzer: {e}"))
            .with_parallel(parallel(2)),
    ] {
        let stats = analyzer.stats().snapshot();
        let counted = (stats.repeated, stats.incomplete, stats.undecrypted);
        assert_eq!(counted, (None, Some(0), None));
    }
}
