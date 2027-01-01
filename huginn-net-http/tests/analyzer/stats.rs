//! Analyzer metrics.

use huginn_net_http::{
    AnalyzerStats, HttpAnalysisResult, HuginnNetHttp, HuginnNetHttpError, InvalidConfig,
    ParallelConfig,
};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, mpsc};
use std::thread;

const PCAP: &str = "../pcap/http-simple-get.pcap";
const PCAP_PACKETS: u64 = 16;

fn run(analyzer: &mut HuginnNetHttp) -> Vec<HttpAnalysisResult> {
    run_file(analyzer, PCAP)
}

fn run_file(analyzer: &mut HuginnNetHttp, path: &str) -> Vec<HttpAnalysisResult> {
    let (sender, receiver) = mpsc::channel();
    analyzer
        .analyze_file(path, sender, None)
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

fn assert_results_match(stats: &AnalyzerStats, results: &[HttpAnalysisResult]) {
    let sent = |has: fn(&HttpAnalysisResult) -> bool| {
        u64::try_from(results.iter().filter(|r| has(r)).count()).unwrap_or(u64::MAX)
    };
    assert_eq!(kind(stats, "request"), sent(|r| !r.http_requests.is_empty()));
    assert_eq!(kind(stats, "response"), sent(|r| r.http_response.is_some()));
}

#[test]
fn test_sequential_stats_account_for_every_packet() {
    let mut analyzer = HuginnNetHttp::new(1000).unwrap_or_else(|e| panic!("invalid analyzer: {e}"));
    let results = run(&mut analyzer);
    let stats = analyzer.stats().snapshot();

    assert_eq!(stats.protocol, "http");
    assert_eq!((stats.packets, stats.processed), (PCAP_PACKETS, PCAP_PACKETS));
    assert_eq!((stats.filtered, stats.errors), (0, 0));
    assert!(stats.pool.is_none());
    assert_eq!((kind(&stats, "request"), kind(&stats, "response")), (1, 1));
    assert_results_match(&stats, &results);
}

#[test]
fn test_parallel_stats_account_for_every_packet() {
    let mut analyzer = HuginnNetHttp::new(1000)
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

/// In both modes, even though each parallel run starts a fresh pool.
#[test]
fn test_counters_accumulate_over_runs() {
    for mut analyzer in [
        HuginnNetHttp::new(1000).unwrap_or_else(|e| panic!("invalid analyzer: {e}")),
        HuginnNetHttp::new(1000)
            .unwrap_or_else(|e| panic!("invalid analyzer: {e}"))
            .with_parallel(parallel(2)),
    ] {
        let first = run(&mut analyzer);
        let second = run(&mut analyzer);
        let stats = analyzer.stats().snapshot();

        assert_eq!(first.len(), second.len(), "a second run reports the same results");
        assert_eq!(stats.packets, PCAP_PACKETS.saturating_mul(2));
        assert_eq!(kind(&stats, "request"), 2);
    }
}

/// A handle taken before the run sees monotonic counters that end at the final values.
#[test]
fn test_stats_readable_from_another_thread() {
    let mut analyzer = HuginnNetHttp::new(1000)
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
    assert!(matches!(HuginnNetHttp::new(0), Err(InvalidConfig::ZeroMaxConnections)));
    assert!(HuginnNetHttp::new(1).is_ok());
}

#[test]
fn test_invalid_parallel_config_converts_to_analyzer_error() {
    let error = match ParallelConfig::new(0) {
        Ok(_) => panic!("zero workers accepted"),
        Err(e) => HuginnNetHttpError::from(e),
    };
    assert!(matches!(error, HuginnNetHttpError::InvalidConfig(InvalidConfig::ZeroWorkers)));
}

#[test]
fn test_every_request_is_an_option() {
    for (path, requests) in
        [("../pcap/http-keep-alive.pcap", 4), ("../pcap/http2-requests.pcap", 10)]
    {
        let new = || HuginnNetHttp::new(1000).unwrap_or_else(|e| panic!("invalid analyzer: {e}"));
        for (mut analyzer, expected) in [
            (new(), 1),
            (new().with_all_requests(), requests),
            (new().with_all_requests().with_parallel(parallel(2)), requests),
        ] {
            let results = run_file(&mut analyzer, path);
            let sent: usize = results.iter().map(|r| r.http_requests.len()).sum();
            assert_eq!(u64::try_from(sent), Ok(expected), "{path}");
            let stats = analyzer.stats().snapshot();
            assert_eq!((kind(&stats, "request"), stats.errors), (expected, 0), "{path}");
        }
    }
}

/// What this crate does not count is not reported, not even as zero.
#[test]
fn test_only_what_is_counted_is_reported() {
    let analyzer = HuginnNetHttp::new(1000).unwrap_or_else(|e| panic!("invalid analyzer: {e}"));
    for analyzer in [
        analyzer,
        HuginnNetHttp::new(1000)
            .unwrap_or_else(|e| panic!("invalid analyzer: {e}"))
            .with_parallel(parallel(2)),
    ] {
        let stats = analyzer.stats().snapshot();
        let counted = (stats.repeated, stats.incomplete, stats.undecrypted);
        assert_eq!(counted, (None, Some(0), cfg!(feature = "keylog").then_some(0)));
    }
}
