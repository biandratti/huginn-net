//! Analyzer metrics in sequential and parallel mode.

use huginn_net_tcp::{
    AnalyzerStats, FilterConfig, HuginnNetTcp, HuginnNetTcpError, InvalidConfig, ParallelConfig,
    PortFilter, TcpAnalysisResult,
};
use pcap_file::pcap::PcapReader;
use std::fs::File;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, mpsc};
use std::thread;

/// One connection, with one result of each kind.
const PCAP: &str = "../pcap/macos_tcp_flags.pcap";

fn pcap_len() -> u64 {
    let file = File::open(PCAP).unwrap_or_else(|e| panic!("failed to open pcap: {e}"));
    let mut reader = PcapReader::new(file).unwrap_or_else(|e| panic!("failed to read pcap: {e}"));
    let mut packets = 0u64;
    while reader.next_packet().is_some() {
        packets = packets.saturating_add(1);
    }
    packets
}

fn run(analyzer: &mut HuginnNetTcp) -> Vec<TcpAnalysisResult> {
    let (sender, receiver) = mpsc::channel();
    analyzer
        .analyze_file(PCAP, sender, None)
        .unwrap_or_else(|e| panic!("analysis failed: {e}"));
    receiver.try_iter().collect()
}

fn parallel(workers: usize) -> ParallelConfig {
    ParallelConfig::new(workers).unwrap_or_else(|e| panic!("invalid config: {e}"))
}

/// Result counters match what was sent.
fn assert_results_match(stats: &AnalyzerStats, results: &[TcpAnalysisResult]) {
    // The results have a field for each kind, also in their text.
    let results: Vec<String> = results.iter().map(|r| format!("{r:?}")).collect();
    for counted in &stats.results {
        let field = format!("{}: Some(", counted.kind);
        let sent = results.iter().filter(|r| r.contains(&field)).count();
        assert_eq!(sent, 1, "{}", counted.kind);
        assert_eq!(counted.count, 1, "{}", counted.kind);
    }
}

#[test]
fn test_sequential_stats_account_for_every_packet() {
    let mut analyzer = HuginnNetTcp::new(1000).unwrap_or_else(|e| panic!("invalid analyzer: {e}"));
    let results = run(&mut analyzer);
    let stats = analyzer.stats().snapshot();

    assert_eq!(stats.protocol, "tcp");
    assert_eq!(stats.packets, pcap_len());
    assert_eq!(stats.processed, stats.packets);
    assert_eq!((stats.filtered, stats.errors), (0, 0));
    assert!(stats.pool.is_none());
    assert_results_match(&stats, &results);
}

#[test]
fn test_parallel_stats_account_for_every_packet() {
    let mut analyzer = HuginnNetTcp::new(1000)
        .unwrap_or_else(|e| panic!("invalid analyzer: {e}"))
        .with_parallel(parallel(2));
    let results = run(&mut analyzer);
    let stats = analyzer.stats().snapshot();

    let pool = stats
        .pool
        .as_ref()
        .unwrap_or_else(|| panic!("parallel stats without pool"));
    assert_eq!(pool.workers.len(), 2);
    assert_eq!(stats.packets, pcap_len());
    assert_eq!((pool.dispatched, pool.dropped, pool.discarded), (stats.packets, 0, 0));
    assert_eq!(stats.processed, stats.packets);
    assert_results_match(&stats, &results);
}

#[test]
fn test_filtered_packets_are_counted() {
    let filter = FilterConfig::new().with_port_filter(PortFilter::new().destination(1));
    let mut analyzer = HuginnNetTcp::new(1000)
        .unwrap_or_else(|e| panic!("invalid analyzer: {e}"))
        .with_filter(filter);
    let results = run(&mut analyzer);
    let stats = analyzer.stats().snapshot();

    assert!(results.is_empty());
    assert_eq!(stats.filtered, stats.processed);
    assert_eq!(stats.processed, pcap_len());
    assert!(stats.results.iter().all(|r| r.count == 0));
}

#[test]
fn test_counters_accumulate_over_runs() {
    for mut analyzer in [
        HuginnNetTcp::new(1000).unwrap_or_else(|e| panic!("invalid analyzer: {e}")),
        HuginnNetTcp::new(1000)
            .unwrap_or_else(|e| panic!("invalid analyzer: {e}"))
            .with_parallel(parallel(2)),
    ] {
        let first = run(&mut analyzer);
        let after_first = analyzer.stats().snapshot();
        let second = run(&mut analyzer);
        let after_second = analyzer.stats().snapshot();

        assert_eq!(first.len(), second.len(), "a second run reports the same results");
        assert_eq!(after_second.packets, after_first.packets.saturating_mul(2));
        assert_eq!(after_second.processed, after_first.processed.saturating_mul(2));
        for (first, second) in after_first.results.iter().zip(&after_second.results) {
            assert_eq!(second.count, first.count.saturating_mul(2), "{}", first.kind);
        }
    }
}

/// Live counters never go backwards and end at the final values.
#[test]
fn test_stats_readable_from_another_thread() {
    let mut analyzer = HuginnNetTcp::new(1000)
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
    assert_eq!(seen.packets, pcap_len().saturating_mul(RUNS));
}

#[test]
fn test_no_connections_is_refused() {
    assert!(matches!(HuginnNetTcp::new(0), Err(InvalidConfig::ZeroMaxConnections)));
    assert!(HuginnNetTcp::new(1).is_ok());
}

#[test]
fn test_invalid_parallel_config_converts_to_analyzer_error() {
    let error = match ParallelConfig::new(0) {
        Ok(_) => panic!("zero workers accepted"),
        Err(e) => HuginnNetTcpError::from(e),
    };
    assert!(matches!(error, HuginnNetTcpError::InvalidConfig(InvalidConfig::ZeroWorkers)));
}

/// What this crate does not count is not reported, not even as zero.
#[test]
fn test_only_what_is_counted_is_reported() {
    let analyzer = HuginnNetTcp::new(1000).unwrap_or_else(|e| panic!("invalid analyzer: {e}"));
    for analyzer in [
        analyzer,
        HuginnNetTcp::new(1000)
            .unwrap_or_else(|e| panic!("invalid analyzer: {e}"))
            .with_parallel(parallel(2)),
    ] {
        let stats = analyzer.stats().snapshot();
        let counted = (stats.repeated, stats.incomplete, stats.undecrypted);
        assert_eq!(counted, (Some(0), None, None));
    }
}
