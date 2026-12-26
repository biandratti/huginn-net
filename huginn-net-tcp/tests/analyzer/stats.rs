//! Analyzer statistics in sequential and parallel mode.

use huginn_net_tcp::{
    AnalyzerStats, FilterConfig, HuginnNetTcp, HuginnNetTcpError, InvalidConfig, ParallelConfig,
    PortFilter, TcpAnalysisResult,
};
use pcap_file::pcap::PcapReader;
use std::fs::File;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, mpsc};
use std::thread;

const PCAP: &str = "../pcap/http-simple-get.pcap";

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
        .analyze_pcap(PCAP, sender, None)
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

/// Result counters match what was sent.
fn assert_results_match(stats: &AnalyzerStats, results: &[TcpAnalysisResult]) {
    let sent = |has: fn(&TcpAnalysisResult) -> bool| {
        u64::try_from(results.iter().filter(|r| has(r)).count()).unwrap_or(u64::MAX)
    };
    assert_eq!(kind(stats, "syn"), sent(|r| r.syn.is_some()));
    assert_eq!(kind(stats, "syn_ack"), sent(|r| r.syn_ack.is_some()));
    assert_eq!(kind(stats, "client_mtu"), sent(|r| r.client_mtu.is_some()));
    assert_eq!(kind(stats, "server_mtu"), sent(|r| r.server_mtu.is_some()));
    assert_eq!(kind(stats, "client_uptime"), sent(|r| r.client_uptime.is_some()));
    assert_eq!(kind(stats, "server_uptime"), sent(|r| r.server_uptime.is_some()));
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
    assert!(kind(&stats, "syn") > 0);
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
        assert_eq!(kind(&after_second, "syn"), kind(&after_first, "syn").saturating_mul(2));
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
