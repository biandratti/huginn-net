//! Parallel mode gives the same results and metrics as sequential mode, for every protocol.

use crate::stats::{read_pcap, write_pcap};
use huginn_net::huginn_net_tcp::shared::pool::RunError;
use huginn_net::{
    AnalysisConfig, AnalyzerStats, Database, HuginnNet, HuginnNetError, HuginnNetStats,
    InvalidConfig,
};
use std::ops::Range;
use std::path::Path;
use std::sync::{Arc, mpsc};

/// Copies of each connection, each one with its own client port.
const COPIES: u16 = 200;
const WORKERS: usize = 4;
/// A connection of each protocol, all of them over Ethernet and IPv4.
const CONNECTIONS: [&str; 3] = [
    "../pcap/macos_tcp_flags.pcap",
    "../pcap/http-simple-get.pcap",
    "../pcap/tls12.pcap",
];
/// After Ethernet and an IPv4 header without options.
const SOURCE_PORT: Range<usize> = 34..36;
const DESTINATION_PORT: Range<usize> = 36..38;

fn analyzer() -> HuginnNet {
    let database = Database::load_default().unwrap_or_else(|e| panic!("load the database: {e}"));
    HuginnNet::new(10_000)
        .unwrap_or_else(|e| panic!("invalid analyzer: {e}"))
        .with_database(Arc::new(database))
}

fn parallel(analyzer: HuginnNet, workers: usize) -> HuginnNet {
    analyzer
        .with_parallel(workers)
        .unwrap_or_else(|e| panic!("invalid workers: {e}"))
}

/// The results in text, sorted: workers end in any order.
fn run(mut analyzer: HuginnNet, path: &Path) -> (Vec<String>, HuginnNetStats) {
    let (sender, receiver) = mpsc::channel();
    analyzer
        .analyze_file(path, sender, None)
        .unwrap_or_else(|e| panic!("analysis of {} failed: {e}", path.display()));
    let mut results: Vec<_> = receiver
        .iter()
        .map(|result| format!("{result:?}"))
        .collect();
    results.sort_unstable();
    (results, analyzer.stats().snapshot())
}

/// The metrics of the whole analyzer, which are the same in both modes.
fn totals(stats: &HuginnNetStats) -> Vec<AnalyzerStats> {
    let mut totals: Vec<_> = stats.protocols().cloned().collect();
    for stats in &mut totals {
        stats.workers.clear();
    }
    totals
}

fn assert_same(analyzer: impl Fn() -> HuginnNet, path: &Path) -> HuginnNetStats {
    let (expected, sequential) = run(analyzer(), path);
    assert!(sequential.protocols().all(|stats| stats.workers.is_empty()));
    let (results, stats) = run(parallel(analyzer(), WORKERS), path);
    assert_eq!(results, expected, "{}", path.display());
    assert_eq!(totals(&stats), totals(&sequential), "{}", path.display());
    stats
}

#[test]
fn test_parallel_gives_the_same_as_sequential() {
    let mut copies = Vec::new();
    for (name, first_port) in CONNECTIONS.into_iter().zip([20_000u16, 30_000, 40_000]) {
        let packets = read_pcap(name);
        let Some((_, first)) = packets.first() else {
            panic!("{name} is empty");
        };
        let client = first[SOURCE_PORT].to_vec();
        for copy in 0..COPIES {
            let port = first_port.saturating_add(copy).to_be_bytes();
            for (timestamp, data) in &packets {
                let mut data = data.clone();
                for at in [SOURCE_PORT, DESTINATION_PORT] {
                    if data[at.clone()] == client {
                        data[at].copy_from_slice(&port);
                    }
                }
                copies.push((*timestamp, data));
            }
        }
    }
    let path = write_pcap("parallel", &copies);
    let stats = assert_same(analyzer, &path);
    let _ = std::fs::remove_file(&path);

    assert_eq!(stats.protocols().count(), 3);
    for stats in stats.protocols() {
        let name = stats.protocol;
        assert!(stats.results.iter().any(|r| r.count >= u64::from(COPIES)), "{stats}");
        assert_eq!(stats.errors, 0, "{name}");
        assert_eq!(stats.workers.len(), WORKERS, "{name}");
        assert!(stats.workers.iter().all(|worker| worker.processed > 0), "{stats}");
        let processed: u64 = stats.workers.iter().map(|worker| worker.processed).sum();
        assert_eq!(processed, stats.processed, "{name}");
    }
}

/// Also what is odd or broken: IPv6, tunnels, packets that are not TCP, messages cut off.
#[test]
fn test_every_capture_gives_the_same_in_parallel() {
    let files = std::fs::read_dir("../pcap").unwrap_or_else(|e| panic!("no captures: {e}"));
    let mut read = 0usize;
    for file in files {
        let path = file.unwrap_or_else(|e| panic!("no captures: {e}")).path();
        if path
            .extension()
            .is_some_and(|name| name == "pcap" || name == "pcapng")
        {
            assert_same(analyzer, &path);
            read = read.saturating_add(1);
        }
    }
    assert!(read > 20, "only {read} captures");
}

#[test]
fn test_every_request_is_read_in_parallel() {
    let all = || analyzer().with_all_http_requests();
    for name in ["http-keep-alive", "http2-requests"] {
        assert_same(all, Path::new(&format!("../pcap/{name}.pcap")));
    }
}

#[cfg(feature = "http-keylog")]
#[test]
fn test_https_is_read_in_parallel() {
    let path = "../pcap/keylog/tls13-firefox";
    let keylog = huginn_net::KeyLog::from_file(format!("{path}.keys"))
        .unwrap_or_else(|e| panic!("no key log: {e}"));
    let with_keylog = || analyzer().with_keylog(keylog.clone());
    let stats = assert_same(with_keylog, Path::new(&format!("{path}.pcap")));
    let requests = stats.http.iter().flat_map(|stats| &stats.results);
    let requests: Vec<_> = requests.map(|result| (result.kind, result.count)).collect();
    assert!(requests.contains(&("request", 1)), "{requests:?}");
}

/// The order of the methods does not matter.
#[test]
fn test_only_the_enabled_protocols_are_reported() {
    let only_http =
        || AnalysisConfig { tcp_enabled: false, tls_enabled: false, ..Default::default() };
    let with = |analyzer: HuginnNet| {
        analyzer
            .with_config(only_http())
            .unwrap_or_else(|e| panic!("invalid configuration: {e}"))
    };
    for analyzer in [parallel(with(analyzer()), 2), with(parallel(analyzer(), 2))] {
        let (_, stats) = run(analyzer, Path::new(CONNECTIONS[1]));
        let protocols: Vec<_> = stats.protocols().map(|stats| stats.protocol).collect();
        assert_eq!(protocols, ["http"]);
        assert!(stats.metrics().any(|metric| metric.worker == Some(1)));
    }
}

#[test]
fn test_no_workers_is_refused() {
    assert!(matches!(analyzer().with_parallel(0), Err(InvalidConfig::ZeroWorkers)));
}

#[test]
fn test_a_panic_of_a_worker_is_an_error_of_its_own() {
    let error = HuginnNetError::from(RunError::WorkerPanic(2));
    assert!(matches!(error, HuginnNetError::WorkerPanic(2)), "{error}");
}
