//! Packets split by a real router give what they gave before it.

use huginn_net::{FingerprintResult, HuginnNet, HuginnNetStats};
use std::sync::mpsc;

/// The requests, responses and ClientHellos of `path`. Not the TCP signatures: the router changes the
/// TTL.
fn analyze(path: &str, workers: Option<usize>) -> (Vec<String>, HuginnNetStats) {
    let mut analyzer = HuginnNet::new(100).unwrap_or_else(|e| panic!("{e}"));
    if let Some(workers) = workers {
        analyzer = analyzer
            .with_parallel(workers)
            .unwrap_or_else(|e| panic!("{e}"));
    }
    let (sender, receiver) = mpsc::channel();
    analyzer
        .analyze_file(path, sender, None)
        .unwrap_or_else(|e| panic!("{path}: {e}"));
    let mut results: Vec<String> = receiver.iter().flat_map(printed).collect();
    results.sort_unstable();
    (results, analyzer.stats().snapshot())
}

fn printed(result: FingerprintResult) -> Vec<String> {
    let mut printed: Vec<String> = result
        .http_requests
        .iter()
        .map(|request| format!("{request:?}"))
        .collect();
    printed.extend(result.http_response.map(|response| format!("{response:?}")));
    printed.extend(result.tls_client.map(|client| format!("{client:?}")));
    printed
}

/// A request and a ClientHello, each one in three fragments.
#[test]
fn test_packets_split_by_a_router() {
    let (before, whole) = analyze("../pcap/ip-fragments-before.pcap", None);
    // The request and the response, and the ClientHello.
    assert_eq!(before.len(), 3);
    for workers in [None, Some(4)] {
        let (after, split) = analyze("../pcap/ip-fragments.pcap", workers);
        assert_eq!(after, before, "{workers:?}");
        for (split, whole) in split.protocols().zip(whole.protocols()) {
            assert_eq!((split.packets, split.errors), (whole.packets, 0), "{split}");
        }
    }
}
