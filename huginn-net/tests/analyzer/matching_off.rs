//! Without a database every result says that matching is disabled, not that nothing matched.

use huginn_net::output::FingerprintResult;
use huginn_net::{Database, HuginnNet, TcpMatchQuality};
use huginn_net_http::output::MatchQuality as HttpMatchQuality;
use std::sync::{Arc, mpsc};

/// A SYN, a SYN+ACK and the MTU of both hosts.
const TCP_PCAP: &str = "../pcap/macos_tcp_flags.pcap";
/// A request and its response.
const HTTP_PCAP: &str = "../pcap/http-simple-get.pcap";

fn database() -> Database {
    Database::load_default().unwrap_or_else(|e| panic!("load the database: {e}"))
}

fn run(analyzer: &mut HuginnNet, path: &str) -> Vec<FingerprintResult> {
    let (sender, receiver) = mpsc::channel();
    analyzer
        .analyze_file(path, sender, None)
        .unwrap_or_else(|e| panic!("analysis of {path} failed: {e}"));
    receiver.into_iter().collect()
}

/// Which of the results of both captures have matching disabled, in the order of the packets.
fn disabled(analyzer: &mut HuginnNet) -> Vec<(&'static str, bool)> {
    let mut found = Vec::new();
    for result in [TCP_PCAP, HTTP_PCAP]
        .into_iter()
        .flat_map(|path| run(analyzer, path))
    {
        let mut tcp = |kind, quality: &TcpMatchQuality| {
            found.push((kind, matches!(quality, TcpMatchQuality::Disabled)));
        };
        if let Some(syn) = &result.tcp_syn {
            tcp("syn", &syn.os_matched.quality);
        }
        if let Some(syn_ack) = &result.tcp_syn_ack {
            tcp("syn_ack", &syn_ack.os_matched.quality);
        }
        for mtu in [&result.tcp_client_mtu, &result.tcp_server_mtu]
            .into_iter()
            .flatten()
        {
            tcp("mtu", &mtu.link.quality);
        }
        let mut http = |kind, quality: &HttpMatchQuality| {
            found.push((kind, matches!(quality, HttpMatchQuality::Disabled)));
        };
        for request in &result.http_requests {
            http("request", &request.browser_matched.quality);
        }
        if let Some(response) = &result.http_response {
            http("response", &response.web_server_matched.quality);
        }
    }
    found
}

/// `expected` says whether every result must have matching disabled.
fn assert_disabled(analyzer: &mut HuginnNet, expected: bool) {
    let found = disabled(analyzer);
    for kind in ["syn", "syn_ack", "mtu", "request", "response"] {
        assert!(found.iter().any(|(name, _)| *name == kind), "no {kind} in the captures");
    }
    for (kind, disabled) in found {
        assert_eq!(disabled, expected, "{kind}");
    }
}

fn analyzer() -> HuginnNet {
    HuginnNet::new(1000).unwrap_or_else(|e| panic!("invalid analyzer: {e}"))
}

#[test]
fn test_with_a_database_nothing_is_disabled() {
    assert_disabled(&mut analyzer().with_database(Arc::new(database())), false);
}

#[test]
fn test_without_a_database_every_result_is_disabled() {
    assert_disabled(&mut analyzer(), true);
}
