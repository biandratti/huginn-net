//! Without a matcher every result says that matching is disabled, not that nothing matched.

use huginn_net::output::FingerprintResult;
use huginn_net::{AnalysisConfig, Database, HuginnNet, TcpMatchQuality};
use huginn_net_http::output::MatchQuality as HttpMatchQuality;
use std::sync::mpsc;

/// A SYN, a SYN+ACK and the MTU of both hosts.
const TCP_PCAP: &str = "../pcap/macos_tcp_flags.pcap";
/// A request and its response.
const HTTP_PCAP: &str = "../pcap/http-simple-get.pcap";

fn database() -> Database {
    Database::load_default().unwrap_or_else(|e| panic!("load the database: {e}"))
}

fn run(analyzer: &mut HuginnNet<'_>, path: &str) -> Vec<FingerprintResult> {
    let (sender, receiver) = mpsc::channel();
    analyzer
        .analyze_file(path, sender, None)
        .unwrap_or_else(|e| panic!("analysis of {path} failed: {e}"));
    receiver.into_iter().collect()
}

/// Which of the results of both captures have matching disabled, in the order of the packets.
fn disabled(analyzer: &mut HuginnNet<'_>) -> Vec<(&'static str, bool)> {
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

/// `tcp` and `http` say whether the results of each one must have matching disabled.
fn assert_disabled(analyzer: &mut HuginnNet<'_>, tcp: bool, http: bool) {
    let found = disabled(analyzer);
    for kind in ["syn", "syn_ack", "mtu", "request", "response"] {
        assert!(found.iter().any(|(name, _)| *name == kind), "no {kind} in the captures");
    }
    for (kind, disabled) in found {
        let expected = if matches!(kind, "request" | "response") {
            http
        } else {
            tcp
        };
        assert_eq!(disabled, expected, "{kind}");
    }
}

#[test]
fn test_with_the_matchers_nothing_is_disabled() {
    let database = database();
    let mut analyzer = HuginnNet::new(Some(&database), 1000, None)
        .unwrap_or_else(|e| panic!("invalid analyzer: {e}"));
    assert_disabled(&mut analyzer, false, false);
}

#[test]
fn test_matcher_enabled_off_disables_every_result() {
    let config = AnalysisConfig { matcher_enabled: false, ..Default::default() };
    let mut analyzer = HuginnNet::new(None, 1000, Some(config))
        .unwrap_or_else(|e| panic!("invalid analyzer: {e}"));
    assert_disabled(&mut analyzer, true, true);
}

/// The matchers are public: one can be taken out.
#[test]
fn test_a_matcher_taken_out_disables_only_its_protocol() {
    let database = database();
    let analyzer = || {
        HuginnNet::new(Some(&database), 1000, None)
            .unwrap_or_else(|e| panic!("invalid analyzer: {e}"))
    };
    let mut without_tcp = analyzer();
    without_tcp.tcp_matcher = None;
    assert_disabled(&mut without_tcp, true, false);

    let mut without_http = analyzer();
    without_http.http_matcher = None;
    assert_disabled(&mut without_http, false, true);
}
