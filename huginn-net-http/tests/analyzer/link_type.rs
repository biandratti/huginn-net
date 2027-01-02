//! The same traffic gives the same results however it was captured.

use crate::captures::{over_ipv6, same_traffic, with_header};
use huginn_net_http::{FilterConfig, HuginnNetHttp, PortFilter};
use pcap_file::DataLink;
use std::sync::mpsc;

const SOURCE_PCAP: &str = "../pcap/http-simple-get.pcap";

/// Printed results of `path`.
fn analyze(path: &str, filter: FilterConfig) -> Result<Vec<String>, String> {
    let (sender, receiver) = mpsc::channel();
    HuginnNetHttp::new(100)
        .map_err(|e| e.to_string())?
        .with_filter(filter)
        .analyze_file(path, sender, None)
        .map_err(|e| e.to_string())?;
    Ok(receiver
        .try_iter()
        .filter_map(|r| {
            let request = r.http_requests.first().map(|r| r.to_string());
            request.or(r.http_response.map(|r| r.to_string()))
        })
        .collect())
}

fn only(port: u16) -> FilterConfig {
    FilterConfig::new().with_port_filter(PortFilter::new().destination(port).both_directions())
}

#[test]
fn test_every_capture_gives_the_same_results() {
    // The filter reads the same packets.
    let expected = analyze(SOURCE_PCAP, only(80));
    assert!(matches!(&expected, Ok(results) if !results.is_empty()), "{expected:?}");
    for (name, capture) in same_traffic(SOURCE_PCAP) {
        assert_eq!(analyze(capture.path(), only(80)), expected, "{name}");
        assert_eq!(analyze(capture.path(), only(1)), Ok(Vec::new()), "{name}, filtered");
    }
}

#[test]
fn test_ipv6_extension_headers_are_read() {
    let results = |extensions| {
        analyze(over_ipv6(SOURCE_PCAP, extensions).path(), only(80))
            .unwrap_or_else(|e| panic!("{e}"))
    };
    let expected = results(false);
    assert!(!expected.is_empty());
    assert_eq!(results(true), expected);
}

/// An error, not an analysis without results.
#[test]
fn test_unsupported_link_type_is_an_error() {
    let capture = with_header(SOURCE_PCAP, DataLink::IEEE802_11_RADIOTAP, &[]);
    match analyze(capture.path(), FilterConfig::new()) {
        Err(e) => assert!(e.contains("unsupported link type 127"), "{e}"),
        Ok(results) => panic!("analyzed: {results:?}"),
    }
}

/// 72 frames, 62 of them fragments of 4 packets.
#[test]
fn test_ip_fragments_are_joined() {
    let mut analyzer = HuginnNetHttp::new(100).unwrap_or_else(|e| panic!("{e}"));
    let (sender, _receiver) = mpsc::channel();
    analyzer
        .analyze_file("../pcap/socks5-http-302-frag.pcap", sender, None)
        .unwrap_or_else(|e| panic!("{e}"));
    let stats = analyzer.stats().snapshot();
    assert_eq!((stats.packets, stats.errors), (14, 0));
}
