//! The same traffic gives the same results however it was captured.

use crate::captures::{over_ipv6, same_traffic, with_header};
#[cfg(any(feature = "syn", feature = "syn-ack"))]
use huginn_net_tcp::P0fTcp;
use huginn_net_tcp::{
    FilterConfig, HuginnNetTcp, HuginnNetTcpError, PortFilter, TcpAnalysisResult,
    TcpPacketProcessor,
};
use pcap_file::DataLink;
use std::sync::mpsc;

/// One connection, with one result of each kind.
const SOURCE_PCAP: &str = "../pcap/macos_tcp_flags.pcap";
const SERVER_PORT: u16 = 443;

fn analyze(path: &str, filter: FilterConfig) -> Result<Vec<TcpAnalysisResult>, HuginnNetTcpError> {
    let (sender, receiver) = mpsc::channel();
    HuginnNetTcp::new(100)?
        .with_filter(filter)
        .analyze_file(path, sender, None)?;
    Ok(receiver.try_iter().collect())
}

/// The results of the packets of `path` from or to `port`.
fn results(path: &str, port: u16) -> Vec<TcpAnalysisResult> {
    analyze(path, only(port)).unwrap_or_else(|e| panic!("{path}: {e}"))
}

fn printed(path: &str, port: u16) -> Vec<String> {
    results(path, port)
        .iter()
        .map(|r| format!("{r:?}"))
        .collect()
}

fn only(port: u16) -> FilterConfig {
    FilterConfig::new().with_port_filter(PortFilter::new().destination(port).both_directions())
}

#[test]
fn test_every_capture_gives_the_same_results() {
    // The filter reads the same packets.
    let expected = printed(SOURCE_PCAP, SERVER_PORT);
    assert_eq!(
        expected.is_empty(),
        TcpPacketProcessor::PROTOCOL.result_kinds.names().count() == 0
    );
    for (name, capture) in same_traffic(SOURCE_PCAP) {
        assert_eq!(printed(capture.path(), SERVER_PORT), expected, "{name}");
        assert!(printed(capture.path(), 1).is_empty(), "{name}, filtered");
    }
}

/// The signatures without the extension headers, that they count as p0f does.
#[cfg(any(feature = "syn", feature = "syn-ack"))]
fn without_extensions(mut result: TcpAnalysisResult) -> TcpAnalysisResult {
    let remove = |signature: &mut P0fTcp| {
        assert_eq!(signature.olen, 16);
        signature.olen = 0;
        signature.tot_hdr = signature.tot_hdr.saturating_sub(16);
    };
    #[cfg(feature = "syn")]
    if let Some(syn) = &mut result.syn {
        remove(&mut syn.sig.p0f);
    }
    #[cfg(feature = "syn-ack")]
    if let Some(syn_ack) = &mut result.syn_ack {
        remove(&mut syn_ack.sig.p0f);
    }
    result
}

#[test]
fn test_ipv6_extension_headers_are_read() {
    let results = |extensions| results(over_ipv6(SOURCE_PCAP, extensions).path(), SERVER_PORT);
    let expected = results(false);
    let found = results(true);
    assert_eq!(
        expected.is_empty(),
        TcpPacketProcessor::PROTOCOL.result_kinds.names().count() == 0
    );
    assert_eq!(found.len(), expected.len());
    for (found, expected) in found.into_iter().zip(expected) {
        #[cfg(any(feature = "syn", feature = "syn-ack"))]
        let found = without_extensions(found);
        assert_eq!(format!("{found:?}"), format!("{expected:?}"));
    }
}

/// An error, not an analysis without results.
#[test]
fn test_unsupported_link_type_is_an_error() {
    let capture = with_header(SOURCE_PCAP, DataLink::IEEE802_11_RADIOTAP, &[]);
    match analyze(capture.path(), FilterConfig::new()) {
        Err(e) => assert!(e.to_string().contains("unsupported link type 127"), "{e}"),
        Ok(results) => panic!("analyzed: {results:?}"),
    }
}

/// 72 frames, 62 of them fragments of 4 packets.
#[test]
fn test_ip_fragments_are_joined() {
    let mut analyzer = HuginnNetTcp::new(100).unwrap_or_else(|e| panic!("{e}"));
    let (sender, _receiver) = mpsc::channel();
    analyzer
        .analyze_file("../pcap/socks5-http-302-frag.pcap", sender, None)
        .unwrap_or_else(|e| panic!("{e}"));
    let stats = analyzer.stats().snapshot();
    assert_eq!((stats.packets, stats.errors), (14, 0));
}
