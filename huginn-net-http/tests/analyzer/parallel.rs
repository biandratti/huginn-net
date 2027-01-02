//! Parallel mode must report the same results as sequential mode.
//!
//! Input: `pcap/http-simple-get.pcap` repeated with a new client port each time, so the workers
//! still have a backlog at the end of the file.

use huginn_net_http::{AnalyzerStats, HttpAnalysisResult, HuginnNetHttp};
use pcap_file::pcap::{PcapPacket, PcapReader, PcapWriter};
use std::fs::File;
use std::path::{Path, PathBuf};
use std::sync::mpsc::channel;
use std::time::Duration;

const SOURCE_PCAP: &str = "../pcap/http-simple-get.pcap";
const SOURCE_PACKETS: u64 = 16;
const CONNECTIONS: u16 = 500;
const MAX_CONNECTIONS: usize = 10_000;

/// Writes `SOURCE_PCAP` repeated `CONNECTIONS` times, each with its own client port.
fn synthetic_pcap(name: &str) -> PathBuf {
    let source =
        File::open(SOURCE_PCAP).unwrap_or_else(|e| panic!("failed to open {SOURCE_PCAP}: {e}"));
    let mut reader =
        PcapReader::new(source).unwrap_or_else(|e| panic!("failed to read {SOURCE_PCAP}: {e}"));
    let header = reader.header();
    let mut packets: Vec<(Duration, Vec<u8>)> = Vec::new();
    while let Some(packet) = reader.next_packet() {
        let packet = packet.unwrap_or_else(|e| panic!("bad packet in {SOURCE_PCAP}: {e}"));
        packets.push((packet.timestamp(), packet.data().to_vec()));
    }
    let client_port = match packets.first() {
        Some((_, first)) => tcp_ports(first)[0],
        None => panic!("{SOURCE_PCAP} is empty"),
    };

    let path =
        std::env::temp_dir().join(format!("huginn-net-http-{name}-{}.pcap", std::process::id()));
    let file =
        File::create(&path).unwrap_or_else(|e| panic!("failed to create {}: {e}", path.display()));
    let mut writer = PcapWriter::with_header(file, header)
        .unwrap_or_else(|e| panic!("failed to write pcap header: {e}"));

    for i in 0..CONNECTIONS {
        let new_port = 20000u16.wrapping_add(i);
        for (timestamp, data) in &packets {
            let data = with_port(data, client_port, new_port);
            let orig_len =
                u32::try_from(data.len()).unwrap_or_else(|e| panic!("packet too large: {e}"));
            let packet = PcapPacket::new(*timestamp, orig_len, data.as_slice())
                .unwrap_or_else(|e| panic!("invalid packet: {e}"));
            writer
                .write_packet(&packet)
                .unwrap_or_else(|e| panic!("failed to write packet: {e}"));
        }
    }
    path
}

/// Offset of the TCP header in an Ethernet + IPv4 frame.
fn tcp_offset(packet: &[u8]) -> usize {
    14usize.saturating_add(usize::from(packet[14] & 0x0f).saturating_mul(4))
}

/// `[source port, destination port]` of an Ethernet + IPv4 + TCP frame.
fn tcp_ports(packet: &[u8]) -> [u16; 2] {
    let tcp = tcp_offset(packet);
    [
        u16::from_be_bytes([packet[tcp], packet[tcp.saturating_add(1)]]),
        u16::from_be_bytes([packet[tcp.saturating_add(2)], packet[tcp.saturating_add(3)]]),
    ]
}

/// Replaces port `from` with `to` in either direction. Checksums are not updated.
fn with_port(packet: &[u8], from: u16, to: u16) -> Vec<u8> {
    let mut packet = packet.to_vec();
    let tcp = tcp_offset(&packet);
    for offset in [tcp, tcp.saturating_add(2)] {
        let end = offset.saturating_add(2);
        if packet[offset..end] == from.to_be_bytes() {
            packet[offset..end].copy_from_slice(&to.to_be_bytes());
        }
    }
    packet
}

/// Number of results with a request and with a response.
fn count(results: &[HttpAnalysisResult]) -> (usize, usize) {
    let requests = results
        .iter()
        .filter(|r| !r.http_requests.is_empty())
        .count();
    let responses = results.iter().filter(|r| r.http_response.is_some()).count();
    (requests, responses)
}

fn analyze_sequential(path: &Path) -> Vec<HttpAnalysisResult> {
    let path = path.to_string_lossy();
    let mut analyzer =
        HuginnNetHttp::new(MAX_CONNECTIONS).unwrap_or_else(|e| panic!("invalid analyzer: {e}"));
    let (sender, receiver) = channel();
    analyzer
        .analyze_file(&path, sender, None)
        .unwrap_or_else(|e| panic!("sequential analysis failed: {e}"));
    receiver.try_iter().collect()
}

fn analyze_parallel(path: &Path, workers: usize) -> (Vec<HttpAnalysisResult>, AnalyzerStats) {
    let path = path.to_string_lossy();
    let mut analyzer = HuginnNetHttp::new(MAX_CONNECTIONS)
        .unwrap_or_else(|e| panic!("invalid analyzer: {e}"))
        .with_parallel(workers)
        .unwrap_or_else(|e| panic!("invalid workers: {e}"));
    let (sender, receiver) = channel();
    analyzer
        .analyze_file(&path, sender, None)
        .unwrap_or_else(|e| panic!("parallel analysis failed: {e}"));

    // Workers have stopped, so the stats are final.
    let stats = analyzer.stats().snapshot();
    assert_eq!(stats.packets, u64::from(CONNECTIONS).saturating_mul(SOURCE_PACKETS));
    assert_eq!((stats.processed, stats.dropped), (stats.packets, Some(0)));
    (receiver.try_iter().collect(), stats)
}

fn assert_same_as_sequential(name: &str, workers: usize) {
    let path = synthetic_pcap(name);
    let sequential = count(&analyze_sequential(&path));
    let (results, stats) = analyze_parallel(&path, workers);
    let _ = std::fs::remove_file(&path);

    let expected = usize::from(CONNECTIONS);
    assert_eq!(sequential, (expected, expected), "sequential (requests, responses)");
    assert_eq!(
        count(&results),
        sequential,
        "parallel with {workers} workers (requests, responses)"
    );
    for result in &stats.results {
        assert_eq!(result.count, u64::from(CONNECTIONS), "counted: {}", result.kind);
    }
}

/// One worker: only checks that the queue is drained at the end of the pcap.
#[test]
fn test_parallel_one_worker_drains_queue_at_end_of_pcap() {
    assert_same_as_sequential("drain", 1);
}

/// Several workers: request and response must reach the same worker.
#[test]
fn test_parallel_reports_like_sequential() {
    assert_same_as_sequential("workers", 4);
}

/// A worker that panics is an error of its own, not one of reading.
#[test]
#[cfg(any(feature = "p0f-request", feature = "p0f-response"))]
fn test_a_panic_of_the_matcher_is_an_error() {
    use huginn_net_http::{
        HttpMatcher, HttpRequestMatch, HttpResponseMatch, HuginnNetHttpError, P0fHttpRequest,
        P0fHttpResponse, UaOsMatch,
    };

    struct Broken;
    impl HttpMatcher for Broken {
        fn match_http_request(&self, _: &P0fHttpRequest) -> Option<HttpRequestMatch> {
            panic!("broken matcher")
        }
        fn match_http_response(&self, _: &P0fHttpResponse) -> Option<HttpResponseMatch> {
            panic!("broken matcher")
        }
        fn match_user_agent(&self, _: &str) -> Option<UaOsMatch> {
            panic!("broken matcher")
        }
    }

    let mut analyzer = HuginnNetHttp::new(MAX_CONNECTIONS)
        .unwrap_or_else(|e| panic!("invalid analyzer: {e}"))
        .with_parallel(2)
        .unwrap_or_else(|e| panic!("invalid workers: {e}"))
        .with_matcher(std::sync::Arc::new(Broken));
    let ended = analyzer.analyze_file(SOURCE_PCAP, channel().0, None);
    // The file has one connection: one worker.
    assert!(matches!(ended, Err(HuginnNetHttpError::WorkerPanic(1))), "{ended:?}");
}
