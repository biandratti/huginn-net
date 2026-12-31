//! Parallel mode must report the same results as sequential mode.
//!
//! Input: `pcap/http-simple-get.pcap` repeated with a new client port each time, so the workers
//! still have a backlog at the end of the file.

use huginn_net_http::{
    AnalyzerStats, HttpAnalysisResult, HuginnNetHttp, ParallelConfig, ShutdownConfig,
};
use pcap_file::pcap::{PcapPacket, PcapReader, PcapWriter};
use std::fs::File;
use std::path::{Path, PathBuf};
use std::sync::mpsc::channel;
use std::time::Duration;

const SOURCE_PCAP: &str = "../pcap/http-simple-get.pcap";
const CONNECTIONS: u16 = 500;
const MAX_CONNECTIONS: usize = 10_000;
/// Large enough that `dispatch` never drops.
const QUEUE_SIZE: usize = 100_000;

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

fn assert_accounted(stats: &AnalyzerStats) {
    let pool = stats
        .pool
        .as_ref()
        .unwrap_or_else(|| panic!("parallel stats without pool"));
    assert_eq!(stats.packets, pool.dispatched.saturating_add(pool.dropped));
    assert_eq!(pool.dispatched, stats.processed.saturating_add(pool.discarded));
    assert!(pool.workers.iter().all(|w| w.queued == 0), "packets still queued: {stats}");
}

fn analyze_parallel(
    path: &Path,
    workers: usize,
    shutdown: ShutdownConfig,
) -> (Vec<HttpAnalysisResult>, AnalyzerStats) {
    let path = path.to_string_lossy();
    let config = ParallelConfig::new(workers)
        .and_then(|c| c.with_queue_size(QUEUE_SIZE))
        .unwrap_or_else(|e| panic!("invalid config: {e}"));
    let mut analyzer = HuginnNetHttp::new(MAX_CONNECTIONS)
        .unwrap_or_else(|e| panic!("invalid analyzer: {e}"))
        .with_parallel(config)
        .with_shutdown(shutdown);
    let (sender, receiver) = channel();
    analyzer
        .analyze_file(&path, sender, None)
        .unwrap_or_else(|e| panic!("parallel analysis failed: {e}"));

    // Workers have stopped, so the stats are final.
    let stats = analyzer.stats().snapshot();
    assert_accounted(&stats);
    assert_eq!(
        stats.pool.as_ref().map(|p| p.dropped),
        Some(0),
        "dispatch dropped packets, the queue is too small"
    );
    (receiver.try_iter().collect(), stats)
}

fn assert_same_as_sequential(name: &str, workers: usize) {
    let path = synthetic_pcap(name);
    let sequential = count(&analyze_sequential(&path));
    let (results, stats) = analyze_parallel(&path, workers, ShutdownConfig::default());
    let _ = std::fs::remove_file(&path);
    let discarded = stats.pool.map_or(0, |p| p.discarded);

    let expected = usize::from(CONNECTIONS);
    assert_eq!(sequential, (expected, expected), "sequential (requests, responses)");
    assert_eq!(discarded, 0, "parallel with {workers} workers discarded packets");
    assert_eq!(
        count(&results),
        sequential,
        "parallel with {workers} workers (requests, responses)"
    );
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

/// The results counted are the ones sent, also when the shutdown deadline discards packets.
#[test]
fn test_parallel_zero_shutdown_timeout_counts_the_results_sent() {
    let path = synthetic_pcap("timeout");
    let shutdown = ShutdownConfig { shutdown_timeout: Duration::ZERO, ..Default::default() };
    let (results, stats) = analyze_parallel(&path, 1, shutdown);
    let _ = std::fs::remove_file(&path);

    let packets_per_connection = 16u64;
    let total = u64::from(CONNECTIONS).saturating_mul(packets_per_connection);
    assert_eq!(stats.packets, total);
    let (requests, responses) = count(&results);
    let kind = |kind: &str| {
        stats
            .results
            .iter()
            .find(|r| r.kind == kind)
            .map_or(0, |r| r.count)
    };
    assert_eq!(u64::try_from(requests).unwrap_or(0), kind("request"));
    assert_eq!(u64::try_from(responses).unwrap_or(0), kind("response"));
}
