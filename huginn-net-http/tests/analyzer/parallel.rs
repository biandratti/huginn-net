//! Parallel mode must report the same HTTP results as sequential mode.
//!
//! The input is `pcap/http-simple-get.pcap` (one HTTP/1.1 GET and its response) repeated as
//! many connections, each with its own client port, so the workers still have packets queued
//! when `analyze_pcap` finishes dispatching and calls `shutdown()`.

use huginn_net_http::{HttpAnalysisResult, HuginnNetHttp};
use pcap_file::pcap::{PcapPacket, PcapReader, PcapWriter};
use std::fs::File;
use std::path::{Path, PathBuf};
use std::sync::mpsc::channel;
use std::time::Duration;

const SOURCE_PCAP: &str = "../pcap/http-simple-get.pcap";
/// Client port of the connection in `SOURCE_PCAP`.
const SOURCE_CLIENT_PORT: u16 = 61450;
const CONNECTIONS: u16 = 500;
const MAX_CONNECTIONS: usize = 10_000;
/// Large enough for every packet of the synthetic capture, so `dispatch` never drops one
/// and any missing result comes from the workers.
const QUEUE_SIZE: usize = 100_000;

/// Writes `SOURCE_PCAP` repeated `CONNECTIONS` times, with client ports
/// `20000..20000 + CONNECTIONS`, and returns its path.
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

    let path =
        std::env::temp_dir().join(format!("huginn-net-http-{name}-{}.pcap", std::process::id()));
    let file =
        File::create(&path).unwrap_or_else(|e| panic!("failed to create {}: {e}", path.display()));
    let mut writer = PcapWriter::with_header(file, header)
        .unwrap_or_else(|e| panic!("failed to write pcap header: {e}"));

    for i in 0..CONNECTIONS {
        let client_port = 20000u16.wrapping_add(i);
        for (timestamp, data) in &packets {
            let data = with_client_port(data, client_port);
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

/// `packet` (Ethernet + IPv4 + TCP) with `SOURCE_CLIENT_PORT` replaced by `client_port` in
/// whichever direction it appears. Checksums are not updated; the analyzer does not check them.
fn with_client_port(packet: &[u8], client_port: u16) -> Vec<u8> {
    let mut packet = packet.to_vec();
    let ihl = usize::from(packet[14] & 0x0f).saturating_mul(4);
    let tcp = 14usize.saturating_add(ihl);
    let new_port = client_port.to_be_bytes();
    for offset in [tcp, tcp.saturating_add(2)] {
        let end = offset.saturating_add(2);
        if packet[offset..end] == SOURCE_CLIENT_PORT.to_be_bytes() {
            packet[offset..end].copy_from_slice(&new_port);
        }
    }
    packet
}

/// Number of results with a request and with a response.
fn count(results: &[HttpAnalysisResult]) -> (usize, usize) {
    let requests = results.iter().filter(|r| r.http_request.is_some()).count();
    let responses = results.iter().filter(|r| r.http_response.is_some()).count();
    (requests, responses)
}

fn analyze_sequential(path: &Path) -> Vec<HttpAnalysisResult> {
    let path = path.to_string_lossy();
    let mut analyzer = HuginnNetHttp::new(MAX_CONNECTIONS);
    let (sender, receiver) = channel();
    analyzer
        .analyze_pcap(&path, sender, None)
        .unwrap_or_else(|e| panic!("sequential analysis failed: {e}"));
    receiver.try_iter().collect()
}

fn analyze_parallel(path: &Path, workers: usize) -> Vec<HttpAnalysisResult> {
    let path = path.to_string_lossy();
    let mut analyzer =
        HuginnNetHttp::new(MAX_CONNECTIONS).with_parallel(workers, QUEUE_SIZE, 16, 10);
    let (sender, receiver) = channel();
    analyzer
        .init_pool(sender.clone())
        .unwrap_or_else(|e| panic!("init_pool failed: {e}"));
    analyzer
        .analyze_pcap(&path, sender, None)
        .unwrap_or_else(|e| panic!("parallel analysis failed: {e}"));

    let stats = analyzer
        .stats()
        .unwrap_or_else(|| panic!("parallel mode has no pool stats"));
    assert_eq!(stats.total_dropped, 0, "dispatch dropped packets, the queue is too small");

    // Every worker holds a sender; iteration ends once all of them have stopped.
    drop(analyzer);
    receiver.iter().collect()
}

fn assert_same_as_sequential(name: &str, workers: usize) {
    let path = synthetic_pcap(name);
    let sequential = count(&analyze_sequential(&path));
    let parallel = count(&analyze_parallel(&path, workers));
    let _ = std::fs::remove_file(&path);

    let expected = usize::from(CONNECTIONS);
    assert_eq!(sequential, (expected, expected), "sequential (requests, responses)");
    assert_eq!(parallel, sequential, "parallel with {workers} workers (requests, responses)");
}

/// One worker: the flow hash plays no part, so this checks only that the worker processes
/// every packet still queued when `shutdown()` is called.
#[test]
fn test_parallel_one_worker_drains_queue_on_shutdown() {
    assert_same_as_sequential("drain", 1);
}

/// Several workers: request and response of each connection must reach the same worker, and
/// every queued packet must be processed before the workers stop.
#[test]
fn test_parallel_reports_requests_and_responses_like_sequential() {
    assert_same_as_sequential("workers", 4);
}
