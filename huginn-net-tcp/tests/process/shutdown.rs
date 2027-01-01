//! Stopping a worker pool.

use huginn_net_tcp::shared::link::{Frame, LinkType};
use huginn_net_tcp::shared::pool::{ParallelConfig, WorkerPool};
use huginn_net_tcp::shared::stats::Counters;
use huginn_net_tcp::{TcpAnalysisResult, TcpPacketProcessor};
use pcap_file::pcap::PcapReader;
use std::fs::File;
use std::sync::mpsc;
use std::time::Duration;

const SOURCE_PCAP: &str = "../pcap/http-simple-get.pcap";

/// The kinds of result of a SYN.
const SYN_KINDS: [&str; 2] = ["syn", "client_mtu"];

/// The results of `processed` SYN packets: one each, if a feature reports them.
fn results_of(processed: u64) -> u64 {
    if cfg!(any(feature = "syn", feature = "mtu")) {
        processed
    } else {
        0
    }
}

/// How many results were sent.
fn sent(results: &mpsc::Receiver<TcpAnalysisResult>) -> u64 {
    let count = results.try_iter().count();
    u64::try_from(count).unwrap_or_else(|e| panic!("too many results: {e}"))
}

/// `count` copies of the client SYN, each from its own source IP (a new flow each).
fn syn_packets(count: u64) -> Vec<Frame> {
    let file = File::open(SOURCE_PCAP).unwrap_or_else(|e| panic!("failed to open pcap: {e}"));
    let mut reader = PcapReader::new(file).unwrap_or_else(|e| panic!("failed to read pcap: {e}"));
    let syn = match reader.next_packet() {
        Some(Ok(packet)) => packet.data().to_vec(),
        _ => panic!("{SOURCE_PCAP} has no first packet"),
    };
    (0..count)
        .map(|i| {
            let [_, _, hi, lo] = u32::try_from(i)
                .unwrap_or_else(|e| panic!("too many packets: {e}"))
                .to_be_bytes();
            let mut packet = syn.clone();
            packet[26..30].copy_from_slice(&[192, 168, hi, lo]);
            Frame::new(LinkType::Ethernet, packet)
        })
        .collect()
}

fn config(workers: usize, queue_size: usize) -> ParallelConfig {
    ParallelConfig::new(workers)
        .and_then(|c| c.with_queue_size(queue_size))
        .unwrap_or_else(|e| panic!("invalid config: {e}"))
}

#[test]
fn test_finish_processes_every_queued_packet() {
    const PACKETS: u64 = 2_000;
    let config = config(1, 2_000);
    let counters = Counters::for_processor::<TcpPacketProcessor>(Some(&config));
    let (tx, rx) = mpsc::channel();
    let mut pool =
        WorkerPool::new(&config, || TcpPacketProcessor::new(10_000, None, None), &tx, &counters)
            .unwrap_or_else(|e| panic!("pool failed: {e}"));

    for packet in syn_packets(PACKETS) {
        pool.dispatch(packet);
    }
    pool.finish(Duration::from_secs(60))
        .unwrap_or_else(|e| panic!("finish failed: {e}"));

    let stats = counters.snapshot();
    let pool_stats = stats
        .pool
        .unwrap_or_else(|| panic!("parallel stats without pool"));
    assert_eq!(
        (pool_stats.dispatched, pool_stats.dropped, pool_stats.discarded),
        (PACKETS, 0, 0)
    );
    assert_eq!(stats.processed, PACKETS);
    assert_eq!(sent(&rx), results_of(PACKETS));
}

/// Each packet is processed or discarded; only processed SYNs are reported.
#[test]
fn test_zero_timeout_accounts_for_every_packet() {
    const PACKETS: u64 = 2_000;
    let config = config(2, 2_000);
    let counters = Counters::for_processor::<TcpPacketProcessor>(Some(&config));
    let (tx, rx) = mpsc::channel();
    let mut pool =
        WorkerPool::new(&config, || TcpPacketProcessor::new(10_000, None, None), &tx, &counters)
            .unwrap_or_else(|e| panic!("pool failed: {e}"));

    for packet in syn_packets(PACKETS) {
        pool.dispatch(packet);
    }
    pool.finish(Duration::ZERO)
        .unwrap_or_else(|e| panic!("finish failed: {e}"));

    let stats = counters.snapshot();
    let pool_stats = stats
        .pool
        .unwrap_or_else(|| panic!("parallel stats without pool"));
    assert_eq!(pool_stats.dropped, 0);
    assert_eq!(stats.processed.saturating_add(pool_stats.discarded), PACKETS);
    for result in &stats.results {
        let expected = if SYN_KINDS.contains(&result.kind) {
            stats.processed
        } else {
            0
        };
        assert_eq!(result.count, expected, "{}", result.kind);
    }
    assert_eq!(sent(&rx), results_of(stats.processed));
}
