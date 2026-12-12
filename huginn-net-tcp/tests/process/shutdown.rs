//! Stopping a TCP worker pool: queued packets are processed up to the shutdown timeout, and
//! every packet is accounted for.

use huginn_net_tcp::TcpPacketProcessor;
use huginn_net_tcp::shared::pool::{ParallelConfig, WorkerPool};
use huginn_net_tcp::shared::stats::Counters;
use pcap_file::pcap::PcapReader;
use std::fs::File;
use std::sync::mpsc;
use std::time::Duration;

const SOURCE_PCAP: &str = "../pcap/http-simple-get.pcap";

/// `count` copies of the client SYN of `SOURCE_PCAP` (Ethernet + IPv4), each from its own
/// source IP. Each one is a new flow, so each one is reported as a result.
fn syn_packets(count: u64) -> Vec<Vec<u8>> {
    let file = File::open(SOURCE_PCAP).unwrap_or_else(|e| panic!("failed to open pcap: {e}"));
    let mut reader = PcapReader::new(file).unwrap_or_else(|e| panic!("failed to read pcap: {e}"));
    let syn = match reader.next_packet() {
        Some(Ok(packet)) => packet.data().to_vec(),
        _ => panic!("{SOURCE_PCAP} has no first packet"),
    };
    (0..count)
        .map(|i| {
            let [_, _, hi, lo] = u32::try_from(i).unwrap_or(0).to_be_bytes();
            let mut packet = syn.clone();
            packet[26..30].copy_from_slice(&[192, 168, hi, lo]);
            packet
        })
        .collect()
}

fn config(workers: usize, queue_size: usize) -> ParallelConfig {
    ParallelConfig::new(workers)
        .and_then(|c| c.with_queue_size(queue_size))
        .unwrap_or_else(|e| panic!("invalid config: {e}"))
}

/// Every queued packet is processed before `finish` returns.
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
    pool.finish(Duration::from_secs(60));

    let stats = counters.snapshot();
    let pool_stats = stats
        .pool
        .unwrap_or_else(|| panic!("parallel stats without pool"));
    assert_eq!(
        (pool_stats.dispatched, pool_stats.dropped, pool_stats.discarded),
        (PACKETS, 0, 0)
    );
    assert_eq!(stats.processed, PACKETS);
    assert_eq!(u64::try_from(rx.try_iter().count()).unwrap_or(0), PACKETS);
}

/// With a zero timeout the workers stop at once; every dispatched packet is either processed
/// or discarded, and only processed SYNs are reported.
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
    pool.finish(Duration::ZERO);

    let stats = counters.snapshot();
    let pool_stats = stats
        .pool
        .unwrap_or_else(|| panic!("parallel stats without pool"));
    assert_eq!(pool_stats.dropped, 0);
    assert_eq!(stats.processed.saturating_add(pool_stats.discarded), PACKETS);
    let syn = stats
        .results
        .iter()
        .find(|r| r.kind == "syn")
        .map_or(0, |r| r.count);
    assert_eq!(syn, stats.processed);
    assert_eq!(u64::try_from(rx.try_iter().count()).unwrap_or(0), stats.processed);
}
