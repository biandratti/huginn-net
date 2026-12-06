//! Stopping an HTTP worker pool: queued packets are processed up to the shutdown timeout, and
//! every packet is accounted for.

use huginn_net_http::HttpPacketProcessor;
use huginn_net_http::shared::pool::{ParallelConfig, WorkerPool};
use huginn_net_http::shared::stats::Counters;
use pcap_file::pcap::PcapReader;
use std::fs::File;
use std::sync::{Arc, mpsc};
use std::time::Duration;

const SOURCE_PCAP: &str = "../pcap/http-simple-get.pcap";

fn pcap_packets() -> Vec<Vec<u8>> {
    let file = File::open(SOURCE_PCAP).unwrap_or_else(|e| panic!("failed to open pcap: {e}"));
    let mut reader = PcapReader::new(file).unwrap_or_else(|e| panic!("failed to read pcap: {e}"));
    let mut packets = Vec::new();
    while let Some(packet) = reader.next_packet() {
        match packet {
            Ok(packet) => packets.push(packet.data().to_vec()),
            Err(e) => panic!("bad packet in {SOURCE_PCAP}: {e}"),
        }
    }
    packets
}

fn run(timeout: Duration) -> (u64, Arc<Counters>) {
    let config = ParallelConfig::new(2)
        .and_then(|c| c.with_queue_size(1_000))
        .unwrap_or_else(|e| panic!("invalid config: {e}"));
    let counters = Counters::for_processor::<HttpPacketProcessor>(Some(&config));
    let (tx, rx) = mpsc::channel();
    let make = || HttpPacketProcessor::new(1_000, None, None, None);
    let mut pool =
        WorkerPool::new(&config, make, &tx, &counters).unwrap_or_else(|e| panic!("pool: {e}"));
    for packet in pcap_packets() {
        pool.dispatch(packet);
    }
    pool.finish(timeout);
    let sent = u64::try_from(rx.try_iter().count()).unwrap_or(u64::MAX);
    (sent, counters)
}

fn kind(counters: &Counters, kind: &str) -> u64 {
    counters
        .snapshot()
        .results
        .iter()
        .find(|r| r.kind == kind)
        .map_or(0, |r| r.count)
}

/// Every queued packet is processed before `finish` returns: the request and the response of
/// the connection are both reported.
#[test]
fn test_finish_processes_every_queued_packet() {
    let (sent, counters) = run(Duration::from_secs(60));
    let stats = counters.snapshot();
    let pool = stats
        .pool
        .unwrap_or_else(|| panic!("parallel stats without pool"));
    assert_eq!((pool.dropped, pool.discarded), (0, 0));
    assert_eq!(stats.processed, stats.packets);
    assert_eq!((kind(&counters, "request"), kind(&counters, "response")), (1, 1));
    assert_eq!(sent, 2);
}

/// With a zero timeout every dispatched packet is either processed or discarded, and only
/// what was processed can be reported.
#[test]
fn test_zero_timeout_accounts_for_every_packet() {
    let (sent, counters) = run(Duration::ZERO);
    let stats = counters.snapshot();
    let pool = stats
        .pool
        .unwrap_or_else(|| panic!("parallel stats without pool"));
    assert_eq!(pool.dispatched, stats.processed.saturating_add(pool.discarded));
    let reported = kind(&counters, "request").saturating_add(kind(&counters, "response"));
    assert!(sent <= reported, "sent {sent}, counted {reported}");
}
