//! Stopping a TLS worker pool.

use huginn_net_tls::TlsPacketProcessor;
use huginn_net_tls::shared::link::{Frame, LinkType};
use huginn_net_tls::shared::pool::{WorkerPool, worker_count};
use huginn_net_tls::shared::stats::Counters;
use pcap_file::pcap::PcapReader;
use std::fs::File;
use std::slice;
use std::sync::{Arc, mpsc};

const SOURCE_PCAP: &str = "../pcap/sigalg-grease.pcap";

fn pcap_packets() -> Vec<Frame> {
    let file = File::open(SOURCE_PCAP).unwrap_or_else(|e| panic!("failed to open pcap: {e}"));
    let mut reader = PcapReader::new(file).unwrap_or_else(|e| panic!("failed to read pcap: {e}"));
    let mut packets = Vec::new();
    while let Some(packet) = reader.next_packet() {
        match packet {
            Ok(packet) => packets.push(Frame::new(LinkType::Ethernet, packet.data().to_vec())),
            Err(e) => panic!("bad packet in {SOURCE_PCAP}: {e}"),
        }
    }
    packets
}

fn run() -> (u64, Arc<Counters>) {
    let workers = worker_count(2).unwrap_or_else(|e| panic!("invalid workers: {e}"));
    let counters = Counters::new(&TlsPacketProcessor::PROTOCOL, Some(workers));
    let (tx, rx) = mpsc::channel();
    let make = || TlsPacketProcessor::new(1_000, None, Arc::from([]));
    let mut pool = WorkerPool::new(workers, make, &tx, slice::from_ref(&counters))
        .unwrap_or_else(|e| panic!("pool: {e}"));
    for packet in pcap_packets() {
        pool.dispatch(packet);
    }
    pool.finish()
        .unwrap_or_else(|e| panic!("finish failed: {e}"));
    (u64::try_from(rx.try_iter().count()).unwrap_or(u64::MAX), counters)
}

fn hellos(counters: &Counters) -> u64 {
    counters
        .snapshot()
        .results
        .iter()
        .find(|r| r.kind == "client_hello")
        .map_or(0, |r| r.count)
}

/// Queued packets are processed before `finish` returns.
#[test]
fn test_finish_processes_every_queued_packet() {
    let (sent, counters) = run();
    let stats = counters.snapshot();
    assert_eq!(stats.dropped, Some(0));
    assert_eq!(stats.processed, stats.packets);
    assert_eq!((hellos(&counters), sent), (1, 1));
}
