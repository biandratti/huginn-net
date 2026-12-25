//! Routing through the worker pool.

use huginn_net_tcp::TcpPacketProcessor;
use huginn_net_tcp::packet_hash::hash_connection;
use huginn_net_tcp::shared::link::{Frame, LinkType};
use huginn_net_tcp::shared::pool::{ParallelConfig, WorkerPool};
use huginn_net_tcp::shared::stats::{Counters, WorkerStats};
use std::sync::{Arc, mpsc};
use std::time::Duration;

const LONG: Duration = Duration::from_secs(60);

/// A minimal Ethernet + IPv4 + TCP frame from `src_ip`.
fn ipv4_packet(src_ip: [u8; 4]) -> Frame {
    let mut packet = vec![0u8; 54];
    packet[12] = 0x08; // EtherType IPv4
    packet[14] = 0x45; // version 4, IHL 5
    packet[17] = 40; // total length
    packet[23] = 0x06; // protocol TCP
    packet[26..30].copy_from_slice(&src_ip);
    packet[30..34].copy_from_slice(&[10, 0, 0, 2]);
    Frame::new(LinkType::Ethernet, packet)
}

fn pool(workers: usize) -> (WorkerPool<TcpPacketProcessor>, Arc<Counters>) {
    let config = ParallelConfig::new(workers)
        .and_then(|c| c.with_queue_size(10_000))
        .unwrap_or_else(|e| panic!("invalid config: {e}"));
    let counters = Counters::for_processor::<TcpPacketProcessor>(Some(&config));
    let (tx, _rx) = mpsc::channel();
    let pool =
        WorkerPool::new(&config, || TcpPacketProcessor::new(1000, None, None), &tx, &counters)
            .unwrap_or_else(|e| panic!("pool failed: {e}"));
    (pool, counters)
}

fn workers(counters: &Counters) -> Vec<WorkerStats> {
    counters
        .snapshot()
        .pool
        .map(|p| p.workers)
        .unwrap_or_default()
}

#[test]
fn test_one_connection_goes_to_one_worker() {
    let (mut pool, counters) = pool(4);
    let packet = ipv4_packet([192, 168, 1, 100]);
    let expected = hash_connection(&packet.data, packet.link)
        .unwrap_or_else(|| panic!("no connection"))
        .checked_rem(4)
        .unwrap_or(0);
    for _ in 0..256 {
        pool.dispatch(packet.clone());
    }
    pool.finish(LONG)
        .unwrap_or_else(|e| panic!("finish failed: {e}"));

    for w in workers(&counters) {
        let received = w.dispatched.saturating_add(w.dropped);
        let wanted = if w.id == expected { 256 } else { 0 };
        assert_eq!(received, wanted, "worker {}", w.id);
    }
}

#[test]
fn test_connections_spread_over_workers() {
    let (mut pool, counters) = pool(4);
    for last in 1..=64u8 {
        pool.dispatch(ipv4_packet([10, 0, 0, last]));
    }
    pool.finish(LONG)
        .unwrap_or_else(|e| panic!("finish failed: {e}"));

    let busy = workers(&counters)
        .iter()
        .filter(|w| w.dispatched > 0)
        .count();
    assert!(busy > 1, "64 connections reached only {busy} worker(s)");
}

#[test]
fn test_every_dispatched_packet_is_processed() {
    let (mut pool, counters) = pool(3);
    for last in 1..=30u8 {
        pool.dispatch(ipv4_packet([10, 0, 1, last]));
    }
    pool.finish(LONG)
        .unwrap_or_else(|e| panic!("finish failed: {e}"));

    let stats = counters.snapshot();
    assert_eq!(stats.packets, 30);
    assert_eq!(stats.processed, 30);
    for w in workers(&counters) {
        assert_eq!(w.processed, w.dispatched, "worker {}", w.id);
    }
}
