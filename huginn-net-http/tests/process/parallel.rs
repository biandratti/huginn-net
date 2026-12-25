//! HTTP routing through the worker pool.

use huginn_net_http::HttpPacketProcessor;
use huginn_net_http::shared::link::{Frame, LinkType};
use huginn_net_http::shared::pool::{ParallelConfig, Processor, WorkerPool};
use huginn_net_http::shared::stats::Counters;
use std::num::NonZeroUsize;
use std::sync::mpsc;
use std::time::Duration;

const WORKERS: NonZeroUsize = match NonZeroUsize::new(4) {
    Some(workers) => workers,
    None => NonZeroUsize::MIN,
};

/// Ethernet + IPv4 + TCP packet with no payload.
fn tcp_packet(src: ([u8; 4], u16), dst: ([u8; 4], u16)) -> Frame {
    let mut packet = vec![0u8; 54];
    packet[12] = 0x08; // EtherType IPv4
    packet[14] = 0x45; // version 4, IHL 5
    packet[16..18].copy_from_slice(&40u16.to_be_bytes());
    packet[23] = 0x06; // protocol TCP
    packet[26..30].copy_from_slice(&src.0);
    packet[30..34].copy_from_slice(&dst.0);
    packet[34..36].copy_from_slice(&src.1.to_be_bytes());
    packet[36..38].copy_from_slice(&dst.1.to_be_bytes());
    packet[46] = 0x50; // data offset 5
    Frame::new(LinkType::Ethernet, packet)
}

/// Worker index of a TCP packet.
fn route(packet: &Frame) -> usize {
    HttpPacketProcessor::route(packet).unwrap_or_else(|| panic!("no route")) % WORKERS
}

#[test]
fn test_both_directions_go_to_the_same_worker() {
    for port in 40_000..40_100u16 {
        let client = ([10, 0, 0, 1], port);
        let server = ([10, 0, 0, 2], 80);
        assert_eq!(route(&tcp_packet(client, server)), route(&tcp_packet(server, client)));
    }
}

#[test]
fn test_connections_spread_over_workers() {
    let mut used = [false; 4];
    for port in 40_000..40_064u16 {
        if let Some(slot) =
            used.get_mut(route(&tcp_packet(([10, 0, 0, 1], port), ([10, 0, 0, 2], 80))))
        {
            *slot = true;
        }
    }
    let busy = used.iter().filter(|used| **used).count();
    assert!(busy > 1, "64 connections reached only {busy} worker(s)");
}

#[test]
fn test_every_dispatched_packet_is_processed() {
    let config = ParallelConfig::new(WORKERS.get())
        .and_then(|c| c.with_queue_size(1_000))
        .unwrap_or_else(|e| panic!("invalid config: {e}"));
    let counters = Counters::for_processor::<HttpPacketProcessor>(Some(&config));
    let (tx, _rx) = mpsc::channel();
    let make = || HttpPacketProcessor::new(1_000, None, None, None);
    let mut pool =
        WorkerPool::new(&config, make, &tx, &counters).unwrap_or_else(|e| panic!("pool: {e}"));
    for port in 40_000..40_100u16 {
        pool.dispatch(tcp_packet(([10, 0, 0, 1], port), ([10, 0, 0, 2], 80)));
    }
    pool.finish(Duration::from_secs(60))
        .unwrap_or_else(|e| panic!("finish failed: {e}"));

    let stats = counters.snapshot();
    assert_eq!((stats.packets, stats.processed), (100, 100));
    let workers = stats.pool.map(|p| p.workers).unwrap_or_default();
    assert!(workers.iter().all(|w| w.processed == w.dispatched));
}
