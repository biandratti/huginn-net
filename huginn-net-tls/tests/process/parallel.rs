//! TLS routing through the worker pool.

use huginn_net_tls::TlsPacketProcessor;
use huginn_net_tls::shared::link::{Frame, LinkType};
use huginn_net_tls::shared::pool::{Processor, WorkerPool};
use huginn_net_tls::shared::stats::Counters;
use std::num::NonZeroUsize;
use std::slice;
use std::sync::{Arc, mpsc};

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
    TlsPacketProcessor::route(packet).unwrap_or_else(|| panic!("no route")) % WORKERS
}

#[test]
fn test_one_flow_goes_to_one_worker() {
    let packet = tcp_packet(([10, 0, 0, 1], 40_000), ([10, 0, 0, 2], 443));
    let worker = route(&packet);
    assert!((0..256).all(|_| route(&packet) == worker));
}

#[test]
fn test_flows_spread_over_workers() {
    let mut used = [false; 4];
    for port in 40_000..40_064u16 {
        let packet = tcp_packet(([10, 0, 0, 1], port), ([10, 0, 0, 2], 443));
        if let Some(slot) = used.get_mut(route(&packet)) {
            *slot = true;
        }
    }
    let busy = used.iter().filter(|used| **used).count();
    assert!(busy > 1, "64 flows reached only {busy} worker(s)");
}

#[test]
fn test_packet_that_is_not_tcp_reaches_no_worker() {
    let counters = Counters::new(&TlsPacketProcessor::PROTOCOL, Some(WORKERS));
    let (tx, _rx) = mpsc::channel();
    let make = || TlsPacketProcessor::new(1_000, None, Arc::from([]));
    let mut pool = WorkerPool::new(WORKERS, make, &tx, slice::from_ref(&counters))
        .unwrap_or_else(|e| panic!("pool: {e}"));
    pool.dispatch(Frame::new(LinkType::Ethernet, vec![0u8; 10]));
    pool.finish()
        .unwrap_or_else(|e| panic!("finish failed: {e}"));

    let stats = counters.snapshot();
    assert_eq!((stats.packets, stats.ignored, stats.processed), (1, 1, 0));
}
