//! A SYN+ACK is fingerprinted the same in sequential and parallel mode: its window can be a
//! multiple of the MSS the client sent in its SYN, so the SYN+ACK's worker must have seen it.

use huginn_net_tcp::TcpPacketProcessor;
use huginn_net_tcp::shared::pool::{Outcome, ParallelConfig, Processor, WorkerPool};
use huginn_net_tcp::shared::stats::Counters;
use std::num::NonZeroUsize;
use std::sync::mpsc;
use std::time::Duration;

const SERVER: [u8; 4] = [10, 0, 0, 2];
const CLIENT_PORT: u16 = 50000;
const SERVER_PORT: u16 = 80;
const SYN: u8 = 0x02;
const SYN_ACK: u8 = 0x12;
/// The client's MSS, and a SYN+ACK window that is 7 times it and a multiple of nothing else the
/// window can be expressed in (the server's MSS 1460, 1500, ...).
const CLIENT_MSS: u16 = 1000;
const SERVER_MSS: u16 = 1460;
const WINDOW: u16 = 7000;

/// Ethernet + IPv4 + TCP with an MSS option (IPv4 header at 14, TCP header at 34, 24 bytes).
fn frame(src: ([u8; 4], u16), dst: ([u8; 4], u16), flags: u8, window: u16, mss: u16) -> Vec<u8> {
    let mut f = vec![0u8; 58];
    f[12] = 0x08; // EtherType IPv4
    f[14] = 0x45;
    f[16..18].copy_from_slice(&44u16.to_be_bytes());
    f[22] = 64; // TTL
    f[23] = 6; // TCP
    f[26..30].copy_from_slice(&src.0);
    f[30..34].copy_from_slice(&dst.0);
    f[34..36].copy_from_slice(&src.1.to_be_bytes());
    f[36..38].copy_from_slice(&dst.1.to_be_bytes());
    f[38..42].copy_from_slice(&1000u32.to_be_bytes());
    if flags & 0x10 != 0 {
        f[42..46].copy_from_slice(&1001u32.to_be_bytes());
    }
    f[46] = 6 << 4; // data offset: 24 bytes
    f[47] = flags;
    f[48..50].copy_from_slice(&window.to_be_bytes());
    f[54..56].copy_from_slice(&[2, 4]);
    f[56..58].copy_from_slice(&mss.to_be_bytes());
    f
}

fn handshake(client: [u8; 4]) -> [Vec<u8>; 2] {
    [
        frame((client, CLIENT_PORT), (SERVER, SERVER_PORT), SYN, 64240, CLIENT_MSS),
        frame((SERVER, SERVER_PORT), (client, CLIENT_PORT), SYN_ACK, WINDOW, SERVER_MSS),
    ]
}

fn syn_ack_signature(
    results: impl IntoIterator<Item = huginn_net_tcp::TcpAnalysisResult>,
) -> String {
    results
        .into_iter()
        .find_map(|r| r.syn_ack)
        .map(|s| s.sig.to_string())
        .unwrap_or_else(|| panic!("no SYN+ACK fingerprint"))
}

fn sequential(packets: &[Vec<u8>]) -> String {
    let mut processor = TcpPacketProcessor::new(1000, None, None);
    let results = packets.iter().filter_map(|p| match processor.process(p) {
        Ok(Outcome::Result(r)) => Some(r),
        _ => None,
    });
    syn_ack_signature(results.collect::<Vec<_>>())
}

fn parallel(packets: &[Vec<u8>], workers: usize) -> String {
    let config = ParallelConfig::new(workers).unwrap_or_else(|e| panic!("invalid config: {e}"));
    let counters = Counters::for_processor::<TcpPacketProcessor>(Some(&config));
    let (tx, rx) = mpsc::channel();
    let mut pool =
        WorkerPool::new(&config, || TcpPacketProcessor::new(1000, None, None), &tx, &counters)
            .unwrap_or_else(|e| panic!("pool failed: {e}"));
    drop(tx);
    for packet in packets {
        pool.dispatch(packet.clone());
    }
    pool.finish(Duration::from_secs(60));
    syn_ack_signature(rx.try_iter().collect::<Vec<_>>())
}

#[test]
fn test_syn_ack_window_uses_the_client_mss_in_both_modes() {
    let workers = NonZeroUsize::new(4).unwrap_or(NonZeroUsize::MIN);
    // A client whose SYN goes to another worker than the server's SYN+ACK, if routing splits them.
    let client = (1..=255u8)
        .map(|last| [10, 0, 1, last])
        .find(|&c| {
            let [syn, syn_ack] = handshake(c);
            TcpPacketProcessor::route(&syn, workers) != TcpPacketProcessor::route(&syn_ack, workers)
        })
        .unwrap_or([10, 0, 1, 1]);
    let packets = handshake(client);

    let expected = sequential(&packets);
    assert!(expected.contains(":mss*7,"), "sequential signature: {expected}");
    assert_eq!(parallel(&packets, workers.get()), expected);
}
