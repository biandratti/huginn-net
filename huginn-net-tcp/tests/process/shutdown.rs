//! Old TCP worker pool shutdown. The lifecycle tests (`run_capture`, `ShutdownConfig`) moved to
//! the shared tests (`tests/shared`); these go away with the old pool.

use huginn_net_tcp::parallel::WorkerPool;
use pcap_file::pcap::PcapReader;
use std::fs::File;
use std::sync::mpsc;
use std::time::Duration;

const SOURCE_PCAP: &str = "../pcap/http-simple-get.pcap";

/// The client SYN of `SOURCE_PCAP` (Ethernet + IPv4), sent from `src_ip`. The worker reports
/// one result per valid packet, so the number of results is the number of packets processed.
fn syn_packet(src_ip: [u8; 4]) -> Vec<u8> {
    let file = File::open(SOURCE_PCAP).unwrap_or_else(|e| panic!("failed to open pcap: {e}"));
    let mut reader = PcapReader::new(file).unwrap_or_else(|e| panic!("failed to read pcap: {e}"));
    let mut packet = match reader.next_packet() {
        Some(Ok(packet)) => packet.data().to_vec(),
        _ => panic!("{SOURCE_PCAP} has no first packet"),
    };
    packet[26..30].copy_from_slice(&src_ip);
    packet
}

/// Every queued packet is processed before `shutdown_and_wait` returns.
#[test]
fn test_shutdown_and_wait_processes_every_queued_packet() {
    const PACKETS: usize = 2_000;
    let (tx, rx) = mpsc::channel();
    let pool = WorkerPool::new(1, PACKETS, 16, 10, tx, None, 1000, None)
        .unwrap_or_else(|e| panic!("failed to create pool: {e}"));

    let packet = syn_packet([192, 168, 1, 1]);
    for _ in 0..PACKETS {
        pool.dispatch(packet.clone());
    }
    pool.shutdown_and_wait(Duration::from_secs(60));

    let stats = pool.stats();
    assert_eq!(stats.total_dropped, 0);
    assert_eq!(stats.total_discarded, 0);
    assert_eq!(rx.try_iter().count(), PACKETS);
}

/// With a zero timeout the workers stop at once. Every dispatched packet is either
/// processed or counted as discarded.
#[test]
fn test_shutdown_and_wait_zero_timeout_accounts_for_every_packet() {
    const PACKETS: usize = 2_000;
    let (tx, rx) = mpsc::channel();
    let pool = WorkerPool::new(2, PACKETS, 16, 10, tx, None, 1000, None)
        .unwrap_or_else(|e| panic!("failed to create pool: {e}"));

    let base = syn_packet([192, 168, 0, 0]);
    for i in 0..PACKETS {
        // A different source IP per packet spreads them over both workers.
        let [_, _, hi, lo] = u32::try_from(i).unwrap_or(0).to_be_bytes();
        let mut packet = base.clone();
        packet[28..30].copy_from_slice(&[hi, lo]);
        pool.dispatch(packet);
    }
    pool.shutdown_and_wait(Duration::ZERO);

    let stats = pool.stats();
    let processed = u64::try_from(rx.try_iter().count()).unwrap_or(u64::MAX);
    assert_eq!(stats.total_dropped, 0);
    assert_eq!(processed.saturating_add(stats.total_discarded), stats.total_dispatched);
    let per_worker = stats
        .workers
        .iter()
        .fold(0u64, |total, w| total.saturating_add(w.discarded));
    assert_eq!(per_worker, stats.total_discarded);
}

/// `shutdown` returns at once; the workers still finish their queue.
#[test]
fn test_shutdown_drains_without_waiting() {
    const PACKETS: usize = 500;
    let (tx, rx) = mpsc::channel();
    let pool = WorkerPool::new(1, PACKETS, 16, 10, tx, None, 1000, None)
        .unwrap_or_else(|e| panic!("failed to create pool: {e}"));

    let packet = syn_packet([192, 168, 1, 1]);
    for _ in 0..PACKETS {
        pool.dispatch(packet.clone());
    }
    pool.shutdown();
    drop(pool);

    // The channel closes once the worker has stopped.
    assert_eq!(rx.iter().count(), PACKETS);
}
