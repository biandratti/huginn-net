use huginn_net_tcp::ShutdownConfig;
use huginn_net_tcp::parallel::WorkerPool;
use huginn_net_tcp::shutdown::{Next, run_capture};
use pcap_file::pcap::PcapReader;
use std::fs::File;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, mpsc};
use std::thread;
use std::time::{Duration, Instant};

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

#[test]
fn test_shutdown_config_defaults() {
    let config = ShutdownConfig::default();
    assert_eq!(config.drain_delay, Duration::ZERO);
    assert_eq!(config.shutdown_timeout, Duration::from_secs(5));
}

#[test]
fn test_run_capture_stops_at_end_of_input() {
    let mut packets = vec![vec![1u8], vec![2u8], vec![3u8]].into_iter();
    let mut seen = Vec::new();
    run_capture::<String>(
        || packets.next().map_or(Next::End, Next::Packet),
        None,
        Duration::ZERO,
        |packet| {
            seen.push(packet);
            true
        },
    );
    assert_eq!(seen, vec![vec![1u8], vec![2u8], vec![3u8]]);
}

#[test]
fn test_run_capture_continues_after_read_errors() {
    let mut steps = vec![
        Next::Error("bad packet".to_string()),
        Next::Packet(vec![1u8]),
        Next::Idle,
        Next::Packet(vec![2u8]),
    ]
    .into_iter();
    let mut seen = 0usize;
    run_capture(
        || steps.next().unwrap_or(Next::End),
        None,
        Duration::ZERO,
        |_| {
            seen = seen.saturating_add(1);
            true
        },
    );
    assert_eq!(seen, 2);
}

#[test]
fn test_run_capture_stops_when_handler_refuses() {
    let mut handled = 0usize;
    run_capture::<String>(
        || Next::Packet(vec![0u8]),
        None,
        Duration::ZERO,
        |_| {
            handled = handled.saturating_add(1);
            handled < 3
        },
    );
    assert_eq!(handled, 3);
}

/// With no traffic, a live source only returns `Idle`. Cancel must still stop the capture;
/// before `Idle` existed the read blocked until the next packet.
#[test]
fn test_run_capture_sees_cancel_without_traffic() {
    let cancel = Arc::new(AtomicBool::new(false));
    let canceller = Arc::clone(&cancel);
    let setter = thread::spawn(move || {
        thread::sleep(Duration::from_millis(50));
        canceller.store(true, Ordering::Relaxed);
    });

    let start = Instant::now();
    run_capture::<String>(
        || {
            thread::sleep(Duration::from_millis(1));
            Next::Idle
        },
        Some(&cancel),
        Duration::ZERO,
        |_| true,
    );
    let _ = setter.join();
    assert!(start.elapsed() < Duration::from_secs(5), "capture did not stop on cancel");
}

/// After cancel, packets keep being processed for `drain_delay`, then capture stops.
#[test]
fn test_run_capture_keeps_capturing_for_drain_delay() {
    let cancel = AtomicBool::new(true);
    let drain_delay = Duration::from_millis(100);
    let mut handled = 0usize;
    let start = Instant::now();
    run_capture::<String>(
        || {
            thread::sleep(Duration::from_millis(5));
            Next::Packet(vec![0u8])
        },
        Some(&cancel),
        drain_delay,
        |_| {
            handled = handled.saturating_add(1);
            true
        },
    );
    let elapsed = start.elapsed();
    assert!(elapsed >= drain_delay, "stopped before the drain delay: {elapsed:?}");
    assert!(elapsed < Duration::from_secs(5), "did not stop after the drain delay");
    assert!(handled > 1, "packets after cancel were not processed: {handled}");
}

#[test]
fn test_run_capture_without_drain_delay_stops_at_once() {
    let cancel = AtomicBool::new(true);
    let mut handled = 0usize;
    run_capture::<String>(
        || Next::Packet(vec![0u8]),
        Some(&cancel),
        Duration::ZERO,
        |_| {
            handled = handled.saturating_add(1);
            true
        },
    );
    assert_eq!(handled, 0);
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
