use huginn_net_http::parallel::{DispatchResult, PoolStats, WorkerPool, WorkerStats};
use std::sync::mpsc;
use std::time::Duration;

/// Ethernet + IPv4 + TCP packet with the given ports and no payload.
fn tcp_packet(src_port: u16, dst_port: u16) -> Vec<u8> {
    let mut packet = vec![0u8; 54];
    packet[12] = 0x08; // EtherType IPv4
    packet[14] = 0x45; // Version 4, IHL 5
    packet[16..18].copy_from_slice(&40u16.to_be_bytes());
    packet[23] = 0x06; // Protocol TCP
    packet[26..30].copy_from_slice(&[10, 0, 0, 1]);
    packet[30..34].copy_from_slice(&[10, 0, 0, 2]);
    packet[34..36].copy_from_slice(&src_port.to_be_bytes());
    packet[36..38].copy_from_slice(&dst_port.to_be_bytes());
    packet[46] = 0x50; // Data offset 5
    packet
}

/// Sum of one counter over the workers.
fn worker_sum(stats: &PoolStats, count: fn(&WorkerStats) -> u64) -> u64 {
    stats
        .workers
        .iter()
        .fold(0u64, |total, w| total.saturating_add(count(w)))
}

/// Every `dispatch` call is counted once, as dispatched or dropped, on the worker it was routed
/// to, including calls made while the pool is stopping. Each pool total is the sum over the
/// workers.
#[test]
fn test_counters_add_up_per_worker() {
    const CALLS: u16 = 200;
    let (tx, _rx) = mpsc::channel();
    // Small queues, so some packets are dropped.
    let pool = match WorkerPool::new(2, 4, 32, 10, tx, None, None, 1000, None) {
        Ok(pool) => pool,
        Err(e) => panic!("failed to create pool: {e}"),
    };

    for i in 0..CALLS {
        pool.dispatch(tcp_packet(20000u16.wrapping_add(i), 80));
    }
    pool.shutdown_and_wait(Duration::ZERO);

    let late = tcp_packet(12345, 80);
    let late_worker = pool.worker_index_for_packet(&late);
    let before = pool.stats().workers[late_worker].dropped;
    assert_eq!(pool.dispatch(late), DispatchResult::Dropped);

    let stats = pool.stats();
    assert_eq!(stats.workers[late_worker].dropped, before.saturating_add(1));
    assert_eq!(
        stats.total_dispatched.saturating_add(stats.total_dropped),
        u64::from(CALLS).saturating_add(1)
    );
    assert!(stats.total_dropped > 1, "the queues were large enough to never drop");
    assert_eq!(worker_sum(&stats, |w| w.dispatched), stats.total_dispatched);
    assert_eq!(worker_sum(&stats, |w| w.dropped), stats.total_dropped);
    assert_eq!(worker_sum(&stats, |w| w.discarded), stats.total_discarded);
}
