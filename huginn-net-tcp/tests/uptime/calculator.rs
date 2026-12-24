//! Which pairs of packets give an uptime.

use crate::support::Flow;
use crate::uptime_between;

fn frequency(ticks: u32, elapsed_ms: u64) -> Option<f64> {
    uptime_between(
        (1_000_000, 5_000),
        (1_000_000u32.saturating_add(ticks), elapsed_ms.saturating_add(5_000)),
    )
    .map(|uptime| uptime.freq)
}

/// The packets must be 25 ms to 10 min apart.
#[test]
fn test_time_between_packets_limits() {
    assert_eq!(frequency(24, 24), None);
    assert_eq!(frequency(25, 25), Some(1000.0));
    assert_eq!(frequency(600_000, 600_000), Some(1000.0));
    assert_eq!(frequency(600_001, 600_001), None);
}

/// The timestamps must be at least 5 ticks apart.
#[test]
fn test_min_ts_diff_validation() {
    for ticks in 0..5 {
        assert_eq!(frequency(ticks, 50), None, "{ticks} ticks");
    }
    assert_eq!(frequency(5, 50), Some(100.0));
}

/// Each endpoint is compared only with its own packets.
#[test]
fn test_client_and_server_are_tracked_separately() {
    let mut flow = Flow::new();
    assert!(matches!(flow.client((1_000_000, 0)), (None, None)));
    // Would be 1000 Hz against the client's packet.
    assert!(matches!(flow.server((1_000_100, 100)), (None, None)));

    let (client, server) = flow.server((1_000_125, 200));
    assert!(client.is_none());
    assert_eq!(server.map(|uptime| uptime.freq), Some(250.0));

    let (client, server) = flow.client((1_000_200, 200));
    assert_eq!(client.map(|uptime| uptime.freq), Some(1000.0));
    assert!(server.is_none());
}

/// After a bad frequency the endpoint gives no more uptimes.
#[test]
fn test_bad_frequency_is_not_calculated_again() {
    let mut flow = Flow::new();
    assert!(matches!(flow.client((1_000_000, 0)), (None, None)));
    assert!(matches!(flow.client((1_000_001, 100)), (None, None)));
    assert!(matches!(flow.client((1_000_200, 200)), (None, None)));

    assert!(matches!(flow.server((5_000, 0)), (None, None)));
    assert!(matches!(flow.server((5_001, 100)), (None, None)));
    assert!(matches!(flow.server((5_200, 200)), (None, None)));
}
