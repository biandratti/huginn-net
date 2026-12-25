//! Timestamps that wrap around or go backward.

use crate::support::Flow;
use crate::uptime_between;

fn frequency(first: u32, second: u32, elapsed_ms: u64) -> Option<f64> {
    uptime_between((first, 0), (second, elapsed_ms)).map(|uptime| uptime.freq)
}

#[test]
fn test_normal_forward_progression() {
    assert_eq!(frequency(500_000, 500_100, 100), Some(1000.0));
}

/// A counter that passes `u32::MAX` keeps going forward.
#[test]
fn test_timestamp_wraparound() {
    assert_eq!(frequency(u32::MAX - 49, 50, 100), Some(1000.0));
}

/// Packets out of order, within 100 ms: wait for the next one.
#[test]
fn test_a_bit_older_timestamp_is_ignored() {
    let mut flow = Flow::new();
    flow.syn((1_000_000, 0));
    flow.syn_ack((0, 0));
    assert!(flow.client((999_990, 30)).is_none());
    assert_eq!(flow.client((1_000_100, 100)).map(|uptime| uptime.freq), Some(1000.0));
}

/// Another host behind the same address: no clock goes back.
#[test]
fn test_timestamps_that_go_back_are_not_a_clock() {
    for older in [(999_900, 100), (100_000, 50)] {
        let mut flow = Flow::new();
        flow.syn((1_000_000, 0));
        flow.syn_ack((0, 0));
        assert!(flow.client(older).is_none(), "{older:?}");
        assert!(flow.client((1_000_200, 200)).is_none(), "{older:?}");
    }
}
