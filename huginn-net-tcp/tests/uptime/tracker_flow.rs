//! The uptime of each side, once per connection.

use crate::support::Flow;

fn frequency(uptime: Option<huginn_net_tcp::UptimeOutput>) -> Option<f64> {
    uptime.map(|uptime| uptime.freq)
}

/// Each side is compared only with its own handshake.
#[test]
fn test_client_and_server_have_their_own_clock() {
    let mut flow = Flow::new();
    flow.syn((1_000_000, 0));
    flow.syn_ack((5_000_000, 40));
    assert_eq!(frequency(flow.client((1_000_100, 100))), Some(1000.0));
    assert_eq!(frequency(flow.server((5_000_010, 140))), Some(100.0));
}

/// The first packet that can be measured gives the uptime, and the next ones do not change it.
#[test]
fn test_uptime_is_reported_once_per_connection() {
    let mut flow = Flow::new();
    flow.syn((1_000_000, 0));
    flow.syn_ack((0, 0));
    assert!(flow.client((1_000_005, 5)).is_none(), "too soon");
    assert_eq!(frequency(flow.client((1_000_100, 100))), Some(1000.0));
    for later in [(1_000_140, 200), (1_000_300, 300), (1_001_000, 1_000)] {
        assert!(flow.client(later).is_none(), "{later:?}");
    }
}

/// What is not a clock is not measured again.
#[test]
fn test_no_uptime_after_a_frequency_that_is_not_a_clock() {
    let mut flow = Flow::new();
    flow.syn((1_000_000, 0));
    flow.syn_ack((0, 0));
    assert!(flow.client((1_100_000, 100)).is_none(), "1 MHz");
    assert!(flow.client((1_000_200, 200)).is_none());
}

/// Without the whole handshake there is no uptime, as in p0f.
#[test]
fn test_no_uptime_without_the_handshake() {
    let mut flow = Flow::new();
    flow.syn((1_000_000, 0));
    assert!(flow.client((1_000_100, 100)).is_none(), "no SYN+ACK");
    assert!(flow.client((1_000_200, 200)).is_none(), "no SYN+ACK");

    let mut flow = Flow::new();
    flow.syn_ack((5_000_000, 0));
    assert!(flow.server((5_000_100, 100)).is_none(), "no SYN");
    assert!(flow.client((1_000_100, 100)).is_none(), "no SYN");
}

/// Zero is a host that hides its clock.
#[test]
fn test_no_uptime_with_a_timestamp_of_zero() {
    let mut flow = Flow::new();
    flow.syn((0, 0));
    flow.syn_ack((0, 0));
    assert!(flow.client((100, 100)).is_none());
}

/// A SYN+ACK sent again does not move the reference.
#[test]
fn test_a_repeated_syn_ack_is_ignored() {
    let mut flow = Flow::new();
    flow.syn((1_000_000, 0));
    flow.syn_ack((5_000_000, 0));
    flow.syn_ack((5_000_090, 90));
    assert_eq!(frequency(flow.server((5_000_100, 100))), Some(1000.0));
}
