use huginn_net_tcp::uptime::ObservableUptime;
use huginn_net_tcp::uptime::calculator::calculate_uptime_improved_at;
use huginn_net_tcp::{FrequencyState, TcpTimestamp, UptimeTracker};

/// A SYN of the client, received at 0 ms with TSval 1_000_000.
fn tracker_with_syn() -> UptimeTracker {
    let mut tracker = UptimeTracker::new();
    let syn = calculate_uptime_improved_at(&mut tracker, TcpTimestamp::new(1_000_000, 0), true);
    assert!(syn.is_none(), "a SYN gives no uptime");
    assert!(tracker.last_syn.is_some());
    tracker
}

fn response(tracker: &mut UptimeTracker, ts_val: u32, at_ms: u64) -> Option<ObservableUptime> {
    calculate_uptime_improved_at(tracker, TcpTimestamp::new(ts_val, at_ms), false)
}

#[test]
fn test_improved_uptime_tracking() {
    let mut tracker = tracker_with_syn();
    assert_eq!(tracker.cli_freq, FrequencyState::NotCalculated);

    // 100 ticks in 100 ms: 1000 Hz, so TSval 1_000_100 is 16 min 40 s.
    let uptime =
        response(&mut tracker, 1_000_100, 100).unwrap_or_else(|| panic!("no uptime calculated"));
    assert_eq!(uptime.freq, 1000.0);
    assert_eq!((uptime.days, uptime.hours, uptime.min), (0, 0, 16));
    assert_eq!(uptime.up_mod_days, 49);
    assert_eq!(tracker.cli_freq, FrequencyState::Valid(1000));
}

#[test]
fn test_bad_frequency_handling() {
    let mut tracker = tracker_with_syn();

    // One tick is too few.
    assert!(response(&mut tracker, 1_000_001, 100).is_none());
    assert!(tracker.cli_freq.is_invalid());

    // Good on its own, but a bad frequency is not calculated again.
    assert!(response(&mut tracker, 1_000_200, 200).is_none());
    assert!(tracker.cli_freq.is_invalid());
}

#[test]
fn test_frequency_reuse() {
    let mut tracker = tracker_with_syn();
    assert!(response(&mut tracker, 1_000_100, 100).is_some());

    // 200 ticks in 400 ms would be 500 Hz: the first frequency is kept.
    let uptime =
        response(&mut tracker, 1_000_200, 400).unwrap_or_else(|| panic!("no uptime calculated"));
    assert_eq!(uptime.freq, 1000.0);
    assert_eq!(tracker.cli_freq, FrequencyState::Valid(1000));
}

#[test]
fn test_tcp_timestamp_creation() {
    // Test TcpTimestamp creation methods
    let ts1 = TcpTimestamp::new(12345, 67890);
    assert_eq!(ts1.ts_val, 12345);
    assert_eq!(ts1.recv_time_ms, 67890);

    let ts2 = TcpTimestamp::now(54321);
    assert_eq!(ts2.ts_val, 54321);
    assert!(ts2.recv_time_ms > 0); // Should have current time
}

#[test]
fn test_uptime_tracker_methods() {
    let mut tracker = UptimeTracker::new();

    // Test initial state
    assert!(!tracker.has_valid_client_frequency());
    assert!(!tracker.has_valid_server_frequency());
    assert!(matches!(tracker.cli_freq, FrequencyState::NotCalculated));
    assert!(matches!(tracker.srv_freq, FrequencyState::NotCalculated));

    // Test marking frequencies as bad
    tracker.mark_client_frequency_bad();
    assert!(matches!(tracker.cli_freq, FrequencyState::Invalid));
    assert!(!tracker.has_valid_client_frequency());

    tracker.mark_server_frequency_bad();
    assert!(matches!(tracker.srv_freq, FrequencyState::Invalid));
    assert!(!tracker.has_valid_server_frequency());

    // Test setting valid frequencies
    tracker.cli_freq = FrequencyState::Valid(1000);
    tracker.srv_freq = FrequencyState::Valid(100);
    assert!(tracker.has_valid_client_frequency());
    assert!(tracker.has_valid_server_frequency());
    assert_eq!(tracker.cli_freq.value(), Some(1000));
    assert_eq!(tracker.srv_freq.value(), Some(100));
}
