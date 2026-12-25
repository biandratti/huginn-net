//! Which pairs of packets give an uptime, and which one.

use crate::uptime_between;

fn frequency(ticks: u32, elapsed_ms: u64) -> Option<f64> {
    uptime_between(
        (1_000_000, 5_000),
        (1_000_000u32.saturating_add(ticks), elapsed_ms.saturating_add(5_000)),
    )
    .map(|uptime| uptime.freq)
}

/// The packets must be 25 ms to 30 s apart.
#[test]
fn test_time_between_packets_limits() {
    assert_eq!(frequency(24, 24), None);
    assert_eq!(frequency(25, 25), Some(1000.0));
    assert_eq!(frequency(30_000, 30_000), Some(1000.0));
    assert_eq!(frequency(30_001, 30_001), None);
}

/// The timestamps must be at least 5 ticks apart.
#[test]
fn test_min_ticks() {
    for ticks in 0..5 {
        assert_eq!(frequency(ticks, 50), None, "{ticks} ticks");
    }
    assert_eq!(frequency(5, 50), Some(100.0));
}

/// The clock of the capture may be set back.
#[test]
fn test_packet_received_before_the_handshake() {
    assert!(uptime_between((1_000_000, 5_000), (1_000_100, 4_900)).is_none());
}

/// The example of the README of p0f: 250 Hz, 0 days 11 hrs 16 min (modulo 198 days).
#[test]
fn test_uptime_of_the_p0f_readme() {
    const TS_VAL: u32 = 250 * 60 * (11 * 60 + 16);
    let uptime = uptime_between((TS_VAL - 250, 0), (TS_VAL, 1_000));
    let uptime = uptime.unwrap_or_else(|| panic!("no uptime"));
    assert_eq!((uptime.days, uptime.hours, uptime.min), (0, 11, 16));
    assert_eq!(uptime.up_mod_days, 198);
    assert_eq!(uptime.freq, 250.0);
}

/// The frequency is reported as measured and the uptime uses it rounded, here to 1000 Hz.
#[test]
fn test_the_uptime_uses_the_rounded_frequency() {
    const DAY: u32 = 24 * 60 * 60 * 1000;
    let uptime = uptime_between((DAY, 0), (DAY + 95, 100)).unwrap_or_else(|| panic!("no uptime"));
    assert_eq!(uptime.freq, 950.0);
    assert_eq!((uptime.days, uptime.hours, uptime.min), (1, 0, 0));
    assert_eq!(uptime.up_mod_days, 49);
}

/// The fastest clock is valid whatever the time is: 129 ticks in 86 ms is exactly 1500 Hz.
#[test]
fn test_exactly_the_highest_frequency() {
    for (ticks, elapsed_ms) in [(39, 26), (129, 86), (213, 142), (258, 172), (15_000, 10_000)] {
        assert_eq!(frequency(ticks, elapsed_ms), Some(1500.0), "{ticks} in {elapsed_ms} ms");
    }
}
