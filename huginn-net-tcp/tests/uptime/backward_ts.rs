//! Timestamps that wrap around or go backward.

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

/// Reordered packets: a few ticks backward give no uptime.
#[test]
fn test_small_backward_movement() {
    assert_eq!(frequency(10_000, 9_998, 30), None);
    assert_eq!(frequency(10_000, 9_998, 200), None);
}

/// As p0f does, a backward step that fits a clock is measured by its size.
#[test]
fn test_backward_movement_that_fits_a_clock() {
    assert_eq!(frequency(1_000_000, 999_900, 100), Some(1000.0));
}

/// Another host behind the same address: far too many ticks for the time between the packets.
#[test]
fn test_large_backward_movement() {
    assert_eq!(frequency(1_000_000, 100_000, 50), None);
    assert_eq!(frequency(1_000_000, 100_000, 200), None);
}
