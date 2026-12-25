//! Timestamp clock frequency, measured from two packets and rounded.

use crate::uptime_between;
use huginn_net_tcp::uptime::calculator::round_frequency;

/// The ranges of p0f, with their limits.
#[test]
fn test_rounding_follows_p0f() {
    let cases = [
        (0, 1),
        // 1 to 10: as they are.
        (1, 1),
        (5, 5),
        (10, 10),
        // 11 to 50: multiples of 5.
        (11, 10),
        (12, 15),
        (13, 15),
        (17, 20),
        (18, 20),
        (22, 25),
        (48, 50),
        (50, 50),
        // 51 to 100: multiples of 10.
        (51, 50),
        (55, 60),
        (64, 70),
        (95, 100),
        (100, 100),
        // 101 to 500: multiples of 50.
        (101, 100),
        (125, 150),
        (248, 250),
        (275, 300),
        (500, 500),
        // Above 500: multiples of 100.
        (501, 500),
        (650, 700),
        (997, 1000),
        (1050, 1100),
    ];
    for (hz, expected) in cases {
        assert_eq!(round_frequency(f64::from(hz)).get(), expected, "{hz} Hz");
    }
}

/// Valid from 0.7 to 1500 Hz.
#[test]
fn test_impossible_frequencies_give_no_uptime() {
    let measured =
        |ticks| uptime_between((1_000_000, 0), (1_000_000u32.saturating_add(ticks), 10_000));
    assert!(measured(6).is_none());
    assert!(measured(7).is_some());
    assert!(measured(15_000).is_some());
    assert!(measured(15_001).is_none());
}
