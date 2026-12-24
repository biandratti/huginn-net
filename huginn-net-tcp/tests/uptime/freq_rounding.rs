//! Timestamp clock frequency, measured from two packets and rounded.

use huginn_net_tcp::uptime::calculator::round_frequency_p0f_style;
use huginn_net_tcp::uptime::check_ts_tcp;
use huginn_net_tcp::{Connection, ConnectionKey, TcpTimestamp};
use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;
use ttl_cache::TtlCache;

/// Long enough that the time the test itself takes does not change the result.
const ELAPSED_MS: u32 = 100_000;

/// The frequency reported for a clock that ticks at `hz`. `None`: no uptime.
fn reported_frequency(hz: f64) -> Option<f64> {
    let connection = Connection {
        src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        src_port: 50000,
        dst_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        dst_port: 80,
    };
    let first = 1_000_000u32;
    let ticks = (hz * f64::from(ELAPSED_MS) / 1000.0).round() as u32;
    let sent = TcpTimestamp::now(0)
        .recv_time_ms
        .saturating_sub(u64::from(ELAPSED_MS));
    let mut references = TtlCache::new(10);
    references.insert(
        ConnectionKey { connection: connection.clone(), is_client: true },
        TcpTimestamp::new(first, sent),
        Duration::from_secs(60),
    );
    let (uptime, _) = check_ts_tcp(&mut references, &connection, true, first.saturating_add(ticks));
    uptime.map(|uptime| uptime.freq)
}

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
        assert_eq!(round_frequency_p0f_style(f64::from(hz)), expected, "{hz} Hz");
    }
}

#[test]
fn test_common_clocks_are_reported_exactly() {
    let clocks = [
        10.0, 50.0, 100.0, 150.0, 200.0, 250.0, 300.0, 400.0, 500.0, 600.0, 700.0, 800.0, 1000.0,
        1200.0,
    ];
    for hz in clocks {
        assert_eq!(reported_frequency(hz), Some(hz), "{hz} Hz");
    }
}

/// Network jitter moves the measured frequency away from the real one.
#[test]
fn test_jitter_does_not_change_the_reported_frequency() {
    let cases = [
        (100.0, 0.08),
        (100.0, 0.05),
        (1000.0, 0.08),
        (1000.0, 0.05),
        (250.0, 0.05),
        (500.0, 0.05),
    ];
    for (hz, jitter) in cases {
        for measured in [hz * (1.0 - jitter), hz * (1.0 + jitter)] {
            assert_eq!(reported_frequency(measured), Some(hz), "{measured} Hz");
        }
    }
}

/// Valid from 1 to 1500 Hz.
#[test]
fn test_impossible_frequencies_give_no_uptime() {
    for hz in [0.5, 1600.0] {
        assert_eq!(reported_frequency(hz), None, "{hz} Hz");
    }
}
