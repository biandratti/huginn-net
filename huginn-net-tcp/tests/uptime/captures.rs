//! The uptimes of real captures, with the values p0f 3.09b prints for them.

use huginn_net_tcp::HuginnNetTcp;
use huginn_net_tcp::output::UptimeOutput;
use std::sync::mpsc;

fn printed(uptime: &UptimeOutput) -> String {
    format!(
        "{} {}: {} days {} hrs {} min (modulo {} days) {:.2} Hz",
        uptime.role,
        uptime.source.port,
        uptime.days,
        uptime.hours,
        uptime.min,
        uptime.up_mod_days,
        uptime.freq
    )
}

/// Every uptime of a capture, sorted.
fn uptimes(file: &str) -> Vec<String> {
    let (sender, results) = mpsc::channel();
    HuginnNetTcp::new(100)
        .unwrap_or_else(|e| panic!("invalid analyzer: {e}"))
        .analyze_pcap(&format!("../pcap/{file}"), sender, None)
        .unwrap_or_else(|e| panic!("{file}: {e}"));
    let mut uptimes: Vec<String> = results
        .iter()
        .flat_map(|result| [result.client_uptime, result.server_uptime])
        .flatten()
        .map(|uptime| printed(&uptime))
        .collect();
    uptimes.sort();
    uptimes
}

#[test]
fn test_uptime_of_macos_tcp_flags() {
    assert_eq!(
        uptimes("macos_tcp_flags.pcap"),
        [
            "client 61311: 23 days 7 hrs 17 min (modulo 49 days) 942.86 Hz",
            "server 443: 23 days 8 hrs 6 min (modulo 49 days) 971.43 Hz",
        ]
    );
}

/// Once per side of each of the six connections. Each client port has its own random offset.
#[test]
fn test_uptime_of_macos_safari() {
    let uptimes = uptimes("macos_safari_tls_extensions.pcap");
    assert_eq!(uptimes.len(), 12, "{uptimes:#?}");
    for expected in [
        "client 59834: 27 days 4 hrs 23 min (modulo 49 days) 1000.00 Hz",
        "client 59837: 13 days 6 hrs 45 min (modulo 49 days) 1000.00 Hz",
        "server 443: 38 days 7 hrs 26 min (modulo 49 days) 1000.00 Hz",
    ] {
        assert!(uptimes.iter().any(|uptime| uptime == expected), "{expected}: {uptimes:#?}");
    }
}

/// No packet comes from 25 ms to 30 s after the handshake.
#[test]
fn test_no_uptime_in_a_short_capture() {
    assert_eq!(uptimes("http-simple-get.pcap"), Vec::<String>::new());
}
