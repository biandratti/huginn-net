#[cfg(feature = "uptime")]
use huginn_net_tcp::output::UptimeOutput;
use huginn_net_tcp::{HuginnNetTcp, HuginnNetTcpError, TcpAnalysisResult};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;
use std::sync::mpsc;

#[derive(Debug, Deserialize, Serialize)]
struct PcapSnapshot {
    pcap_file: String,
    pcap_path: String,
    expected_connections: usize,
    connections: Vec<ConnectionSnapshot>,
}

#[derive(Debug, Deserialize, Serialize)]
struct ConnectionSnapshot {
    source: EndpointSnapshot,
    destination: EndpointSnapshot,
    tcp_analysis: TcpAnalysisSnapshot,
}

#[derive(Debug, Deserialize, Serialize)]
struct EndpointSnapshot {
    ip: String,
    port: u16,
}

#[derive(Debug, Deserialize, Serialize)]
struct TcpAnalysisSnapshot {
    syn: Option<SynSnapshot>,
    syn_ack: Option<SynAckSnapshot>,
    client_mtu: Option<MtuSnapshot>,
    server_mtu: Option<MtuSnapshot>,
    client_uptime: Option<UptimeSnapshot>,
    server_uptime: Option<UptimeSnapshot>,
}

#[derive(Debug, Deserialize, Serialize)]
struct SynSnapshot {
    raw_signature: String,
}

#[derive(Debug, Deserialize, Serialize)]
struct SynAckSnapshot {
    raw_signature: String,
}

#[derive(Debug, Deserialize, Serialize)]
struct MtuSnapshot {
    raw_mtu: u16,
}

#[derive(Debug, PartialEq, Deserialize, Serialize)]
struct UptimeSnapshot {
    uptime_days: u32,
    uptime_hours: u32,
    uptime_minutes: u32,
    modulo_days: u32,
    raw_frequency: String,
}

impl TcpAnalysisSnapshot {
    /// Whether the enabled features report any of it.
    fn is_reported(&self) -> bool {
        (cfg!(feature = "syn") && self.syn.is_some())
            || (cfg!(feature = "syn-ack") && self.syn_ack.is_some())
            || (cfg!(feature = "mtu") && (self.client_mtu.is_some() || self.server_mtu.is_some()))
            || (cfg!(feature = "uptime")
                && (self.client_uptime.is_some() || self.server_uptime.is_some()))
    }
}

fn load_snapshot(pcap_file: &str) -> PcapSnapshot {
    let snapshot_path = format!("tests/snapshots/{pcap_file}.json");
    let snapshot_content = fs::read_to_string(&snapshot_path)
        .unwrap_or_else(|_| panic!("Failed to read snapshot file: {snapshot_path}"));

    serde_json::from_str(&snapshot_content)
        .unwrap_or_else(|e| panic!("Failed to parse snapshot JSON: {e}"))
}

fn analyze_pcap_file(pcap_path: &str) -> Result<Vec<TcpAnalysisResult>, HuginnNetTcpError> {
    assert!(Path::new(pcap_path).exists(), "PCAP file must exist: {pcap_path}");

    let mut analyzer = HuginnNetTcp::new(1000).unwrap_or_else(|e| panic!("invalid analyzer: {e}"));
    let (sender, receiver) = mpsc::channel::<TcpAnalysisResult>();

    analyzer.analyze_file(pcap_path, sender, None)?;

    Ok(receiver.into_iter().collect())
}

fn assert_connection_matches_snapshot(
    actual: &TcpAnalysisResult,
    expected: &ConnectionSnapshot,
    connection_index: usize,
) {
    #[cfg(feature = "syn")]
    assert_eq!(
        actual.syn.is_some(),
        expected.tcp_analysis.syn.is_some(),
        "Connection {connection_index}: SYN presence mismatch"
    );
    #[cfg(feature = "syn-ack")]
    assert_eq!(
        actual.syn_ack.is_some(),
        expected.tcp_analysis.syn_ack.is_some(),
        "Connection {connection_index}: SYN-ACK presence mismatch"
    );

    #[cfg(feature = "syn")]
    if let (Some(actual_syn), Some(expected_syn)) = (&actual.syn, &expected.tcp_analysis.syn) {
        assert_eq!(
            actual_syn.source.ip.to_string(),
            expected.source.ip,
            "Connection {connection_index}: SYN source IP mismatch"
        );
        assert_eq!(
            actual_syn.source.port, expected.source.port,
            "Connection {connection_index}: SYN source port mismatch"
        );
        assert_eq!(
            actual_syn.destination.ip.to_string(),
            expected.destination.ip,
            "Connection {connection_index}: SYN destination IP mismatch"
        );
        assert_eq!(
            actual_syn.destination.port, expected.destination.port,
            "Connection {connection_index}: SYN destination port mismatch"
        );
        assert_eq!(
            actual_syn.sig.to_string(),
            expected_syn.raw_signature,
            "Connection {connection_index}: SYN raw signature mismatch"
        );
    }

    #[cfg(feature = "syn-ack")]
    if let (Some(actual_syn_ack), Some(expected_syn_ack)) =
        (&actual.syn_ack, &expected.tcp_analysis.syn_ack)
    {
        assert_eq!(
            actual_syn_ack.source.ip.to_string(),
            expected.source.ip,
            "Connection {connection_index}: SYN-ACK source IP mismatch"
        );
        assert_eq!(
            actual_syn_ack.source.port, expected.source.port,
            "Connection {connection_index}: SYN-ACK source port mismatch"
        );
        assert_eq!(
            actual_syn_ack.sig.to_string(),
            expected_syn_ack.raw_signature,
            "Connection {connection_index}: SYN-ACK raw signature mismatch"
        );
    }

    #[cfg(feature = "mtu")]
    for (side, actual, expected) in [
        ("client", &actual.client_mtu, &expected.tcp_analysis.client_mtu),
        ("server", &actual.server_mtu, &expected.tcp_analysis.server_mtu),
    ] {
        assert_eq!(
            actual.as_ref().map(|mtu| mtu.mtu),
            expected.as_ref().map(|mtu| mtu.raw_mtu),
            "Connection {connection_index}: {side} MTU raw value mismatch"
        );
    }

    #[cfg(feature = "uptime")]
    for (side, actual, expected) in [
        ("client", &actual.client_uptime, &expected.tcp_analysis.client_uptime),
        ("server", &actual.server_uptime, &expected.tcp_analysis.server_uptime),
    ] {
        assert_eq!(
            actual.as_ref().map(uptime_snapshot),
            *expected,
            "Connection {connection_index}: {side} uptime mismatch"
        );
    }
}

/// With the frequency as p0f prints it, two decimals.
#[cfg(feature = "uptime")]
fn uptime_snapshot(uptime: &UptimeOutput) -> UptimeSnapshot {
    UptimeSnapshot {
        uptime_days: uptime.days,
        uptime_hours: uptime.hours,
        uptime_minutes: uptime.min,
        modulo_days: uptime.up_mod_days,
        raw_frequency: format!("{:.2}", uptime.freq),
    }
}

/// Golden test: compares PCAP analysis output against known-good JSON snapshots.
fn test_pcap_with_snapshot(pcap_file: &str) {
    let snapshot = load_snapshot(pcap_file);
    let results = analyze_pcap_file(&snapshot.pcap_path)
        .unwrap_or_else(|e| panic!("Failed to analyze PCAP file: {e}"));

    assert_eq!(snapshot.connections.len(), snapshot.expected_connections, "{pcap_file}");
    let connections: Vec<&ConnectionSnapshot> = snapshot
        .connections
        .iter()
        .filter(|connection| connection.tcp_analysis.is_reported())
        .collect();
    assert_eq!(results.len(), connections.len(), "results of {pcap_file}");

    for (i, (actual, expected)) in results.iter().zip(connections).enumerate() {
        assert_connection_matches_snapshot(actual, expected, i);
    }
}

#[test]
fn test_golden_tcp_snapshots() {
    let golden_test_cases = [
        "macos_tcp_flags.pcap",
        "twovlan.pcap",   // Two VLAN tags
        "mysql-tls.pcap", // One VLAN tag
        "tls13.pcap",     // IPv6
        "v6-http.pcap",   // IPv6 between other traffic
    ];

    for pcap_file in golden_test_cases {
        println!("Running golden test for: {pcap_file}");
        test_pcap_with_snapshot(pcap_file);
    }
}

#[test]
fn test_macos_tcp_flags_pcap_snapshot() {
    test_pcap_with_snapshot("macos_tcp_flags.pcap");
}
