use huginn_net_db::{SharedTcpSignatureMatcher, TcpDatabase};
use huginn_net_tcp::HuginnNetTcp;
use huginn_net_tcp::output::{MatchQuality, TcpAnalysisResult};
use serde::Deserialize;
use std::fs;
use std::path::Path;
use std::sync::Arc;
use std::sync::mpsc;

#[derive(Deserialize, Debug)]
struct PcapSnapshot {
    pcap_path: String,
    expected_connections: usize,
    connections: Vec<ConnectionSnapshot>,
}

#[derive(Deserialize, Debug)]
struct ConnectionSnapshot {
    source: EndpointSnapshot,
    destination: EndpointSnapshot,
    tcp_analysis: TcpAnalysisSnapshot,
}

#[derive(Deserialize, Debug)]
struct EndpointSnapshot {
    ip: String,
    port: u16,
}

#[derive(Deserialize, Debug)]
struct TcpAnalysisSnapshot {
    syn: Option<TcpSignalSnapshot>,
    syn_ack: Option<TcpSignalSnapshot>,
    client_mtu: Option<MtuSnapshot>,
    server_mtu: Option<MtuSnapshot>,
    client_uptime: Option<UptimeSnapshot>,
    server_uptime: Option<UptimeSnapshot>,
}

#[derive(Deserialize, Debug)]
struct TcpSignalSnapshot {
    os_name: Option<String>,
    os_family: Option<String>,
    os_variant: Option<String>,
    quality: Option<String>,
    #[serde(default)]
    fuzzy: Option<String>,
    raw_signature: String,
}

#[derive(Deserialize, Debug)]
struct MtuSnapshot {
    link_type: Option<String>,
    raw_mtu: u16,
}

#[derive(Deserialize, Debug)]
struct UptimeSnapshot {
    uptime_days: u32,
    raw_frequency: String,
}

fn load_snapshot(name: &str) -> PcapSnapshot {
    let path = format!("tests/snapshots/{name}.json");
    let content =
        fs::read_to_string(&path).unwrap_or_else(|_| panic!("failed to read snapshot: {path}"));
    serde_json::from_str(&content)
        .unwrap_or_else(|e| panic!("failed to parse snapshot {path}: {e}"))
}

fn run_pcap_with_matcher(pcap_path: &str) -> Vec<TcpAnalysisResult> {
    assert!(Path::new(pcap_path).exists(), "PCAP not found: {pcap_path}");

    let db = TcpDatabase::load_default().unwrap_or_else(|e| panic!("failed to load database: {e}"));
    let matcher = Arc::new(SharedTcpSignatureMatcher::new(Arc::new(db)));

    let mut analyzer = HuginnNetTcp::new(1000)
        .unwrap_or_else(|e| panic!("invalid analyzer: {e}"))
        .with_matcher(matcher);

    let (tx, rx) = mpsc::channel();
    analyzer
        .analyze_file(pcap_path, tx, None)
        .unwrap_or_else(|e| panic!("PCAP analysis failed: {e}"));

    rx.into_iter().collect()
}

fn assert_quality(actual: &MatchQuality, expected: &str, ctx: &str) {
    match actual {
        MatchQuality::Matched(rank) => {
            let expected_q: f32 = expected
                .strip_prefix("Matched(")
                .and_then(|s| s.strip_suffix(")"))
                .unwrap_or_else(|| panic!("{ctx}: unexpected quality format: {expected}"))
                .parse()
                .unwrap_or_else(|_| panic!("{ctx}: cannot parse quality float: {expected}"));
            let quality = rank.as_quality();
            assert!(
                (quality - expected_q).abs() < 0.01,
                "{ctx}: quality mismatch, expected {expected_q}, got {quality}"
            );
        }
        MatchQuality::NotMatched => assert_eq!(expected, "NotMatched", "{ctx}"),
        MatchQuality::Disabled => assert_eq!(expected, "Disabled", "{ctx}"),
    }
}

fn assert_fuzzy(actual: &MatchQuality, expected: &str, ctx: &str) {
    let rendered = actual
        .fuzzy()
        .map_or_else(|| "none".to_string(), ToString::to_string);
    assert_eq!(rendered, expected, "{ctx}: tolerated difference");
}

fn assert_connection(actual: &TcpAnalysisResult, expected: &ConnectionSnapshot, idx: usize) {
    if let (Some(actual_syn), Some(exp_syn)) = (&actual.syn, &expected.tcp_analysis.syn) {
        assert_eq!(
            actual_syn.source.ip.to_string(),
            expected.source.ip,
            "connection {idx}: SYN source IP"
        );
        assert_eq!(
            actual_syn.source.port, expected.source.port,
            "connection {idx}: SYN source port"
        );
        assert_eq!(
            actual_syn.destination.ip.to_string(),
            expected.destination.ip,
            "connection {idx}: SYN destination IP"
        );
        assert_eq!(
            actual_syn.destination.port, expected.destination.port,
            "connection {idx}: SYN destination port"
        );
        assert_eq!(
            actual_syn.sig.to_string(),
            exp_syn.raw_signature,
            "connection {idx}: SYN raw signature"
        );

        if let Some(expected_name) = &exp_syn.os_name {
            let os =
                actual_syn.os_matched.os.as_ref().unwrap_or_else(|| {
                    panic!("connection {idx}: expected OS match for SYN, got None")
                });
            assert_eq!(&os.name, expected_name, "connection {idx}: SYN os_name");
        } else {
            assert!(
                actual_syn.os_matched.os.is_none(),
                "connection {idx}: expected no OS match for SYN, got {:?}",
                actual_syn.os_matched.os.as_ref().map(|os| &os.name)
            );
        }

        if let Some(expected_family) = &exp_syn.os_family {
            let os = actual_syn
                .os_matched
                .os
                .as_ref()
                .unwrap_or_else(|| panic!("connection {idx}: expected OS for SYN family"));
            assert_eq!(
                os.family.as_deref(),
                Some(expected_family.as_str()),
                "connection {idx}: SYN os_family"
            );
        }

        if let Some(expected_variant) = &exp_syn.os_variant {
            let os = actual_syn
                .os_matched
                .os
                .as_ref()
                .unwrap_or_else(|| panic!("connection {idx}: expected OS for SYN variant"));
            assert_eq!(
                os.variant.as_deref(),
                Some(expected_variant.as_str()),
                "connection {idx}: SYN os_variant"
            );
        }

        if let Some(expected_quality) = &exp_syn.quality {
            assert_quality(
                &actual_syn.os_matched.quality,
                expected_quality,
                &format!("connection {idx} SYN"),
            );
        }

        if let Some(expected_fuzzy) = &exp_syn.fuzzy {
            assert_fuzzy(
                &actual_syn.os_matched.quality,
                expected_fuzzy,
                &format!("connection {idx} SYN"),
            );
        }
    }

    if let (Some(actual_syn_ack), Some(exp_syn_ack)) =
        (&actual.syn_ack, &expected.tcp_analysis.syn_ack)
    {
        assert_eq!(
            actual_syn_ack.source.ip.to_string(),
            expected.source.ip,
            "connection {idx}: SYN-ACK source IP"
        );
        assert_eq!(
            actual_syn_ack.source.port, expected.source.port,
            "connection {idx}: SYN-ACK source port"
        );
        assert_eq!(
            actual_syn_ack.sig.to_string(),
            exp_syn_ack.raw_signature,
            "connection {idx}: SYN-ACK raw signature"
        );

        if let Some(expected_name) = &exp_syn_ack.os_name {
            let os = actual_syn_ack.os_matched.os.as_ref().unwrap_or_else(|| {
                panic!("connection {idx}: expected OS match for SYN-ACK, got None")
            });
            assert_eq!(&os.name, expected_name, "connection {idx}: SYN-ACK os_name");
        } else {
            assert!(
                actual_syn_ack.os_matched.os.is_none(),
                "connection {idx}: expected no OS match for SYN-ACK, got {:?}",
                actual_syn_ack.os_matched.os.as_ref().map(|os| &os.name)
            );
        }

        if let Some(expected_quality) = &exp_syn_ack.quality {
            assert_quality(
                &actual_syn_ack.os_matched.quality,
                expected_quality,
                &format!("connection {idx} SYN-ACK"),
            );
        }

        if let Some(expected_fuzzy) = &exp_syn_ack.fuzzy {
            assert_fuzzy(
                &actual_syn_ack.os_matched.quality,
                expected_fuzzy,
                &format!("connection {idx} SYN-ACK"),
            );
        }
    }

    for (side, actual, expected) in [
        ("client", &actual.client_mtu, &expected.tcp_analysis.client_mtu),
        ("server", &actual.server_mtu, &expected.tcp_analysis.server_mtu),
    ] {
        assert_eq!(
            actual.as_ref().map(|mtu| mtu.mtu),
            expected.as_ref().map(|mtu| mtu.raw_mtu),
            "connection {idx}: {side} MTU raw value"
        );
        if let (Some(actual_mtu), Some(exp_mtu)) = (actual, expected) {
            if let Some(expected_link_type) = &exp_mtu.link_type {
                assert_eq!(
                    format!("{:?}", actual_mtu.link),
                    *expected_link_type,
                    "connection {idx}: {side} MTU link_type"
                );
            }
        }
    }

    for (side, actual, expected) in [
        ("client", &actual.client_uptime, &expected.tcp_analysis.client_uptime),
        ("server", &actual.server_uptime, &expected.tcp_analysis.server_uptime),
    ] {
        assert_eq!(
            actual
                .as_ref()
                .map(|uptime| (uptime.days, format!("{:.2}", uptime.freq))),
            expected
                .as_ref()
                .map(|uptime| (uptime.uptime_days, uptime.raw_frequency.clone())),
            "connection {idx}: {side} uptime"
        );
    }
}

fn run_golden_test(snapshot_name: &str) {
    let snapshot = load_snapshot(snapshot_name);
    let results = run_pcap_with_matcher(&snapshot.pcap_path);

    assert_eq!(
        results.len(),
        snapshot.expected_connections,
        "{snapshot_name}: expected {} connections, got {}",
        snapshot.expected_connections,
        results.len()
    );

    for (i, (actual, expected)) in results.iter().zip(snapshot.connections.iter()).enumerate() {
        assert_connection(actual, expected, i);
    }
}

#[test]
fn test_golden_tcp_pcap_with_matcher() {
    let cases = [
        "macos_tcp_flags.pcap",
        "fp_tcp_android13.pcapng",
        "fp_tcp_android16.pcapng",
        "fp_tcp_freebsd15.pcap",
        "fp_tcp_iOS15_iPhone.pcapng",
        "fp_tcp_iOS18_iPad.pcapng",
        "fp_tcp_iOS27_iphone.pcapng",
        "fp_tcp_iPadOS27.pcapng",
        "fp_tcp_linux_ubuntu24.pcap",
        "fp_tcp_macos27.pcapng",
        "fp_tcp_win10.pcapng",
        "fp_tcp_win11.pcapng",
        // add more snapshot names here as pcap files are added
    ];
    for name in cases {
        run_golden_test(name);
    }
}
