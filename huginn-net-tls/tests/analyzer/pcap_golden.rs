use huginn_net_tls::{HuginnNetTls, TlsClientOutput, TlsVersion};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;
use std::sync::mpsc;
use std::thread;

#[derive(Debug, Deserialize, Serialize)]
struct PcapSnapshot {
    pcap_file: String,
    pcap_path: String,
    expected_connections: usize,
    /// ClientHellos that cannot be read. None, if the snapshot does not say it.
    #[serde(default)]
    expected_errors: u64,
    connections: Vec<ConnectionSnapshot>,
}

#[derive(Debug, Deserialize, Serialize)]
struct ConnectionSnapshot {
    /// What is special in it.
    case: Option<String>,
    source: EndpointSnapshot,
    destination: EndpointSnapshot,
    tls: TlsSnapshot,
}

#[derive(Debug, Deserialize, Serialize)]
struct EndpointSnapshot {
    ip: String,
    port: u16,
}

#[derive(Debug, Deserialize, Serialize)]
struct TlsSnapshot {
    version: String,
    sni: Option<String>,
    alpn: Option<String>,
    cipher_suites_count: usize,
    extensions_count: usize,
    has_signature_algorithms: bool,
    has_elliptic_curves: bool,
    ja4: Ja4Snapshot,
    ja4_original: Ja4Snapshot,
    #[cfg(feature = "stable-v1")]
    ja4_stable_v1: Ja4Snapshot,
}

#[derive(Debug, Deserialize, Serialize)]
struct Ja4Snapshot {
    full: String,
    ja4_a: String,
    ja4_b: String,
    ja4_c: String,
    raw: String,
}

fn load_snapshot(pcap_file: &str) -> PcapSnapshot {
    let snapshot_path = format!("tests/snapshots/{pcap_file}.json");
    let snapshot_content = fs::read_to_string(&snapshot_path)
        .unwrap_or_else(|_| panic!("Failed to read snapshot file: {snapshot_path}"));

    serde_json::from_str(&snapshot_content)
        .unwrap_or_else(|e| panic!("Failed to parse snapshot JSON: {e}"))
}

/// The results of a capture, and how many packets gave an error.
fn analyze_pcap_file(pcap_path: &str) -> (Vec<TlsClientOutput>, u64) {
    assert!(Path::new(pcap_path).exists(), "PCAP file must exist: {pcap_path}");

    let mut analyzer = HuginnNetTls::new(10000).unwrap_or_else(|e| panic!("invalid analyzer: {e}"));
    let stats = analyzer.stats();
    let (sender, receiver) = mpsc::channel::<TlsClientOutput>();

    let pcap_file = pcap_path.to_string();
    let handle = thread::spawn(move || analyzer.analyze_file(&pcap_file, sender, None));

    let mut results = Vec::new();
    for tls_output in receiver {
        results.push(tls_output);
    }

    match handle.join() {
        Ok(Ok(())) => {}
        Ok(Err(e)) => {
            panic!("PCAP analysis failed: {e}");
        }
        Err(e) => {
            panic!("Thread join failed: {e:?}");
        }
    }

    (results, stats.snapshot().errors)
}

fn assert_connection_matches_snapshot(
    actual: &TlsClientOutput,
    expected: &ConnectionSnapshot,
    connection_index: usize,
) {
    assert_eq!(
        actual.source.ip.to_string(),
        expected.source.ip,
        "Connection {connection_index}: Source IP mismatch"
    );
    assert_eq!(
        actual.source.port, expected.source.port,
        "Connection {connection_index}: Source port mismatch"
    );

    assert_eq!(
        actual.destination.ip.to_string(),
        expected.destination.ip,
        "Connection {connection_index}: Destination IP mismatch"
    );

    assert_eq!(
        actual.destination.port, expected.destination.port,
        "Connection {connection_index}: Destination port mismatch"
    );

    let expected_version = match expected.tls.version.as_str() {
        "V1_3" => TlsVersion::V1_3,
        "V1_2" => TlsVersion::V1_2,
        "V1_1" => TlsVersion::V1_1,
        "V1_0" => TlsVersion::V1_0,
        "Ssl3_0" => TlsVersion::Ssl3_0,
        // A draft of TLS 1.3.
        "7f12" => TlsVersion::Unknown(0x7F12),
        _ => panic!("Unknown TLS version: {}", expected.tls.version),
    };

    assert_eq!(
        actual.sig.client_hello.version, expected_version,
        "Connection {connection_index}: TLS version mismatch"
    );

    assert_eq!(
        actual.sig.client_hello.sni, expected.tls.sni,
        "Connection {connection_index}: SNI mismatch"
    );

    // The snapshots have it as text, with what is not ASCII escaped.
    let alpn = &actual.sig.client_hello.alpn;
    let alpn = alpn.as_ref().map(|alpn| alpn.escape_ascii().to_string());
    assert_eq!(alpn, expected.tls.alpn, "Connection {connection_index}: ALPN mismatch");

    assert_eq!(
        actual.sig.client_hello.cipher_suites.len(),
        expected.tls.cipher_suites_count,
        "Connection {connection_index}: Cipher suites count mismatch"
    );

    assert_eq!(
        actual.sig.client_hello.extensions.len(),
        expected.tls.extensions_count,
        "Connection {connection_index}: Extensions count mismatch"
    );

    assert_eq!(
        !actual.sig.client_hello.signature_algorithms.is_empty(),
        expected.tls.has_signature_algorithms,
        "Connection {connection_index}: Signature algorithms presence mismatch"
    );

    // Elliptic curves presence
    assert_eq!(
        !actual.sig.client_hello.elliptic_curves.is_empty(),
        expected.tls.has_elliptic_curves,
        "Connection {connection_index}: Elliptic curves presence mismatch"
    );

    assert_eq!(
        actual.sig.ja4.full.to_string(),
        expected.tls.ja4.full,
        "Connection {connection_index}: JA4 full fingerprint mismatch"
    );

    assert_eq!(
        actual.sig.ja4.ja4_a, expected.tls.ja4.ja4_a,
        "Connection {connection_index}: JA4_a mismatch"
    );

    assert_eq!(
        actual.sig.ja4.ja4_b, expected.tls.ja4.ja4_b,
        "Connection {connection_index}: JA4_b mismatch"
    );

    assert_eq!(
        actual.sig.ja4.ja4_c, expected.tls.ja4.ja4_c,
        "Connection {connection_index}: JA4_c mismatch"
    );

    assert_eq!(
        actual.sig.ja4.raw.to_string(),
        expected.tls.ja4.raw,
        "Connection {connection_index}: JA4 raw mismatch"
    );

    assert_eq!(
        actual.sig.ja4_original.full.to_string(),
        expected.tls.ja4_original.full,
        "Connection {connection_index}: JA4 original full fingerprint mismatch"
    );

    assert_eq!(
        actual.sig.ja4_original.ja4_a, expected.tls.ja4_original.ja4_a,
        "Connection {connection_index}: JA4 original ja4_a mismatch"
    );

    assert_eq!(
        actual.sig.ja4_original.ja4_b, expected.tls.ja4_original.ja4_b,
        "Connection {connection_index}: JA4 original ja4_b mismatch"
    );

    assert_eq!(
        actual.sig.ja4_original.ja4_c, expected.tls.ja4_original.ja4_c,
        "Connection {connection_index}: JA4 original ja4_c mismatch"
    );

    assert_eq!(
        actual.sig.ja4_original.raw.to_string(),
        expected.tls.ja4_original.raw,
        "Connection {connection_index}: JA4 original raw mismatch"
    );

    #[cfg(feature = "stable-v1")]
    assert_eq!(
        actual.sig.ja4_stable_v1.full.to_string(),
        expected.tls.ja4_stable_v1.full,
        "Connection {connection_index}: JA4 stable v1 full fingerprint mismatch"
    );

    #[cfg(feature = "stable-v1")]
    assert_eq!(
        actual.sig.ja4_stable_v1.ja4_a, expected.tls.ja4_stable_v1.ja4_a,
        "Connection {connection_index}: JA4 stable v1 ja4_a mismatch"
    );

    #[cfg(feature = "stable-v1")]
    assert_eq!(
        actual.sig.ja4_stable_v1.ja4_b, expected.tls.ja4_stable_v1.ja4_b,
        "Connection {connection_index}: JA4 stable v1 ja4_b mismatch"
    );

    #[cfg(feature = "stable-v1")]
    assert_eq!(
        actual.sig.ja4_stable_v1.ja4_c, expected.tls.ja4_stable_v1.ja4_c,
        "Connection {connection_index}: JA4 stable v1 ja4_c mismatch"
    );

    #[cfg(feature = "stable-v1")]
    assert_eq!(
        actual.sig.ja4_stable_v1.raw.to_string(),
        expected.tls.ja4_stable_v1.raw,
        "Connection {connection_index}: JA4 stable v1 raw mismatch"
    );
}

/// Golden test: compares PCAP analysis output against known-good JSON snapshots
fn test_pcap_with_snapshot(pcap_file: &str) {
    let snapshot = load_snapshot(pcap_file);
    assert_capture_matches(&snapshot.pcap_path, &snapshot);
}

fn assert_capture_matches(pcap_file: &str, snapshot: &PcapSnapshot) {
    let (results, errors) = analyze_pcap_file(pcap_file);
    assert_eq!(errors, snapshot.expected_errors, "Errors in {pcap_file}");

    assert_eq!(
        results.len(),
        snapshot.expected_connections,
        "Expected {} connections in {}, found {}",
        snapshot.expected_connections,
        pcap_file,
        results.len()
    );

    for (i, (actual, expected)) in results.iter().zip(snapshot.connections.iter()).enumerate() {
        if let Some(case) = &expected.case {
            println!("Connection {i}: {case}");
        }
        assert_connection_matches_snapshot(actual, expected, i);
    }
}

#[test]
fn test_golden_sigalg_grease_pcap() {
    test_pcap_with_snapshot("sigalg-grease.pcap");
}

/// From the captures of the JA4 repository of FoxIO, converted from pcapng. The first ALPN value is
/// the bytes `ba ad`, so JA4 takes it in hexadecimal: `bd`, as the specification says and tshark
/// gives. The tools of FoxIO still give `99`.
#[test]
fn test_golden_non_ascii_alpn_pcap() {
    test_pcap_with_snapshot("tls-non-ascii-alpn.pcap");
}

/// Not real traffic: ClientHellos made by hand, one connection for each case (`case` in the
/// snapshot), and the last three are broken. The expected values are computed from the text of the
/// JA4 specification, not copied from our output. tshark 4.2.2 gives the same JA4, but for the ALPN
/// `h2-`, where it does not follow the specification.
#[test]
fn test_golden_rare_client_hellos_pcap() {
    test_pcap_with_snapshot("tls-rare-client-hellos.pcap");
}

/// Written by Wireshark: the same traffic as the pcap files.
#[test]
fn test_golden_pcapng() {
    for (pcapng, pcap) in [
        ("sigalg-grease.pcapng", "sigalg-grease.pcap"),
        ("tls-non-ascii-alpn.pcapng", "tls-non-ascii-alpn.pcap"),
        ("two-interfaces.pcapng", "tls-alpn-h2.pcap"),
    ] {
        println!("Running golden test for: {pcapng}");
        assert_capture_matches(&format!("../pcap/{pcapng}"), &load_snapshot(pcap));
    }
}

#[test]
fn test_golden_pcap_snapshots() {
    let golden_test_cases = [
        "tls13.pcap",                  // Draft 18 of TLS 1.3, over IPv6
        "mysql-tls.pcap",              // VLAN tag, and TLS starts inside another protocol
        "tls-split-client-hello.pcap", // ClientHello in two packets
        "openssl-ssl3.pcap",           // SSL 3.0, without extensions
        "tls12.pcap",
        "tls-alpn-h2.pcap", // IPv6 TLS 1.2 with NULL datalink format
        // Named for Safari but the traffic is Chromium (ALPS 0x44cd, shuffled
        // extension order, Chrome cipher list). Session types flip across the
        // six hellos; s1 must stay one key.
        "macos_safari_tls_extensions.pcap",
        "macos_tcp_flags.pcap",
        "sigalg-grease.pcap",
    ];

    for pcap_file in golden_test_cases {
        println!("Running golden test for: {pcap_file}");
        test_pcap_with_snapshot(pcap_file);
    }
}

#[cfg(feature = "stable-v1")]
#[test]
fn test_pcap_group_yields_single_ja4_s1() {
    use std::collections::{BTreeMap, BTreeSet};

    let snapshot = load_snapshot("macos_safari_tls_extensions.pcap");
    let (results, _) = analyze_pcap_file(&snapshot.pcap_path);
    assert!(results.len() > 1, "need several hellos to group");

    let mut groups: BTreeMap<_, Vec<&TlsClientOutput>> = BTreeMap::new();
    for out in &results {
        let key = (
            out.source.ip.to_string(),
            out.sig.client_hello.sni.clone(),
            out.sig.client_hello.alpn.clone().unwrap_or_default(),
        );
        groups.entry(key).or_default().push(out);
    }

    let mut collapsed_groups = 0;
    for (key, members) in &groups {
        let ja4: BTreeSet<&str> = members.iter().map(|m| m.sig.ja4.full.value()).collect();
        let s1: BTreeSet<&str> = members
            .iter()
            .map(|m| m.sig.ja4_stable_v1.full.value())
            .collect();

        assert_eq!(s1.len(), 1, "{key:?}: expected one JA4_s1, got {s1:?} (JA4 was {ja4:?})");
        if ja4.len() > 1 {
            collapsed_groups += 1;
        }
    }

    assert!(
        collapsed_groups > 0,
        "this pcap must contain at least one group that official JA4 splits, \
         otherwise it does not exercise the collapse"
    );
}

#[cfg(feature = "stable-v1")]
fn analyze_pcap_with(pcap_path: &str, analyzer: HuginnNetTls) -> Vec<TlsClientOutput> {
    assert!(Path::new(pcap_path).exists(), "PCAP file must exist: {pcap_path}");
    let mut analyzer = analyzer;
    let (sender, receiver) = mpsc::channel::<TlsClientOutput>();
    let pcap_file = pcap_path.to_string();
    let handle = thread::spawn(move || analyzer.analyze_file(&pcap_file, sender, None));
    let mut results = Vec::new();
    for tls_output in receiver {
        results.push(tls_output);
    }
    match handle.join() {
        Ok(Ok(())) => {}
        Ok(Err(e)) => {
            panic!("PCAP analysis failed: {e}");
        }
        Err(e) => {
            panic!("Thread join failed: {e:?}");
        }
    }

    results
}

#[cfg(feature = "stable-v1")]
#[test]
fn test_analyzer_s1_excluded_extensions_widens_denylist() {
    let snapshot = load_snapshot("macos_safari_tls_extensions.pcap");
    let (canonical, _) = analyze_pcap_file(&snapshot.pcap_path);
    let empty_excluded = analyze_pcap_with(
        &snapshot.pcap_path,
        HuginnNetTls::new(10000)
            .unwrap_or_else(|e| panic!("invalid analyzer: {e}"))
            .with_s1_excluded_extensions([]),
    );
    let widened = analyze_pcap_with(
        &snapshot.pcap_path,
        HuginnNetTls::new(10000)
            .unwrap_or_else(|e| panic!("invalid analyzer: {e}"))
            .with_s1_excluded_extensions([0x44cd]),
    );

    assert!(!canonical.is_empty());
    assert_eq!(canonical.len(), empty_excluded.len());
    assert_eq!(canonical.len(), widened.len());

    for i in 0..canonical.len() {
        assert_eq!(
            canonical[i].sig.ja4_stable_v1.full.value(),
            empty_excluded[i].sig.ja4_stable_v1.full.value()
        );
        assert_ne!(
            canonical[i].sig.ja4_stable_v1.full.value(),
            widened[i].sig.ja4_stable_v1.full.value()
        );
        assert_eq!(canonical[i].sig.ja4.full.value(), widened[i].sig.ja4.full.value());
        assert!(canonical[i].sig.client_hello.extensions.contains(&0x44cd));
    }
}
