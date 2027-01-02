//! Analyzer metrics.

use huginn_net::output::FingerprintResult;
use huginn_net::{
    AnalysisConfig, AnalyzerStats, FilterConfig, HuginnNet, HuginnNetError, HuginnNetStats,
    InvalidConfig, PortFilter,
};
use pcap_file::pcap::{PcapPacket, PcapReader, PcapWriter};
use std::collections::BTreeSet;
use std::fs::File;
use std::path::PathBuf;
use std::sync::mpsc;
use std::time::Duration;

const PCAP: &str = "../pcap/http-simple-get.pcap";

fn read_pcap(path: &str) -> Vec<(Duration, Vec<u8>)> {
    let file = File::open(path).unwrap_or_else(|e| panic!("failed to open {path}: {e}"));
    let mut reader = PcapReader::new(file).unwrap_or_else(|e| panic!("failed to read {path}: {e}"));
    let mut packets = Vec::new();
    while let Some(packet) = reader.next_packet() {
        let packet = packet.unwrap_or_else(|e| panic!("bad packet in {path}: {e}"));
        packets.push((packet.timestamp(), packet.data().to_vec()));
    }
    packets
}

fn pcap_len() -> u64 {
    u64::try_from(read_pcap(PCAP).len()).unwrap_or(u64::MAX)
}

/// Writes `packets` to a temporary pcap with the header of [`PCAP`].
fn write_pcap(name: &str, packets: &[(Duration, Vec<u8>)]) -> PathBuf {
    let source = File::open(PCAP).unwrap_or_else(|e| panic!("failed to open {PCAP}: {e}"));
    let header = PcapReader::new(source)
        .unwrap_or_else(|e| panic!("failed to read {PCAP}: {e}"))
        .header();
    let path =
        std::env::temp_dir().join(format!("huginn-net-stats-{name}-{}.pcap", std::process::id()));
    let file =
        File::create(&path).unwrap_or_else(|e| panic!("failed to create {}: {e}", path.display()));
    let mut writer = PcapWriter::with_header(file, header)
        .unwrap_or_else(|e| panic!("failed to write pcap header: {e}"));
    for (timestamp, data) in packets {
        let orig_len =
            u32::try_from(data.len()).unwrap_or_else(|e| panic!("packet too large: {e}"));
        let packet = PcapPacket::new(*timestamp, orig_len, data.as_slice())
            .unwrap_or_else(|e| panic!("invalid packet: {e}"));
        writer
            .write_packet(&packet)
            .unwrap_or_else(|e| panic!("failed to write packet: {e}"));
    }
    path
}

fn analyzer(config: AnalysisConfig) -> HuginnNet<'static> {
    let config = AnalysisConfig { matcher_enabled: false, ..config };
    HuginnNet::new(None, 1000, Some(config)).unwrap_or_else(|e| panic!("invalid analyzer: {e}"))
}

fn run(analyzer: &mut HuginnNet<'_>, path: &str) -> Vec<FingerprintResult> {
    let (sender, receiver) = mpsc::channel();
    analyzer
        .analyze_file(path, sender, None)
        .unwrap_or_else(|e| panic!("analysis failed: {e}"));
    receiver.try_iter().collect()
}

fn block<'a>(stats: &'a Option<AnalyzerStats>, protocol: &str) -> &'a AnalyzerStats {
    stats
        .as_ref()
        .unwrap_or_else(|| panic!("{protocol} statistics missing"))
}

fn kind(stats: &AnalyzerStats, kind: &str) -> u64 {
    stats
        .results
        .iter()
        .find(|r| r.kind == kind)
        .map_or(0, |r| r.count)
}

fn sent(results: &[FingerprintResult], has: fn(&FingerprintResult) -> bool) -> u64 {
    u64::try_from(results.iter().filter(|r| has(r)).count()).unwrap_or(u64::MAX)
}

fn assert_results_match(stats: &HuginnNetStats, results: &[FingerprintResult]) {
    let tcp = block(&stats.tcp, "tcp");
    assert_eq!(kind(tcp, "syn"), sent(results, |r| r.tcp_syn.is_some()));
    assert_eq!(kind(tcp, "syn_ack"), sent(results, |r| r.tcp_syn_ack.is_some()));
    assert_eq!(kind(tcp, "client_mtu"), sent(results, |r| r.tcp_client_mtu.is_some()));
    assert_eq!(kind(tcp, "server_mtu"), sent(results, |r| r.tcp_server_mtu.is_some()));
    assert_eq!(kind(tcp, "client_uptime"), sent(results, |r| r.tcp_client_uptime.is_some()));
    assert_eq!(kind(tcp, "server_uptime"), sent(results, |r| r.tcp_server_uptime.is_some()));
    let http = block(&stats.http, "http");
    assert_eq!(kind(http, "request"), sent(results, |r| !r.http_requests.is_empty()));
    assert_eq!(kind(http, "response"), sent(results, |r| r.http_response.is_some()));
    let tls = block(&stats.tls, "tls");
    assert_eq!(kind(tls, "client_hello"), sent(results, |r| r.tls_client.is_some()));
}

#[test]
fn test_stats_account_for_every_packet_per_protocol() {
    let mut analyzer = analyzer(AnalysisConfig::default());
    let results = run(&mut analyzer, PCAP);
    let stats = analyzer.stats().snapshot();

    for (protocol, block) in [("tcp", &stats.tcp), ("http", &stats.http), ("tls", &stats.tls)] {
        let block = self::block(block, protocol);
        assert_eq!(block.protocol, protocol);
        assert_eq!(block.packets, pcap_len());
        assert_eq!(block.processed, block.packets);
        assert_eq!((block.filtered, block.errors), (0, 0));
        assert_eq!(block.dropped, Some(0));
        assert!(block.workers.is_empty());
    }
    assert!(kind(block(&stats.tcp, "tcp"), "syn") > 0);
    assert!(kind(block(&stats.http, "http"), "request") > 0);
    assert_results_match(&stats, &results);
}

#[test]
fn test_only_results_with_content_are_sent() {
    let mut analyzer = analyzer(AnalysisConfig::default());
    let results = run(&mut analyzer, PCAP);

    assert!(!results.is_empty());
    assert!(results.iter().all(|r| !r.is_empty()));
    assert!(u64::try_from(results.len()).unwrap_or(u64::MAX) < pcap_len());
}

#[test]
fn test_disabled_protocol_has_no_statistics() {
    let config = AnalysisConfig { tls_enabled: false, http_enabled: false, ..Default::default() };
    let mut analyzer = analyzer(config);
    run(&mut analyzer, PCAP);
    let stats = analyzer.stats().snapshot();

    assert!(stats.http.is_none());
    assert!(stats.tls.is_none());
    assert_eq!(block(&stats.tcp, "tcp").processed, pcap_len());
    assert_eq!(stats.protocols().count(), 1);
    assert_eq!(stats.to_string().lines().count(), 1);
}

#[test]
fn test_filtered_packets_counted_for_every_protocol() {
    let mut analyzer = analyzer(AnalysisConfig::default())
        .with_filter(FilterConfig::new().with_port_filter(PortFilter::new().destination(1)));
    let results = run(&mut analyzer, PCAP);
    let stats = analyzer.stats().snapshot();

    assert!(results.is_empty());
    for block in stats.protocols() {
        assert_eq!(block.filtered, pcap_len(), "{}", block.protocol);
        assert_eq!(block.processed, pcap_len(), "{}", block.protocol);
        assert!(block.results.iter().all(|r| r.count == 0), "{}", block.protocol);
    }
}

#[test]
fn test_stats_are_cumulative_over_runs() {
    let mut analyzer = analyzer(AnalysisConfig::default());
    let handle = analyzer.stats();
    run(&mut analyzer, PCAP);
    let first = handle.snapshot();
    run(&mut analyzer, PCAP);
    let second = handle.snapshot();

    for (first, second) in first.protocols().zip(second.protocols()) {
        assert_eq!(second.packets, first.packets.saturating_mul(2), "{}", first.protocol);
    }
}

#[test]
fn test_not_tcp_is_no_error_and_a_broken_header_is_an_error_for_all() {
    let mut packets = read_pcap(PCAP);
    let Some((timestamp, first)) = packets.first().cloned() else {
        panic!("{PCAP} is empty");
    };
    // IPv4 protocol byte (Ethernet 14 + offset 9) set to UDP.
    let mut udp = first.clone();
    udp[23] = 17;
    // TCP and IP headers cut short.
    let (mut cut_tcp, mut cut_ip) = (first.clone(), first);
    cut_tcp.truncate(14 + 20 + 8);
    cut_ip.truncate(14 + 19);
    packets = vec![(timestamp, udp), (timestamp, cut_tcp), (timestamp, cut_ip)];
    let path = write_pcap("stages", &packets);

    let mut analyzer = analyzer(AnalysisConfig::default());
    let results = run(&mut analyzer, &path.to_string_lossy());
    let stats = analyzer.stats().snapshot();
    let _ = std::fs::remove_file(&path);

    assert!(results.is_empty());
    for block in stats.protocols() {
        assert_eq!((block.packets, block.ignored), (3, 1), "{}", block.protocol);
        assert_eq!(block.processed, 2, "{}", block.protocol);
        assert_eq!(block.errors, 2, "{}", block.protocol);
    }
}

/// A result the receiver never gets is not counted.
#[test]
fn test_results_without_a_receiver_are_not_counted() {
    let mut analyzer = analyzer(AnalysisConfig::default());
    let (sender, receiver) = mpsc::channel();
    drop(receiver);
    analyzer
        .analyze_file(PCAP, sender, None)
        .unwrap_or_else(|e| panic!("analysis failed: {e}"));
    for block in analyzer.stats().snapshot().protocols() {
        assert!(block.results.iter().all(|r| r.count == 0), "{block}");
    }
}

#[test]
fn test_metrics_carry_every_enabled_protocol() {
    let mut analyzer = analyzer(AnalysisConfig::default());
    run(&mut analyzer, PCAP);
    let stats = analyzer.stats().snapshot();

    let protocols: BTreeSet<&str> = stats.metrics().map(|m| m.protocol).collect();
    assert_eq!(protocols, BTreeSet::from(["http", "tcp", "tls"]));
    assert!(stats.metrics().all(|m| m.worker.is_none()));
    let processed = stats
        .metrics()
        .filter(|m| m.name == huginn_net::metrics::PACKETS_PROCESSED.name)
        .count();
    assert_eq!(processed, 3);
    assert_eq!(stats.to_string().lines().count(), 3);
}

#[test]
fn test_stats_handle_is_send_and_sync() {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<huginn_net::HuginnNetStatsHandle>();
}

/// The request comes with flags TCP rejects: an error for TCP only, and HTTP still reads it.
#[test]
fn test_failing_protocol_does_not_stop_the_others() {
    let mut packets = read_pcap(PCAP);
    // Ethernet 14 + IPv4 20 + TCP flags offset 13.
    let Some((_, request)) = packets
        .iter_mut()
        .find(|(_, data)| data.windows(4).any(|bytes| bytes == b"GET "))
    else {
        panic!("{PCAP} has no request");
    };
    request[47] = 0x08; // PSH alone
    let path = write_pcap("independent", &packets);

    let mut analyzer = analyzer(AnalysisConfig::default());
    let results = run(&mut analyzer, &path.to_string_lossy());
    let stats = analyzer.stats().snapshot();
    let _ = std::fs::remove_file(&path);

    assert_eq!(sent(&results, |r| !r.http_requests.is_empty()), 1);
    assert_results_match(&stats, &results);
    assert_eq!(block(&stats.tcp, "tcp").errors, 1);
    assert_eq!(block(&stats.http, "http").errors, 0);
    assert_eq!(block(&stats.tls, "tls").errors, 0);
}

/// A later IP fragment has no TCP header: an error for every protocol, and nothing is read.
#[test]
fn test_later_ip_fragment_is_an_error_for_all() {
    let Some((timestamp, mut fragment)) = read_pcap(PCAP)
        .into_iter()
        .find(|(_, data)| data.windows(4).any(|bytes| bytes == b"GET "))
    else {
        panic!("{PCAP} has no request");
    };
    // Ethernet 14 + IPv4 fragment offset 6.
    fragment[20..22].copy_from_slice(&0x0010u16.to_be_bytes());
    let path = write_pcap("fragment", &[(timestamp, fragment)]);

    let mut analyzer = analyzer(AnalysisConfig::default());
    let results = run(&mut analyzer, &path.to_string_lossy());
    let stats = analyzer.stats().snapshot();
    let _ = std::fs::remove_file(&path);

    assert!(results.is_empty());
    for block in stats.protocols() {
        assert_eq!((block.processed, block.errors), (1, 1), "{}", block.protocol);
    }
}

#[test]
fn test_connections_forgotten_for_lack_of_room_are_counted() {
    let packets = read_pcap(PCAP);
    let template = |find: fn(&[u8]) -> bool| {
        packets
            .iter()
            .find(|(_, data)| find(data))
            .cloned()
            .unwrap_or_else(|| panic!("packet not found in {PCAP}"))
    };
    // Ethernet 14 + IPv4 20: TCP source port at 34, flags at 47.
    let syn = template(|data| data[47] == 0x02);
    let request = template(|data| data.windows(4).any(|bytes| bytes == b"GET "));
    let burst: Vec<_> = [syn, request]
        .iter()
        .flat_map(|(timestamp, data)| {
            (1000..1200u16).map(move |port| {
                let mut data = data.clone();
                data[34..36].copy_from_slice(&port.to_be_bytes());
                (*timestamp, data)
            })
        })
        .collect();
    let path = write_pcap("burst", &burst);

    let config = AnalysisConfig { matcher_enabled: false, ..Default::default() };
    let mut analyzer =
        HuginnNet::new(None, 100, Some(config)).unwrap_or_else(|e| panic!("invalid analyzer: {e}"));
    let results = run(&mut analyzer, &path.to_string_lossy());
    let stats = analyzer.stats().snapshot();
    let _ = std::fs::remove_file(&path);

    assert_eq!(sent(&results, |r| !r.http_requests.is_empty()), 100);
    assert_eq!(block(&stats.http, "http").evicted, 100);
    assert_eq!(block(&stats.tcp, "tcp").evicted, 100, "without their SYN+ACK");
    assert_eq!(block(&stats.tls, "tls").evicted, 0, "no ClientHello was being read");
    assert!(stats.protocols().all(|block| block.errors == 0));
}

/// The capture ends in the middle of a request, after a copy of the SYN.
#[test]
fn test_what_the_end_of_the_capture_cuts_is_counted() {
    let packets = read_pcap(PCAP);
    // Ethernet 14 + IPv4 20: TCP flags at 47.
    let is_syn = |data: &[u8]| data[47] == 0x02;
    let is_request = |data: &[u8]| data.windows(4).any(|bytes| bytes == b"GET ");
    let find = |find: &dyn Fn(&[u8]) -> bool| {
        packets
            .iter()
            .find(|(_, data)| find(data))
            .cloned()
            .unwrap_or_else(|| panic!("packet not found in {PCAP}"))
    };
    let (syn, (timestamp, mut request)) = (find(&is_syn), find(&is_request));
    // Without its last byte, also in the length of the IP packet.
    request.pop();
    let length = u16::from_be_bytes([request[16], request[17]]).saturating_sub(1);
    request[16..18].copy_from_slice(&length.to_be_bytes());
    let path = write_pcap("incomplete", &[syn.clone(), syn, (timestamp, request)]);

    let mut analyzer = analyzer(AnalysisConfig::default());
    let results = run(&mut analyzer, &path.to_string_lossy());
    let stats = analyzer.stats().snapshot();
    let _ = std::fs::remove_file(&path);

    assert_eq!(sent(&results, |r| !r.http_requests.is_empty()), 0);
    let counts = |stats: &Option<AnalyzerStats>, name| {
        let stats = block(stats, name);
        (stats.repeated, stats.evicted, stats.incomplete, stats.errors)
    };
    assert_eq!(counts(&stats.tcp, "tcp"), (Some(1), 0, None, 0));
    assert_eq!(counts(&stats.http, "http"), (None, 0, Some(1), 0));
    assert_eq!(counts(&stats.tls, "tls"), (None, 0, Some(0), 0));
}

#[test]
fn test_no_connections_is_refused() {
    let config = AnalysisConfig { matcher_enabled: false, ..Default::default() };
    match HuginnNet::new(None, 0, Some(config)) {
        Err(HuginnNetError::InvalidConfig(InvalidConfig::ZeroMaxConnections)) => {}
        Err(e) => panic!("other error: {e}"),
        Ok(_) => panic!("zero connections accepted"),
    }
}

#[test]
fn test_no_protocol_is_refused() {
    let config = AnalysisConfig {
        tcp_enabled: false,
        http_enabled: false,
        tls_enabled: false,
        matcher_enabled: false,
    };
    match HuginnNet::new(None, 1000, Some(config)) {
        Err(HuginnNetError::NoProtocol) => {}
        Err(e) => panic!("other error: {e}"),
        Ok(_) => panic!("an analyzer without protocols accepted"),
    }
}

/// Each block is what that protocol's own analyzer counts, also for packets that are odd or broken.
#[test]
fn test_blocks_match_the_protocol_crates() {
    let mut packets = read_pcap(PCAP);
    packets.extend(read_pcap("../pcap/sigalg-grease.pcap"));
    let Some((timestamp, first)) = packets.first().cloned() else {
        panic!("{PCAP} is empty");
    };
    // Ethernet 14 + IPv4 20: IPv4 protocol at 23, fragment offset at 20, TCP flags at 47.
    let variant = |change: fn(&mut Vec<u8>)| {
        let mut data = first.clone();
        change(&mut data);
        (timestamp, data)
    };
    packets.extend([
        variant(|data| data[23] = 17),                               // UDP
        variant(|data| data.truncate(14 + 20 + 8)),                  // TCP header cut short
        variant(|data| data.truncate(14 + 8)),                       // IPv4 header cut short
        variant(|data| data[20..22].copy_from_slice(&[0x20, 0x00])), // first fragment
        variant(|data| data[20..22].copy_from_slice(&[0x00, 0x10])), // later fragment
        variant(|data| data[47] = 0x05),                             // FIN and RST
        variant(|data| data[47] = 0),                                // no flags
        variant(|data| data.fill(0)),                                // not IP
    ]);
    let file = write_pcap("crates", &packets);
    let path = file.to_string_lossy();

    let mut facade = analyzer(AnalysisConfig::default());
    run(&mut facade, &path);
    let stats = facade.stats().snapshot();

    // Results are kept until the end: they only count if the receiver is there.
    let (sender, _tcp_results) = mpsc::channel();
    let mut tcp =
        huginn_net_tcp::HuginnNetTcp::new(1000).unwrap_or_else(|e| panic!("invalid analyzer: {e}"));
    tcp.analyze_file(&path, sender, None)
        .unwrap_or_else(|e| panic!("TCP analysis failed: {e}"));
    let (sender, _http_results) = mpsc::channel();
    let mut http = huginn_net_http::HuginnNetHttp::new(1000)
        .unwrap_or_else(|e| panic!("invalid analyzer: {e}"));
    http.analyze_file(&path, sender, None)
        .unwrap_or_else(|e| panic!("HTTP analysis failed: {e}"));
    let (sender, _tls_results) = mpsc::channel();
    let mut tls =
        huginn_net_tls::HuginnNetTls::new(1000).unwrap_or_else(|e| panic!("invalid analyzer: {e}"));
    tls.analyze_file(&path, sender, None)
        .unwrap_or_else(|e| panic!("TLS analysis failed: {e}"));
    let _ = std::fs::remove_file(&file);

    assert_eq!(block(&stats.http, "http").to_string(), http.stats().snapshot().to_string());
    assert_eq!(block(&stats.tls, "tls").to_string(), tls.stats().snapshot().to_string());
    assert_eq!(block(&stats.tcp, "tcp").to_string(), tcp.stats().snapshot().to_string());
}

#[test]
fn test_every_http_request_is_an_option() {
    for (path, requests) in
        [("../pcap/http-keep-alive.pcap", 4), ("../pcap/http2-requests.pcap", 10)]
    {
        let read = |mut analyzer: HuginnNet<'static>, expected: u64| {
            // Each run starts with the same options.
            for runs in 1..=2 {
                let results = run(&mut analyzer, path);
                let sent: usize = results.iter().map(|r| r.http_requests.len()).sum();
                assert_eq!(u64::try_from(sent), Ok(expected), "{path}");
                let stats = analyzer.stats().snapshot();
                assert_eq!(kind(block(&stats.http, "http"), "request"), expected * runs, "{path}");
                assert!(stats.protocols().all(|block| block.errors == 0), "{path}");
            }
        };
        read(analyzer(AnalysisConfig::default()), 1);
        read(analyzer(AnalysisConfig::default()).with_all_http_requests(), requests);
    }
}

/// The same as the crate of each protocol.
#[test]
fn test_only_what_a_protocol_counts_is_reported() {
    let stats = analyzer(AnalysisConfig::default()).stats().snapshot();
    let counted = |stats: &Option<AnalyzerStats>, name| {
        let stats = block(stats, name);
        (stats.repeated, stats.incomplete, stats.undecrypted)
    };
    assert_eq!(counted(&stats.tcp, "tcp"), (Some(0), None, None));
    let undecrypted = cfg!(feature = "http-keylog").then_some(0);
    assert_eq!(counted(&stats.http, "http"), (None, Some(0), undecrypted));
    assert_eq!(counted(&stats.tls, "tls"), (None, Some(0), None));
}
