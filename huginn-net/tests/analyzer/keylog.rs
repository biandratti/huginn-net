//! HTTPS with the secrets of its client. What each capture has is in `pcap/README.md`.

use huginn_net::{AnalysisConfig, FingerprintResult, HuginnNet, KeyLog, TlsVersion, Transport};
use std::sync::mpsc::channel;

fn analyze(analyzer: &mut HuginnNet<'_>, name: &str) -> Vec<FingerprintResult> {
    let (sender, receiver) = channel();
    analyzer
        .analyze_file(&format!("../pcap/keylog/{name}.pcap"), sender, None)
        .unwrap_or_else(|e| panic!("not read: {e}"));
    receiver.into_iter().collect()
}

fn analyzer(keylog: KeyLog) -> HuginnNet<'static> {
    let config = AnalysisConfig { matcher_enabled: false, ..Default::default() };
    HuginnNet::new(None, 100, Some(config))
        .unwrap_or_else(|e| panic!("invalid analyzer: {e}"))
        .with_keylog(keylog)
}

fn path(name: &str) -> String {
    format!("../pcap/keylog/{name}.keys")
}

/// One connection gives its SYN, its JA4 and its request. Each run starts again with the same secrets.
#[test]
fn every_protocol_of_a_connection_is_read() {
    let name = "tls13-firefox";
    for keylog in [KeyLog::from_file(path(name)), KeyLog::follow(path(name))] {
        let mut analyzer = analyzer(keylog.unwrap_or_else(|e| panic!("{name}: {e}")));
        for _ in 0..2 {
            let results = analyze(&mut analyzer, name);
            assert!(results.iter().any(|result| result.tcp_syn.is_some()));
            assert!(results.iter().any(|result| result.tls_client.is_some()));
            let requests: Vec<_> = results.iter().flat_map(|r| &r.http_requests).collect();
            let [request] = requests.as_slice() else {
                panic!("one request was expected: {requests:?}");
            };
            let akamai = request.sig.akamai.as_ref().map(ToString::to_string);
            let firefox = "1:65536;2:0;4:131072;5:16384|12517377|0|m,p,a,s";
            assert_eq!(akamai.as_deref(), Some(firefox));
            let tls13 = Transport::Tls { version: TlsVersion::Tls13, cipher_suite: 0x1302 };
            assert_eq!(request.transport, tls13);
        }
    }
}

/// Also the requests after the first, whatever the order of the two methods.
#[test]
fn every_request_is_read() {
    let keylog = || KeyLog::from_file(path("tls13-http11")).unwrap_or_else(|e| panic!("{e}"));
    for mut analyzer in [
        analyzer(keylog()).with_all_http_requests(),
        analyzer(KeyLog::parse(b""))
            .with_all_http_requests()
            .with_keylog(keylog()),
    ] {
        let results = analyze(&mut analyzer, "tls13-http11");
        assert_eq!(results.iter().flat_map(|r| &r.http_requests).count(), 2);
    }
}

#[test]
fn a_connection_without_secrets_is_counted() {
    let mut analyzer = analyzer(KeyLog::parse(b""));
    let stats = analyzer.stats();
    let results = analyze(&mut analyzer, "tls13-firefox");
    assert!(results.iter().all(|result| result.http_requests.is_empty()));
    let stats = stats.snapshot();
    let undecrypted: Vec<_> = stats
        .metrics()
        .filter(|metric| metric.name == "huginn_net.connections.undecrypted")
        .map(|metric| (metric.protocol, metric.value))
        .collect();
    assert_eq!(undecrypted, [("tcp", 0), ("http", 1), ("tls", 0)]);
}
