//! Real clients. What each one sent is in `tests/snapshots/keylog/`, as its server logged it: see `pcap/README.md`.

use huginn_net_http::HuginnNetHttpError::Decrypt;
use huginn_net_http::shared::link::{Capture, Next, Source};
use huginn_net_http::shared::pool::{Outcome, Processor};
use huginn_net_http::{
    DecryptError, HttpPacketProcessor, HttpRequestOutput, HuginnNetHttp, HuginnNetHttpError,
    KeyLog, TlsVersion, Transport, http::Version,
};
use serde::Deserialize;
use std::sync::mpsc;

/// The captures with a snapshot.
const CAPTURES: [&str; 13] = [
    "tls12-aes128",
    "tls12-aes256",
    "tls12-chacha",
    "tls12-chrome",
    "tls12-firefox",
    "tls13-aes128",
    "tls13-chacha",
    "tls13-chrome",
    "tls13-client-cert",
    "tls13-curl-two",
    "tls13-firefox",
    "tls13-http11",
    "tls13-retry",
];

#[derive(Deserialize)]
struct Expected {
    client_port: u16,
    tls: String,
    cipher_suite: u16,
    http: String,
    method: String,
    uri: String,
    headers: Vec<(String, String)>,
    akamai: Option<String>,
}

fn expected(name: &str) -> Vec<Expected> {
    let text = std::fs::read_to_string(format!("tests/snapshots/keylog/{name}.json"));
    let text = text.unwrap_or_else(|e| panic!("{name}: {e}"));
    serde_json::from_str(&text).unwrap_or_else(|e| panic!("{name}: {e}"))
}

fn capture(name: &str) -> String {
    format!("../pcap/keylog/{name}.pcap")
}

fn key_log(name: &str) -> KeyLog {
    let keylog = KeyLog::from_file(format!("../pcap/keylog/{name}.keys"));
    let keylog = keylog.unwrap_or_else(|e| panic!("{name}: {e}"));
    assert_eq!(keylog.invalid_lines(), 0, "{name}");
    keylog
}

fn analyze(mut analyzer: HuginnNetHttp, name: &str) -> Vec<HttpRequestOutput> {
    let (sender, receiver) = mpsc::channel();
    analyzer
        .analyze_file(&capture(name), sender, None)
        .unwrap_or_else(|e| panic!("{name}: {e}"));
    receiver
        .into_iter()
        .flat_map(|result| result.http_requests)
        .collect()
}

fn analyzer() -> HuginnNetHttp {
    HuginnNetHttp::new(100).unwrap_or_else(|e| panic!("{e}"))
}

/// The requests and the errors of a capture, packet by packet.
fn read(name: &str, keylog: KeyLog) -> (Vec<HttpRequestOutput>, Vec<HuginnNetHttpError>) {
    let mut processor = HttpPacketProcessor::new(100, None, None, None)
        .with_all_requests()
        .with_keylog(keylog);
    let mut source = Capture::file(&capture(name)).unwrap_or_else(|e| panic!("{name}: {e}"));
    let (mut requests, mut errors) = (Vec::new(), Vec::new());
    while let Next::Packet(frame) = source
        .next_frame()
        .unwrap_or_else(|e| panic!("{name}: {e}"))
    {
        match processor.process(&frame) {
            Ok(Outcome::Result(result)) => requests.extend(result.http_requests),
            Ok(Outcome::ResultAndError(result, error)) => {
                requests.extend(result.http_requests);
                errors.push(error);
            }
            Ok(Outcome::Nothing | Outcome::Filtered) => {}
            Err(error) => errors.push(error),
        }
    }
    (requests, errors)
}

#[track_caller]
fn assert_request(name: &str, read: &HttpRequestOutput, expected: &Expected) {
    assert_eq!(read.source.port, expected.client_port, "{name}");
    let version = match expected.tls.as_str() {
        "TLSv1.2" => TlsVersion::Tls12,
        "TLSv1.3" => TlsVersion::Tls13,
        other => panic!("{name}: {other}"),
    };
    let transport = Transport::Tls { version, cipher_suite: expected.cipher_suite };
    assert_eq!(read.transport, transport, "{name}");
    let version = match expected.http.as_str() {
        "1.1" => Version::V11,
        "2.0" => Version::V20,
        other => panic!("{name}: {other}"),
    };
    assert_eq!(read.sig.version, version, "{name}");
    assert_eq!(read.sig.method.as_ref(), Some(&expected.method), "{name}");
    assert_eq!(read.sig.uri.as_ref(), Some(&expected.uri), "{name}");
    let headers: Vec<_> = read
        .sig
        .headers
        .iter()
        .map(|header| (header.name.as_str(), header.value.as_deref()))
        .collect();
    let sent: Vec<_> = expected
        .headers
        .iter()
        .map(|(name, value)| (name.as_str(), Some(value.as_str())))
        .collect();
    assert_eq!(headers, sent, "{name}");
    let akamai = read.sig.akamai.as_ref().map(ToString::to_string);
    assert_eq!(akamai, expected.akamai, "{name}");
}

#[test]
fn every_request_is_as_the_server_read_it() {
    let parallel = || {
        let parallel = analyzer().with_parallel(2);
        parallel.unwrap_or_else(|e| panic!("{e}"))
    };
    for name in CAPTURES {
        let expected = expected(name);
        let followed = || {
            let keylog = KeyLog::follow(format!("../pcap/keylog/{name}.keys"));
            keylog.unwrap_or_else(|e| panic!("{name}: {e}"))
        };
        for (analyzer, keylog) in [
            (analyzer(), key_log(name)),
            (parallel(), key_log(name)),
            (analyzer(), followed()),
            (parallel(), followed()),
        ] {
            let analyzer = analyzer.with_all_requests().with_keylog(keylog);
            let requests = analyze(analyzer, name);
            assert_eq!(requests.len(), expected.len(), "{name}");
            for (read, expected) in requests.iter().zip(&expected) {
                assert_request(name, read, expected);
            }
        }
        let first = analyze(analyzer().with_keylog(key_log(name)), name);
        assert_eq!(first.len(), 1, "{name}");
        assert_request(name, &first[0], &expected[0]);
    }
}

#[test]
fn there_is_nothing_without_the_secrets() {
    for name in CAPTURES {
        assert!(analyze(analyzer(), name).is_empty(), "{name}");
        let other_keys = analyzer().with_keylog(KeyLog::parse(b""));
        let stats = other_keys.stats();
        assert!(analyze(other_keys, name).is_empty(), "{name}");
        let stats = stats.snapshot();
        assert!(stats.undecrypted > Some(0), "{name}: {stats}");
        assert_eq!(
            (stats.errors, stats.evicted, stats.incomplete),
            (0, 0, Some(0)),
            "{name}: {stats}"
        );
        // The secrets of other connections.
        let other = if name == "tls13-chrome" {
            "tls12-chrome"
        } else {
            "tls13-chrome"
        };
        let (requests, errors) = read(name, key_log(other));
        assert!(requests.is_empty() && errors.is_empty(), "{name}: {errors:?}");
    }
}

fn uris(requests: &[HttpRequestOutput]) -> Vec<Option<&str>> {
    requests
        .iter()
        .map(|request| request.sig.uri.as_deref())
        .collect()
}

/// Two connections: the second one starts with the data of Chrome 157, before the handshake ends. In the
/// other capture the server does not accept it, and the client sends it again.
#[test]
fn early_data() {
    for name in ["tls13-early-data", "tls13-early-data-rejected"] {
        let (requests, errors) = read(name, key_log(name));
        assert!(errors.is_empty(), "{name}: {errors:?}");
        assert_eq!(uris(&requests), [Some("/")], "{name}");
        let akamai = requests[0].sig.akamai.as_ref().map(ToString::to_string);
        let chrome = "1:65536;2:0;4:6291456;6:262144|15663105|0|m,a,s,p";
        assert_eq!(akamai.as_deref(), Some(chrome), "{name}");
    }
}

/// A KeyUpdate after the first request, and another one after the second.
#[test]
fn key_update() {
    let (requests, errors) = read("tls13-key-update", key_log("tls13-key-update"));
    assert!(errors.is_empty(), "{errors:?}");
    assert_eq!(uris(&requests), [Some("/one"), Some("/two"), Some("/three")]);
}

#[test]
fn cbc_is_not_supported() {
    let (requests, errors) = read("tls12-cbc", key_log("tls12-cbc"));
    assert!(requests.is_empty());
    let [Decrypt(DecryptError::UnsupportedCipherSuite(0xC027))] = errors.as_slice() else {
        panic!("{errors:?}");
    };
}
