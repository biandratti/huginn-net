//! The Akamai fingerprint of real clients in the results of the analyzer, with and without p0f.

use huginn_net_http::{HttpRequestOutput, HuginnNetHttp, http};
use std::sync::mpsc::channel;

fn requests(pcap: &str) -> Vec<HttpRequestOutput> {
    let mut analyzer = HuginnNetHttp::new(100)
        .unwrap_or_else(|e| panic!("invalid analyzer: {e}"))
        .with_all_requests();
    let (sender, receiver) = channel();
    analyzer
        .analyze_file(&format!("../pcap/{pcap}"), sender, None)
        .unwrap_or_else(|e| panic!("{pcap}: {e}"));
    receiver
        .into_iter()
        .flat_map(|result| result.http_requests)
        .collect()
}

/// The ones of `tests/snapshots/akamai_real_clients.json`, which are also of the extractor.
#[test]
fn test_real_clients() {
    let path = "tests/snapshots/akamai_real_clients.json";
    let clients = std::fs::read_to_string(path).unwrap_or_else(|e| panic!("read {path}: {e}"));
    let clients: Vec<serde_json::Value> =
        serde_json::from_str(&clients).unwrap_or_else(|e| panic!("parse {path}: {e}"));
    assert!(!clients.is_empty());
    for client in clients {
        let pcap = client["pcap"].as_str().unwrap_or_default();
        let expected = client["expected_fingerprint"]["signature"]
            .as_str()
            .unwrap_or_default();
        let requests = requests(pcap);
        let first = requests
            .first()
            .unwrap_or_else(|| panic!("{pcap}: no request"));
        let akamai = first.sig.akamai.as_ref().map(ToString::to_string);
        assert_eq!(akamai.as_deref(), Some(expected), "{pcap}");
        assert!(
            requests
                .iter()
                .skip(1)
                .all(|request| request.sig.akamai.is_none()),
            "{pcap}"
        );
        assert!(
            first
                .to_string()
                .contains(&format!("\nAkamai:  {expected}\n")),
            "{first}"
        );
        assert_eq!(first.to_string().contains("\nSig: "), cfg!(feature = "p0f-request"));
        assert_eq!(first.sig.version, http::Version::V20);
        assert!(first.sig.user_agent.is_some(), "{pcap}");
        #[cfg(feature = "json")]
        {
            let json = serde_json::to_value(first).unwrap_or_else(|e| panic!("no JSON: {e}"));
            assert_eq!(json["akamai"], expected);
            #[cfg(feature = "p0f-request")]
            assert_eq!(json["sig"], first.sig.to_string());
            #[cfg(not(feature = "p0f-request"))]
            for p0f in ["sig", "params", "browser_matched", "ua_os"] {
                assert_eq!(json.get(p0f), None, "{json}");
            }
        }
    }
}

#[test]
fn test_http1_has_none() {
    let requests = requests("http-simple-get.pcap");
    assert_eq!(requests.len(), 1);
    for request in requests {
        assert_eq!(request.sig.akamai, None);
        assert_eq!(request.sig.version, http::Version::V11);
        assert!(!request.to_string().contains("Akamai"), "{request}");
        #[cfg(feature = "json")]
        {
            let json = serde_json::to_value(&request).unwrap_or_else(|e| panic!("no JSON: {e}"));
            assert_eq!(json.get("akamai"), Some(&serde_json::Value::Null));
        }
    }
}
