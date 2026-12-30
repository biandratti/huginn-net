//! The feature `http-akamai`.

use huginn_net::{AnalysisConfig, HuginnNet};
use std::sync::mpsc::channel;

#[test]
fn test_the_first_http2_request_has_the_akamai_fingerprint() {
    let config = AnalysisConfig { matcher_enabled: false, ..Default::default() };
    let mut analyzer = HuginnNet::new(None, 100, Some(config))
        .unwrap_or_else(|e| panic!("invalid analyzer: {e}"))
        .with_all_http_requests();
    let (sender, receiver) = channel();
    analyzer
        .analyze_file("../pcap/http2-firefox-159.pcap", sender, None)
        .unwrap_or_else(|e| panic!("not read: {e}"));
    let akamai = receiver
        .into_iter()
        .flat_map(|result| result.http_requests)
        .find_map(|request| request.sig.akamai);
    assert_eq!(
        akamai.map(|akamai| akamai.to_string()).as_deref(),
        Some("1:65536;2:0;4:131072;5:16384|12517377|0|m,p,a,s")
    );
}
