//! Every `analyze_pcap` / `analyze_network` run starts with empty flow state, as in the protocol
//! crates: nothing a run tracked carries over to the next one.

use huginn_net::{AnalysisConfig, HuginnNet};
use std::sync::mpsc;

/// One ClientHello, no SYN and no FIN: a run keeps its TLS flow open until the end.
const PCAP: &str = "../pcap/tls12.pcap";

fn tls_results(analyzer: &mut HuginnNet<'_>) -> usize {
    let (sender, receiver) = mpsc::channel();
    analyzer
        .analyze_pcap(PCAP, sender, None)
        .unwrap_or_else(|e| panic!("analysis failed: {e}"));
    receiver
        .try_iter()
        .filter(|result| result.tls_client.is_some())
        .count()
}

#[test]
fn test_each_run_starts_with_empty_flows() {
    let config = AnalysisConfig { matcher_enabled: false, ..Default::default() };
    let mut analyzer = HuginnNet::new(None, 1000, Some(config))
        .unwrap_or_else(|e| panic!("invalid analyzer: {e}"));
    assert_eq!(tls_results(&mut analyzer), 1);
    // The same ClientHello in a new run is a new connection, not a retransmission.
    assert_eq!(tls_results(&mut analyzer), 1);
}
