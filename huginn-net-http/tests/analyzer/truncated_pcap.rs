//! A truncated pcap ends the run with an error.

use huginn_net_http::{HuginnNetHttp, ParallelConfig};
use std::path::PathBuf;
use std::sync::mpsc;

const PCAP: &str = "../pcap/http-simple-get.pcap";
/// Packets of `PCAP` left whole once its last 10 bytes are cut.
const WHOLE_PACKETS: u64 = 15;

fn truncated_pcap() -> PathBuf {
    let mut bytes = std::fs::read(PCAP).unwrap_or_else(|e| panic!("failed to read {PCAP}: {e}"));
    bytes.truncate(bytes.len().saturating_sub(10));
    let path =
        std::env::temp_dir().join(format!("huginn-net-http-truncated-{}.pcap", std::process::id()));
    std::fs::write(&path, bytes)
        .unwrap_or_else(|e| panic!("failed to write {}: {e}", path.display()));
    path
}

#[test]
fn test_truncated_pcap_returns_an_error() {
    let path = truncated_pcap();
    let parallel = ParallelConfig::new(2).unwrap_or_else(|e| panic!("invalid config: {e}"));
    for mut analyzer in [
        HuginnNetHttp::new(1000).unwrap_or_else(|e| panic!("invalid analyzer: {e}")),
        HuginnNetHttp::new(1000)
            .unwrap_or_else(|e| panic!("invalid analyzer: {e}"))
            .with_parallel(parallel),
    ] {
        let (sender, _receiver) = mpsc::channel();
        let result = analyzer.analyze_pcap(&path.to_string_lossy(), sender, None);
        assert!(result.is_err(), "truncated pcap accepted");
        assert_eq!(analyzer.stats().snapshot().processed, WHOLE_PACKETS);
    }
    let _ = std::fs::remove_file(&path);
}
