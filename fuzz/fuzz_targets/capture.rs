//! A capture file, from its first byte to the results of every protocol.
#![no_main]

use huginn_net::{AnalysisConfig, CapturedPacket, Database, FingerprintResult, HuginnNet};
use huginn_net_http::HttpPacketProcessor;
use huginn_net_tcp::TcpPacketProcessor;
use huginn_net_tcp::shared::link::{Capture, Next, Source};
use huginn_net_tls::TlsPacketProcessor;
use libfuzzer_sys::fuzz_target;
use std::io::Cursor;
use std::sync::{Arc, LazyLock};

const MAX_CONNECTIONS: usize = 10;

static DATABASE: LazyLock<Database> =
    LazyLock::new(|| Database::load_default().unwrap_or_else(|e| panic!("{e}")));

/// The result of each packet in one crate. The three have the same code in `shared`, but each one
/// its own types.
macro_rules! results {
    ($krate:ident, $data:expr, $processor:expr) => {{
        use $krate::shared::link::{Capture, Next, Source};
        use $krate::shared::pool::{Outcome, Processor};

        fn run<P: Processor>(data: &[u8], mut processor: P) -> Vec<Option<P::Output>> {
            let mut results = Vec::new();
            let Ok(mut file) = Capture::read(Cursor::new(data.to_vec())) else {
                return results;
            };
            while let Ok(Next::Packet(frame)) = file.next_frame() {
                assert_eq!(P::accepts(&frame), P::route(&frame).is_some());
                results.push(match processor.process(&frame) {
                    Ok(Outcome::Result(result) | Outcome::ResultAndError(result, _)) => {
                        Some(result)
                    }
                    _ => None,
                });
            }
            results
        }
        run($data, $processor)
    }};
}

fn analyzer(database: Option<&Database>) -> HuginnNet<'_> {
    let config = AnalysisConfig { matcher_enabled: database.is_some(), ..Default::default() };
    HuginnNet::new(database, MAX_CONNECTIONS, Some(config)).unwrap_or_else(|e| panic!("{e}"))
}

/// The result of each packet in `huginn-net`.
fn unified(data: &[u8], mut analyzer: HuginnNet<'_>) -> Vec<FingerprintResult> {
    let mut results = Vec::new();
    let Ok(mut file) = Capture::read(Cursor::new(data.to_vec())) else {
        return results;
    };
    while let Ok(Next::Packet(frame)) = file.next_frame() {
        let packet =
            CapturedPacket { data: &frame.data, link: frame.link, received: frame.received };
        results.push(analyzer.analyze_tcp(packet));
    }
    results
}

fn print(result: &FingerprintResult) {
    let _ = result.tcp_syn.as_ref().map(ToString::to_string);
    let _ = result.tcp_syn_ack.as_ref().map(ToString::to_string);
    let _ = result.tcp_client_mtu.as_ref().map(ToString::to_string);
    let _ = result.tcp_server_mtu.as_ref().map(ToString::to_string);
    let _ = result.tcp_client_uptime.as_ref().map(ToString::to_string);
    let _ = result.tcp_server_uptime.as_ref().map(ToString::to_string);
    let _ = result.http_requests.first().map(ToString::to_string);
    let _ = result.http_response.as_ref().map(ToString::to_string);
    let _ = result.tls_client.as_ref().map(ToString::to_string);
}

fuzz_target!(|data: &[u8]| {
    unified(data, analyzer(Some(&DATABASE)))
        .iter()
        .for_each(print);

    // The three crates give the same as `huginn-net`.
    let tcp = TcpPacketProcessor::new(MAX_CONNECTIONS, None, None);
    let http = HttpPacketProcessor::new(MAX_CONNECTIONS, None, None, None).with_all_requests();
    let tls = TlsPacketProcessor::new(MAX_CONNECTIONS, None, Arc::from([]));
    let tcp = results!(huginn_net_tcp, data, tcp);
    let http = results!(huginn_net_http, data, http);
    let tls = results!(huginn_net_tls, data, tls);
    let unified = unified(data, analyzer(None).with_all_http_requests());
    assert_eq!([tcp.len(), http.len(), tls.len()], [unified.len(); 3]);
    for (((tcp, http), tls_client), unified) in tcp.into_iter().zip(http).zip(tls).zip(unified) {
        let mut separate = FingerprintResult { tls_client, ..Default::default() };
        if let Some(tcp) = tcp {
            separate.tcp_syn = tcp.syn;
            separate.tcp_syn_ack = tcp.syn_ack;
            separate.tcp_client_mtu = tcp.client_mtu;
            separate.tcp_server_mtu = tcp.server_mtu;
            separate.tcp_client_uptime = tcp.client_uptime;
            separate.tcp_server_uptime = tcp.server_uptime;
        }
        if let Some(http) = http {
            separate.http_requests = http.http_requests;
            separate.http_response = http.http_response;
        }
        assert_eq!(format!("{unified:?}"), format!("{separate:?}"));
    }
});
