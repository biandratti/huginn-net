//! Cost of the HTTP analysis, from memory. For live capture, see `bench_live.rs`.
//!
//! Every bench uses the same packets: 1,000 connections mixed, each one of its own client.

mod utils {
    pub(crate) mod connections;
    pub(crate) mod measured;
    pub(crate) mod paint;
    pub(crate) mod report;
    pub(crate) mod workers;
}

use criterion::Criterion;
use huginn_net_db::{Database, SharedHttpSignatureMatcher};
use huginn_net_http as protocol;
use huginn_net_http::matcher_api::HttpMatcher;
use huginn_net_http::packet_parser::{IpPacket, parse_packet};
use huginn_net_http::shared::link::Frame;
use huginn_net_http::{
    HttpAnalysisResult, HttpFlows, HttpPacketProcessor, HttpProcessors, process_ipv4_packet,
    process_ipv6_packet,
};
use std::error::Error;
use std::hint::black_box;
use std::sync::Arc;
use utils::connections::Connections;
use utils::measured::Measured;
use utils::report;
use utils::workers;

const CONNECTIONS: usize = 1_000;
const MAX_CONNECTIONS: usize = 1_000;
/// HTTP/2 is slower.
const HTTP2_CONNECTIONS: usize = 200;
/// Captures of the request of a real client, `http2-*.pcap`.
const HTTP2_CLIENTS: [&str; 4] = ["curl-8.5", "firefox-159", "chromium-156", "chrome-157"];

fn main() -> Result<(), Box<dyn Error>> {
    let connections = Connections::of("../pcap/http-simple-get.pcap", CONNECTIONS)?;
    let db = Arc::new(Database::load_default()?);
    let matcher: Arc<dyn HttpMatcher + Send + Sync> =
        Arc::new(SharedHttpSignatureMatcher::from_database(&db));

    let (measured, mut criterion) = Measured::start();
    bench_parts(&mut criterion, &connections.packets, matcher.as_ref());
    bench_http2(&mut criterion)?;
    workers::bench_modes(&mut criterion, "HTTP_Parallel_Processing", &connections, || {
        HttpPacketProcessor::new(MAX_CONNECTIONS, Some(Arc::clone(&matcher)), None, None)
    })?;
    criterion.final_summary();

    let mut cells = workers::rates(&measured, "HTTP/1", "HTTP_Parallel_Processing", &connections)?;
    cells.extend(measured.costs(
        "HTTP/1",
        "Cost of a packet",
        &[
            ("Read the headers of IP and TCP", "HTTP_Browser_Detection/http_packet_parsing"),
            ("Without the database", "HTTP_Browser_Detection/http_without_browser_matching"),
            ("Full analysis", "HTTP_Browser_Detection/http_with_browser_matching"),
        ],
        connections.packets.len(),
    )?);
    for client in HTTP2_CLIENTS {
        cells.extend(measured.costs(
            "HTTP/2",
            "Cost of a connection",
            &[(client, &format!("HTTP2_Requests/{client}"))],
            HTTP2_CONNECTIONS,
        )?);
    }
    report::finish(&cells)
}

fn bench_parts(criterion: &mut Criterion, packets: &[Frame], matcher: &dyn HttpMatcher) {
    let mut group = criterion.benchmark_group("HTTP_Browser_Detection");
    group.bench_function("http_with_browser_matching", |b| {
        b.iter(|| analyze(packets, Some(matcher)));
    });
    group.bench_function("http_without_browser_matching", |b| {
        b.iter(|| analyze(packets, None));
    });
    group.bench_function("http_packet_parsing", |b| {
        b.iter(|| {
            for packet in packets {
                black_box(parse_packet(&packet.data, packet.link));
            }
        });
    });
    group.finish();
}

/// The request of each client, HPACK included.
fn bench_http2(criterion: &mut Criterion) -> Result<(), Box<dyn Error>> {
    let mut group = criterion.benchmark_group("HTTP2_Requests");
    for client in HTTP2_CLIENTS {
        let pcap = format!("../pcap/http2-{client}.pcap");
        let Connections { packets, .. } = Connections::of(&pcap, HTTP2_CONNECTIONS)?;
        let requests = analyze(&packets, None);
        if requests != HTTP2_CONNECTIONS {
            return Err(format!("{client}: {requests} requests").into());
        }
        group.bench_function(client, |b| b.iter(|| analyze(&packets, None)));
    }
    group.finish();
    Ok(())
}

/// Gives how many packets completed a request.
fn analyze(packets: &[Frame], matcher: Option<&dyn HttpMatcher>) -> usize {
    let processors = HttpProcessors::new();
    let mut flows = HttpFlows::new(MAX_CONNECTIONS);
    packets
        .iter()
        .filter_map(|packet| {
            black_box(process_http_packet(packet, &mut flows, &processors, matcher))
        })
        .filter(|result| !result.http_requests.is_empty())
        .count()
}

fn process_http_packet(
    packet: &Frame,
    flows: &mut HttpFlows,
    processors: &HttpProcessors,
    matcher: Option<&dyn HttpMatcher>,
) -> Option<HttpAnalysisResult> {
    let analyzed = match parse_packet(&packet.data, packet.link) {
        IpPacket::Ipv4(ip) => process_ipv4_packet(&ip, flows, processors, matcher, None),
        IpPacket::Ipv6(ip) => process_ipv6_packet(&ip, flows, processors, matcher, None),
        IpPacket::CutOff | IpPacket::None => return None,
    };
    analyzed.ok().map(|(result, _)| result)
}
