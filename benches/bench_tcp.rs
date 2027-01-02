//! Cost of the TCP analysis, from memory. For live capture, see `bench_live.rs`.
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
use huginn_net_db::{Database, SharedTcpSignatureMatcher};
use huginn_net_tcp as protocol;
use huginn_net_tcp::matcher_api::TcpMatcher;
use huginn_net_tcp::packet_parser::{IpPacket, parse_packet};
use huginn_net_tcp::shared::link::Frame;
use huginn_net_tcp::{
    ConnectionTracker, TcpAnalysisResult, TcpPacketProcessor, process_ipv4_packet,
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

fn main() -> Result<(), Box<dyn Error>> {
    let connections = Connections::of("../pcap/macos_tcp_flags.pcap", CONNECTIONS)?;
    let db = Arc::new(Database::load_default()?);
    let matcher: Arc<dyn TcpMatcher + Send + Sync> =
        Arc::new(SharedTcpSignatureMatcher::from_database(&db));

    let (measured, mut criterion) = Measured::start();
    bench_parts(&mut criterion, &connections.packets, matcher.as_ref());
    workers::bench_modes(&mut criterion, "TCP_Parallel_Processing", &connections, || {
        TcpPacketProcessor::new(MAX_CONNECTIONS, Some(Arc::clone(&matcher)), None)
    })?;
    criterion.final_summary();

    let mut cells = workers::rates(&measured, "TCP", "TCP_Parallel_Processing", &connections)?;
    cells.extend(measured.costs(
        "TCP",
        "Cost of a packet",
        &[
            ("Read the headers", "TCP_OS_Fingerprinting/tcp_packet_parsing"),
            ("Without the database", "TCP_OS_Fingerprinting/tcp_without_os_matching"),
            ("Full analysis", "TCP_OS_Fingerprinting/tcp_with_os_matching"),
        ],
        connections.packets.len(),
    )?);
    report::finish(&cells)
}

fn bench_parts(criterion: &mut Criterion, packets: &[Frame], matcher: &dyn TcpMatcher) {
    let analyze = |matcher: Option<&dyn TcpMatcher>| {
        let mut tracker = ConnectionTracker::new(MAX_CONNECTIONS);
        for packet in packets {
            black_box(process_tcp_packet(packet, &mut tracker, matcher));
        }
    };

    let mut group = criterion.benchmark_group("TCP_OS_Fingerprinting");
    group.bench_function("tcp_with_os_matching", |b| {
        b.iter(|| analyze(Some(matcher)));
    });
    group.bench_function("tcp_without_os_matching", |b| {
        b.iter(|| analyze(None));
    });
    group.bench_function("tcp_packet_parsing", |b| {
        b.iter(|| {
            for packet in packets {
                black_box(parse_packet(&packet.data, packet.link));
            }
        });
    });
    group.finish();
}

fn process_tcp_packet(
    packet: &Frame,
    tracker: &mut ConnectionTracker,
    matcher: Option<&dyn TcpMatcher>,
) -> Option<TcpAnalysisResult> {
    match parse_packet(&packet.data, packet.link) {
        IpPacket::Ipv4(ip) => process_ipv4_packet(&ip, packet.received, tracker, matcher).ok(),
        IpPacket::Ipv6(ip) => process_ipv6_packet(&ip, packet.received, tracker, matcher).ok(),
        IpPacket::CutOff | IpPacket::None => None,
    }
}
