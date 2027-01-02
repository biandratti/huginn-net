//! Cost of the TLS analysis, from memory. For live capture, see `bench_live.rs`.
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
use huginn_net_tls as protocol;
use huginn_net_tls::packet_parser::{IpPacket, parse_packet};
use huginn_net_tls::shared::link::Frame;
use huginn_net_tls::{
    TlsClientOutput, TlsFlows, TlsPacketProcessor, process_ipv4_packet, process_ipv6_packet,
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
    let connections = Connections::of("../pcap/tls12.pcap", CONNECTIONS)?;
    let with_alpn = Connections::of("../pcap/tls-alpn-h2.pcap", CONNECTIONS)?;

    let (measured, mut criterion) = Measured::start();
    bench_parts(&mut criterion, &connections.packets);
    let mut group = criterion.benchmark_group("TLS_JA4_ALPN_H2");
    group.bench_function("tls_processing", |b| b.iter(|| analyze(&with_alpn.packets)));
    group.finish();
    workers::bench_modes(&mut criterion, "TLS_Parallel_Processing", &connections, || {
        TlsPacketProcessor::new(MAX_CONNECTIONS, None, Arc::from([]))
    })?;
    criterion.final_summary();

    // Every packet is a ClientHello. The ones with ALPN can be two packets.
    let mut cells = workers::rates(&measured, "TLS", "TLS_Parallel_Processing", &connections)?;
    cells.extend(measured.costs(
        "TLS",
        "Cost of a ClientHello",
        &[
            ("Read the headers of IP and TCP", "TLS_JA4_TLS12/tls_packet_parsing"),
            ("Full analysis", "TLS_JA4_TLS12/tls_processing"),
            ("Full analysis, with ALPN", "TLS_JA4_ALPN_H2/tls_processing"),
        ],
        CONNECTIONS,
    )?);
    report::finish(&cells)
}

fn bench_parts(criterion: &mut Criterion, packets: &[Frame]) {
    let mut group = criterion.benchmark_group("TLS_JA4_TLS12");
    group.bench_function("tls_processing", |b| b.iter(|| analyze(packets)));
    group.bench_function("tls_packet_parsing", |b| {
        b.iter(|| {
            for packet in packets {
                black_box(parse_packet(&packet.data, packet.link));
            }
        });
    });
    group.finish();
}

fn analyze(packets: &[Frame]) {
    let mut flows = TlsFlows::new(MAX_CONNECTIONS);
    for packet in packets {
        black_box(process_tls_packet(packet, &mut flows));
    }
}

fn process_tls_packet(packet: &Frame, flows: &mut TlsFlows) -> Option<TlsClientOutput> {
    match parse_packet(&packet.data, packet.link) {
        IpPacket::Ipv4(ip) => process_ipv4_packet(&ip, flows, &[]).ok().flatten(),
        IpPacket::Ipv6(ip) => process_ipv6_packet(&ip, flows, &[]).ok().flatten(),
        IpPacket::CutOff | IpPacket::None => None,
    }
}
