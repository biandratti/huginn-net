//! Cost of `JA4_s1`, from a `ClientHello` that is already read. In `bench_tls.rs`, the time of a whole
//! packet hides it.
//!
//! Compares the list of the crate with the two ways to leave out more extensions:
//! `generate_ja4_stable_v1_excluding`, and to remove them from the `ClientHello` and make a JA4.
//!
//! ```bash
//! cargo bench -p huginn-net-tls --bench bench_ja4s1 --features stable-v1
//! ```

mod utils {
    pub(crate) mod measured;
    pub(crate) mod paint;
    pub(crate) mod report;
}

use huginn_net_tls::packet_parser::{IpPacket, parse_packet};
use huginn_net_tls::shared::link::{Capture, Next, Source};
use huginn_net_tls::{
    ClientHello, Ja4, S1_SESSION_EXTENSIONS, TlsFlows, process_ipv4_packet, process_ipv6_packet,
};
use std::error::Error;
use std::hint::black_box;
use std::time::Duration;
use utils::measured::Measured;
use utils::report;

/// It has an extension that `JA4_s1` leaves out.
const PCAP: &str = "../pcap/macos_safari_tls_extensions.pcap";
/// Types that a caller could add to the list.
const MORE: [u16; 3] = [0x7550, 0x0aaa, 0xca34];

fn main() -> Result<(), Box<dyn Error>> {
    let hello = first_client_hello()?;
    let of_the_crate = hello.generate_ja4_stable_v1();
    let removed = without(&hello, S1_SESSION_EXTENSIONS);
    if of_the_crate.full.value() != removed.full.value() {
        return Err(format!("two values of JA4_s1: {of_the_crate:?} and {removed:?}").into());
    }
    let more = [S1_SESSION_EXTENSIONS, &MORE].concat();

    let (measured, mut criterion) = Measured::start();
    let mut group = criterion.benchmark_group("JA4_S1_ListCost");
    group.warm_up_time(Duration::from_secs(1));
    group.measurement_time(Duration::from_secs(3));
    group.bench_function("ja4_official", |b| b.iter(|| black_box(&hello).generate_ja4()));
    group.bench_function("s1_canonical_hardcoded", |b| {
        b.iter(|| black_box(&hello).generate_ja4_stable_v1());
    });
    group.bench_function("s1_excluding_empty", |b| {
        b.iter(|| black_box(&hello).generate_ja4_stable_v1_excluding(black_box(&[])));
    });
    group.bench_function("s1_excluding_three", |b| {
        b.iter(|| black_box(&hello).generate_ja4_stable_v1_excluding(black_box(&MORE)));
    });
    group.bench_function("s1_prefilter_canonical_list", |b| {
        b.iter(|| without(black_box(&hello), black_box(S1_SESSION_EXTENSIONS)));
    });
    group.bench_function("s1_prefilter_wider_list", |b| {
        b.iter(|| without(black_box(&hello), black_box(&more)));
    });
    group.finish();
    criterion.final_summary();

    report::finish(&measured.costs(
        "TLS",
        "Cost of the fingerprint only",
        &[
            ("JA4", "JA4_S1_ListCost/ja4_official"),
            ("JA4_s1", "JA4_S1_ListCost/s1_canonical_hardcoded"),
            ("JA4_s1, excluding nothing", "JA4_S1_ListCost/s1_excluding_empty"),
            ("JA4_s1, excluding 3 types", "JA4_S1_ListCost/s1_excluding_three"),
            ("Remove its types, then JA4", "JA4_S1_ListCost/s1_prefilter_canonical_list"),
            ("  and 3 types more", "JA4_S1_ListCost/s1_prefilter_wider_list"),
        ],
        1,
    )?)
}

/// The JA4 of `hello` without the extensions of `types`.
fn without(hello: &ClientHello, types: &[u16]) -> Ja4 {
    let mut hello = hello.clone();
    hello.extensions.retain(|kind| !types.contains(kind));
    hello.generate_ja4()
}

fn first_client_hello() -> Result<ClientHello, Box<dyn Error>> {
    let mut capture = Capture::file(PCAP)?;
    let mut flows = TlsFlows::new(256);
    while let Next::Packet(packet) = capture.next_frame()? {
        let found = match parse_packet(&packet.data, packet.link) {
            IpPacket::Ipv4(ip) => process_ipv4_packet(&ip, &mut flows, &[])?,
            IpPacket::Ipv6(ip) => process_ipv6_packet(&ip, &mut flows, &[])?,
            IpPacket::CutOff | IpPacket::None => None,
        };
        if let Some(found) = found {
            return Ok(found.sig.client_hello);
        }
    }
    Err(format!("no ClientHello in {PCAP}").into())
}
