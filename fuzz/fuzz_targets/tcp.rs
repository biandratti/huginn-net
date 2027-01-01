//! An IP packet with TCP.
#![no_main]

use huginn_net_db::{TcpDatabase, TcpSignatureMatcher};
use huginn_net_tcp::matcher_api::{TcpMatch, TcpMatcher};
use huginn_net_tcp::observable::P0fTcp;
use huginn_net_tcp::output::MatchRank;
use huginn_net_tcp::shared::link::Frame;
use huginn_net_tcp::shared::pool::{Outcome, Processor};
use huginn_net_tcp::syn_options::{parse_options_raw, parse_timestamp};
use huginn_net_tcp::tcp::Ttl;
use huginn_net_tcp::{LinkType, TcpAnalysisResult, TcpPacketProcessor};
use libfuzzer_sys::fuzz_target;
use std::time::SystemTime;

/// Largest TCP header (15 words of 4 bytes, as the data offset has 4 bits) without its 20 fixed bytes.
const MAX_OPTIONS: usize = 40;
/// The longest IPv4 and TCP headers have 60 bytes each. In IPv6 they can be longer.
const MAX_HEADERS: usize = 120;

/// Checks that the printed signature, copied to a database, matches the packet it comes from.
fn check_signature(
    section: &str,
    observed: &P0fTcp,
    find: impl Fn(&TcpSignatureMatcher<'_>) -> Option<TcpMatch>,
) {
    // A guessed initial TTL is only for reading, and p0f does not accept a 0 either.
    if !matches!(observed.ittl, Ttl::Distance(1.., _)) {
        return;
    }
    // p0f does not accept larger multiples of the window.
    let multiplier = observed.window_multiplier();
    if multiplier.is_some_and(|window| window.multiple > 1000) {
        return;
    }
    let text = format!("classes = unix\n[{section}]\nlabel = s:unix:Fuzz:\nsig = {observed}\n");
    let database: TcpDatabase = match text.parse() {
        Ok(database) => database,
        Err(e) => panic!("{e}: {text}"),
    };
    let rank = find(&TcpSignatureMatcher::new(&database)).map(|found| found.rank);
    assert!(matches!(rank, Some(MatchRank::Specific)), "{rank:?}: {text}");
}

fn read(packet: &[u8]) -> Option<TcpAnalysisResult> {
    let frame =
        Frame { link: LinkType::RawIp, received: SystemTime::UNIX_EPOCH, data: packet.into() };
    match TcpPacketProcessor::new(1, None, None).process(&frame) {
        Ok(Outcome::Result(result)) => Some(result),
        _ => None,
    }
}

/// Checks that `packet` cut by the capture gives the same as whole, or nothing.
fn check_cut(packet: &[u8], whole: &TcpAnalysisResult) {
    // Without a length it goes up to the end.
    let has_length = match *packet {
        [first, _, a, b, ..] if first >> 4 == 4 => [a, b] != [0, 0],
        [_, _, _, _, a, b, ..] => [a, b] != [0, 0],
        _ => false,
    };
    if !has_length {
        return;
    }
    let whole = format!("{whole:?}");
    for len in 0..packet.len().min(MAX_HEADERS) {
        if let Some(cut) = read(&packet[..len]) {
            assert_eq!(format!("{cut:?}"), whole, "{len} bytes");
        }
    }
}

fuzz_target!(|data: &[u8]| {
    let options = &data[..data.len().min(MAX_OPTIONS)];
    assert_eq!(parse_timestamp(options), parse_options_raw(options).timestamp);
    let Some(result) = read(data) else {
        return;
    };
    check_cut(data, &result);
    if let Some(syn) = result.syn {
        let _ = syn.to_string();
        let observed = &syn.sig.p0f;
        check_signature("tcp:request", observed, |db| db.match_tcp_request(observed));
    }
    if let Some(syn_ack) = result.syn_ack {
        let _ = syn_ack.to_string();
        let observed = &syn_ack.sig.p0f;
        check_signature("tcp:response", observed, |db| db.match_tcp_response(observed));
    }
    let _ = result.client_mtu.map(|mtu| mtu.to_string());
    let _ = result.server_mtu.map(|mtu| mtu.to_string());
});
