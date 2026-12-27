//! An IP packet with TCP.
#![no_main]

use huginn_net_db::{TcpDatabase, TcpSignatureMatcher};
use huginn_net_tcp::matcher_api::{TcpMatch, TcpMatcher};
use huginn_net_tcp::observable::TcpObservation;
use huginn_net_tcp::output::MatchRank;
use huginn_net_tcp::shared::link::Frame;
use huginn_net_tcp::shared::pool::{Outcome, Processor};
use huginn_net_tcp::tcp::Ttl;
use huginn_net_tcp::{LinkType, TcpPacketProcessor};
use libfuzzer_sys::fuzz_target;
use std::time::SystemTime;

/// Checks that the printed signature, copied to a database, matches the packet it comes from.
fn check_signature(
    section: &str,
    observed: &TcpObservation,
    find: impl Fn(&TcpSignatureMatcher<'_>) -> Option<TcpMatch>,
) {
    // A guessed initial TTL is only for reading, and p0f does not accept a 0 either.
    if !matches!(observed.ittl, Ttl::Distance(1.., _)) {
        return;
    }
    // Known error: the database reads multiples of the window only up to 255.
    let multiplier = observed.window_multiplier();
    if multiplier.is_some_and(|window| window.multiple > u16::from(u8::MAX)) {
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

fuzz_target!(|data: &[u8]| {
    let frame =
        Frame { link: LinkType::RawIp, received: SystemTime::UNIX_EPOCH, data: data.into() };
    let mut processor = TcpPacketProcessor::new(10, None, None);
    let Ok(Outcome::Result(result)) = processor.process(&frame) else {
        return;
    };
    if let Some(syn) = result.syn {
        let _ = syn.to_string();
        let observed = &syn.sig.matching;
        check_signature("tcp:request", observed, |db| db.match_tcp_request(observed));
    }
    if let Some(syn_ack) = result.syn_ack {
        let _ = syn_ack.to_string();
        let observed = &syn_ack.sig.matching;
        check_signature("tcp:response", observed, |db| db.match_tcp_response(observed));
    }
    let _ = result.client_mtu.map(|mtu| mtu.to_string());
    let _ = result.server_mtu.map(|mtu| mtu.to_string());
});
