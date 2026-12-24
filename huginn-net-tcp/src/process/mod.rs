pub mod flow;
#[cfg(feature = "syn-ack")]
pub mod flow_state;
pub mod processor;

use self::flow as tcp_process;
use self::flow::ObservableTCPPackage;
use crate::error::HuginnNetTcpError;
use crate::matcher_api::TcpMatcher;
#[cfg(any(feature = "syn", feature = "syn-ack", feature = "mtu"))]
use crate::output::MatchQuality;
#[cfg(any(feature = "syn", feature = "syn-ack"))]
use crate::output::OSQualityMatched;
#[cfg(feature = "syn-ack")]
use crate::output::SynAckTCPOutput;
#[cfg(feature = "syn")]
use crate::output::SynTCPOutput;
use crate::output::{IpPort, TcpAnalysisResult};
#[cfg(feature = "mtu")]
use crate::output::{MTUOutput, MTUQualityMatched, MatchRank};
#[cfg(feature = "uptime")]
use crate::output::{UptimeOutput, UptimeRole};
#[cfg(feature = "uptime")]
use crate::uptime::ObservableUptime;
use pnet::packet::Packet;
use pnet::packet::ipv4::Ipv4Packet;
use pnet::packet::ipv6::Ipv6Packet;
use pnet::packet::tcp::TcpPacket;
use std::net::IpAddr;

pub use processor::TcpPacketProcessor;

/// Per-flow connection state used by uptime tracking and SYN+ACK fingerprinting.
///
/// - With `uptime`: a `TtlCache` of TCP timestamp samples keyed by direction.
/// - With `syn-ack`: a `TtlCache` of handshake state (`syn_mss`, `acked`) so the
///   response can use the peer's MSS as a window divisor and a repeated SYN+ACK
///   is not fingerprinted twice.
///
/// When neither feature is enabled this is a zero-sized stub and all operations
/// are no-ops, so builds without those features drop the `ttl_cache` dependency
/// without changing public function signatures.
pub struct ConnectionTracker {
    #[cfg(feature = "uptime")]
    pub(crate) inner:
        ttl_cache::TtlCache<crate::uptime::ConnectionKey, crate::uptime::TcpTimestamp>,
    #[cfg(feature = "syn-ack")]
    pub(crate) flows: flow_state::FlowTracker,
}

impl ConnectionTracker {
    /// Creates a new connection tracker.
    ///
    /// `max_connections` is the upper bound on tracked flows. Ignored when
    /// neither `uptime` nor `syn-ack` is enabled.
    pub fn new(_max_connections: usize) -> Self {
        Self {
            #[cfg(feature = "uptime")]
            inner: ttl_cache::TtlCache::new(_max_connections),
            #[cfg(feature = "syn-ack")]
            flows: flow_state::FlowTracker::new(_max_connections),
        }
    }

    /// The timestamp kept as reference for one side of a connection.
    #[cfg(feature = "uptime")]
    #[doc(hidden)]
    pub fn timestamp(
        &self,
        key: &crate::uptime::ConnectionKey,
    ) -> Option<&crate::uptime::TcpTimestamp> {
        self.inner.get(key)
    }
}

pub struct ObservablePackage {
    pub source: IpPort,
    pub destination: IpPort,
    pub tcp_result: TcpAnalysisResult,
}

/// Processes an IPv4 packet for TCP content.
#[inline]
pub fn process_ipv4_packet(
    ipv4: &Ipv4Packet<'_>,
    connection_tracker: &mut ConnectionTracker,
    matcher: Option<&dyn TcpMatcher>,
) -> Result<TcpAnalysisResult, HuginnNetTcpError> {
    create_observable_package_ipv4(ipv4, connection_tracker, matcher).map(|pkg| pkg.tcp_result)
}

fn create_observable_package_ipv4(
    ipv4: &Ipv4Packet<'_>,
    connection_tracker: &mut ConnectionTracker,
    matcher: Option<&dyn TcpMatcher>,
) -> Result<ObservablePackage, HuginnNetTcpError> {
    let tcp = TcpPacket::new(ipv4.payload())
        .ok_or_else(|| HuginnNetTcpError::Parse("Invalid TCP packet".to_string()))?;

    let source = IpPort { ip: IpAddr::V4(ipv4.get_source()), port: tcp.get_source() };
    let destination =
        IpPort { ip: IpAddr::V4(ipv4.get_destination()), port: tcp.get_destination() };

    let tcp_package = tcp_process::process_tcp_ipv4(ipv4, connection_tracker)?;
    let tcp_result = analysis_result(tcp_package, &source, &destination, matcher);

    Ok(ObservablePackage { source, destination, tcp_result })
}

/// Processes an IPv6 packet for TCP content.
#[inline]
pub fn process_ipv6_packet(
    ipv6: &Ipv6Packet<'_>,
    connection_tracker: &mut ConnectionTracker,
    matcher: Option<&dyn TcpMatcher>,
) -> Result<TcpAnalysisResult, HuginnNetTcpError> {
    create_observable_package_ipv6(ipv6, connection_tracker, matcher).map(|pkg| pkg.tcp_result)
}

fn create_observable_package_ipv6(
    ipv6: &Ipv6Packet<'_>,
    connection_tracker: &mut ConnectionTracker,
    matcher: Option<&dyn TcpMatcher>,
) -> Result<ObservablePackage, HuginnNetTcpError> {
    let tcp = TcpPacket::new(ipv6.payload())
        .ok_or_else(|| HuginnNetTcpError::Parse("Invalid TCP packet".to_string()))?;

    let source = IpPort { ip: IpAddr::V6(ipv6.get_source()), port: tcp.get_source() };
    let destination =
        IpPort { ip: IpAddr::V6(ipv6.get_destination()), port: tcp.get_destination() };

    let tcp_package = tcp_process::process_tcp_ipv6(ipv6, connection_tracker)?;
    let tcp_result = analysis_result(tcp_package, &source, &destination, matcher);

    Ok(ObservablePackage { source, destination, tcp_result })
}

/// Matches what one packet showed and builds its outputs.
fn analysis_result(
    package: ObservableTCPPackage,
    source: &IpPort,
    destination: &IpPort,
    matcher: Option<&dyn TcpMatcher>,
) -> TcpAnalysisResult {
    // Builds without these features match or report nothing.
    #[cfg(not(any(feature = "syn", feature = "syn-ack", feature = "mtu")))]
    let _ = matcher;
    #[cfg(not(any(
        feature = "syn",
        feature = "syn-ack",
        feature = "mtu",
        feature = "uptime"
    )))]
    let _ = (package, source, destination);

    TcpAnalysisResult {
        #[cfg(feature = "syn")]
        syn: package.tcp_request.map(|sig| SynTCPOutput {
            source: source.clone(),
            destination: destination.clone(),
            os_matched: classify_tcp_match(matcher, &sig.matching, |m| {
                m.match_tcp_request(&sig.matching)
            }),
            sig,
        }),
        #[cfg(feature = "syn-ack")]
        syn_ack: package.tcp_response.map(|sig| SynAckTCPOutput {
            source: source.clone(),
            destination: destination.clone(),
            os_matched: classify_tcp_match(matcher, &sig.matching, |m| {
                m.match_tcp_response(&sig.matching)
            }),
            sig,
        }),
        #[cfg(feature = "mtu")]
        mtu: package.mtu.map(|mtu| MTUOutput {
            source: source.clone(),
            destination: destination.clone(),
            link: classify_mtu_match(matcher, mtu.value),
            mtu: mtu.value,
        }),
        #[cfg(feature = "uptime")]
        client_uptime: package
            .client_uptime
            .map(|uptime| uptime_output(uptime, UptimeRole::Client, source, destination)),
        #[cfg(feature = "uptime")]
        server_uptime: package
            .server_uptime
            .map(|uptime| uptime_output(uptime, UptimeRole::Server, source, destination)),
    }
}

#[cfg(feature = "uptime")]
fn uptime_output(
    uptime: ObservableUptime,
    role: UptimeRole,
    source: &IpPort,
    destination: &IpPort,
) -> UptimeOutput {
    UptimeOutput {
        source: source.clone(),
        destination: destination.clone(),
        role,
        days: uptime.days,
        hours: uptime.hours,
        min: uptime.min,
        up_mod_days: uptime.up_mod_days,
        freq: uptime.freq,
    }
}

#[cfg(any(feature = "syn", feature = "syn-ack"))]
fn classify_tcp_match<F>(
    matcher: Option<&dyn TcpMatcher>,
    obs: &crate::observable::TcpObservation,
    call: F,
) -> OSQualityMatched
where
    F: FnOnce(&dyn TcpMatcher) -> Option<crate::matcher_api::TcpMatch>,
{
    match matcher {
        Some(m) => match call(m) {
            Some(found) => OSQualityMatched {
                os: Some(found.os),
                quality: MatchQuality::Matched(found.rank),
                dist: found.dist,
                random_ttl: found.random_ttl,
                excess_dist: found.excess_dist,
                tos: obs.tos,
            },
            None => OSQualityMatched::without_match(MatchQuality::NotMatched, obs),
        },
        None => OSQualityMatched::without_match(MatchQuality::Disabled, obs),
    }
}

#[cfg(feature = "mtu")]
fn classify_mtu_match(matcher: Option<&dyn TcpMatcher>, mtu: u16) -> MTUQualityMatched {
    match matcher {
        Some(m) => match m.match_mtu(mtu) {
            Some(found) => MTUQualityMatched {
                link: Some(found.link),
                quality: MatchQuality::Matched(MatchRank::Specific),
            },
            None => MTUQualityMatched { link: None, quality: MatchQuality::NotMatched },
        },
        None => MTUQualityMatched { link: None, quality: MatchQuality::Disabled },
    }
}
