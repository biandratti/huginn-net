pub mod flow;
mod flow_state;
pub mod processor;

use self::flow as tcp_process;
use self::flow::ObservableTCPPackage;
use crate::error::HuginnNetTcpError;
use crate::matcher_api::TcpMatcher;
#[cfg(feature = "mtu")]
use crate::mtu::ObservableMtu;
#[cfg(any(feature = "mtu", feature = "uptime"))]
use crate::output::HostRole;
#[cfg(any(feature = "syn", feature = "syn-ack", feature = "mtu"))]
use crate::output::MatchQuality;
#[cfg(any(feature = "syn", feature = "syn-ack"))]
use crate::output::OSQualityMatched;
#[cfg(feature = "syn-ack")]
use crate::output::SynAckTCPOutput;
#[cfg(feature = "syn")]
use crate::output::SynTCPOutput;
#[cfg(feature = "uptime")]
use crate::output::UptimeOutput;
use crate::output::{IpPort, TcpAnalysisResult};
#[cfg(feature = "mtu")]
use crate::output::{MTUOutput, MTUQualityMatched, MatchRank};
use crate::parser::packet::IpPayload;
#[cfg(feature = "uptime")]
use crate::uptime::ObservableUptime;
use pnet::packet::ipv4::Ipv4Packet;
use pnet::packet::ipv6::Ipv6Packet;
use pnet::packet::tcp::TcpPacket;
use std::net::IpAddr;
use std::time::SystemTime;

pub use processor::TcpPacketProcessor;

/// The connections being followed, to report each SYN, SYN+ACK, MTU and uptime once.
pub struct ConnectionTracker {
    pub(crate) flows: flow_state::FlowTable,
}

impl ConnectionTracker {
    /// Follows at most `max_connections` connections: a new one takes the place of the oldest.
    pub fn new(max_connections: usize) -> Self {
        Self { flows: flow_state::FlowTable::new(max_connections) }
    }

    /// Connections evicted with results pending, since the last call.
    #[doc(hidden)]
    pub fn take_evicted(&mut self) -> u64 {
        self.flows.take_evicted()
    }
}

pub struct ObservablePackage {
    pub source: IpPort,
    pub destination: IpPort,
    pub tcp_result: TcpAnalysisResult,
}

/// Processes an IPv4 packet for TCP content.
///
/// `received` is when the packet was captured. The uptime is measured with it.
#[inline]
pub fn process_ipv4_packet(
    ipv4: &Ipv4Packet<'_>,
    received: SystemTime,
    connection_tracker: &mut ConnectionTracker,
    matcher: Option<&dyn TcpMatcher>,
) -> Result<TcpAnalysisResult, HuginnNetTcpError> {
    create_observable_package_ipv4(ipv4, received, connection_tracker, matcher)
        .map(|pkg| pkg.tcp_result)
}

fn create_observable_package_ipv4(
    ipv4: &Ipv4Packet<'_>,
    received: SystemTime,
    connection_tracker: &mut ConnectionTracker,
    matcher: Option<&dyn TcpMatcher>,
) -> Result<ObservablePackage, HuginnNetTcpError> {
    let tcp = TcpPacket::new(IpPayload::from(ipv4).data)
        .ok_or_else(|| HuginnNetTcpError::Parse("Invalid TCP packet".to_string()))?;

    let source = IpPort { ip: IpAddr::V4(ipv4.get_source()), port: tcp.get_source() };
    let destination =
        IpPort { ip: IpAddr::V4(ipv4.get_destination()), port: tcp.get_destination() };

    let tcp_package = tcp_process::process_tcp_ipv4(ipv4, received, connection_tracker)?;
    let tcp_result = analysis_result(tcp_package, &source, &destination, matcher);

    Ok(ObservablePackage { source, destination, tcp_result })
}

/// Processes an IPv6 packet for TCP content.
///
/// `received` is when the packet was captured. The uptime is measured with it.
#[inline]
pub fn process_ipv6_packet(
    ipv6: &Ipv6Packet<'_>,
    received: SystemTime,
    connection_tracker: &mut ConnectionTracker,
    matcher: Option<&dyn TcpMatcher>,
) -> Result<TcpAnalysisResult, HuginnNetTcpError> {
    create_observable_package_ipv6(ipv6, received, connection_tracker, matcher)
        .map(|pkg| pkg.tcp_result)
}

fn create_observable_package_ipv6(
    ipv6: &Ipv6Packet<'_>,
    received: SystemTime,
    connection_tracker: &mut ConnectionTracker,
    matcher: Option<&dyn TcpMatcher>,
) -> Result<ObservablePackage, HuginnNetTcpError> {
    let tcp = TcpPacket::new(IpPayload::from(ipv6).data)
        .ok_or_else(|| HuginnNetTcpError::Parse("Invalid TCP packet".to_string()))?;

    let source = IpPort { ip: IpAddr::V6(ipv6.get_source()), port: tcp.get_source() };
    let destination =
        IpPort { ip: IpAddr::V6(ipv6.get_destination()), port: tcp.get_destination() };

    let tcp_package = tcp_process::process_tcp_ipv6(ipv6, received, connection_tracker)?;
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
        client_mtu: package
            .client_mtu
            .map(|mtu| mtu_output(mtu, HostRole::Client, source, destination, matcher)),
        #[cfg(feature = "mtu")]
        server_mtu: package
            .server_mtu
            .map(|mtu| mtu_output(mtu, HostRole::Server, source, destination, matcher)),
        #[cfg(feature = "uptime")]
        client_uptime: package
            .client_uptime
            .map(|uptime| uptime_output(uptime, HostRole::Client, source, destination)),
        #[cfg(feature = "uptime")]
        server_uptime: package
            .server_uptime
            .map(|uptime| uptime_output(uptime, HostRole::Server, source, destination)),
    }
}

#[cfg(feature = "mtu")]
fn mtu_output(
    mtu: ObservableMtu,
    role: HostRole,
    source: &IpPort,
    destination: &IpPort,
    matcher: Option<&dyn TcpMatcher>,
) -> MTUOutput {
    MTUOutput {
        source: source.clone(),
        destination: destination.clone(),
        role,
        link: classify_mtu_match(matcher, mtu.value),
        mtu: mtu.value,
    }
}

#[cfg(feature = "uptime")]
fn uptime_output(
    uptime: ObservableUptime,
    role: HostRole,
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
