//! TCP packet processor: one per sequential run or per worker.

use super::{ConnectionTracker, process_ipv4_packet, process_ipv6_packet};
use crate::analyzer::SharedTcpMatcher;
use crate::error::HuginnNetTcpError;
use crate::filter::FilterConfig;
use crate::filter::raw as raw_filter;
use crate::matcher_api::TcpMatcher;
use crate::output::TcpAnalysisResult;
use crate::parser::hash::hash_connection;
use crate::parser::packet::{IpPacket, parse_packet};
use crate::shared::link::{Frame, may_be_tcp};
use crate::shared::pool::{Outcome, Processor};
use crate::shared::stats::{FlowCounts, FlowMetric, Protocol, ResultKinds};

/// Filters, parses, tracks and matches TCP packets.
///
/// Owns its connection tracker, so each worker keeps the state of its own flows.
pub struct TcpPacketProcessor {
    tracker: ConnectionTracker,
    matcher: Option<SharedTcpMatcher>,
    filter: Option<FilterConfig>,
}

impl TcpPacketProcessor {
    /// What it counts in the metrics.
    pub const PROTOCOL: Protocol<TcpAnalysisResult> = Protocol {
        name: "tcp",
        result_kinds: ResultKinds::new(&[
            #[cfg(feature = "syn")]
            ("syn", |result| result.syn.is_some().into()),
            #[cfg(feature = "syn-ack")]
            ("syn_ack", |result| result.syn_ack.is_some().into()),
            #[cfg(feature = "mtu")]
            ("client_mtu", |result| result.client_mtu.is_some().into()),
            #[cfg(feature = "mtu")]
            ("server_mtu", |result| result.server_mtu.is_some().into()),
            #[cfg(feature = "uptime")]
            ("client_uptime", |result| result.client_uptime.is_some().into()),
            #[cfg(feature = "uptime")]
            ("server_uptime", |result| result.server_uptime.is_some().into()),
        ]),
        flow_metrics: &[FlowMetric::Repeated],
    };

    /// Creates a processor tracking at most `max_connections` flows.
    pub fn new(
        max_connections: usize,
        matcher: Option<SharedTcpMatcher>,
        filter: Option<FilterConfig>,
    ) -> Self {
        Self { tracker: ConnectionTracker::new(max_connections), matcher, filter }
    }
}

impl Processor for TcpPacketProcessor {
    type Output = TcpAnalysisResult;
    type Error = HuginnNetTcpError;
    type FlowCounts = [FlowCounts; 1];
    const NAME: &'static str = Self::PROTOCOL.name;
    const PROTOCOLS: &'static [Protocol<TcpAnalysisResult>] = &[Self::PROTOCOL];

    fn process(
        &mut self,
        packet: &Frame,
    ) -> Result<Outcome<TcpAnalysisResult, HuginnNetTcpError>, HuginnNetTcpError> {
        if let Some(filter) = &self.filter {
            if !raw_filter::apply(&packet.data, packet.link, filter) {
                return Ok(Outcome::Filtered);
            }
        }
        let matcher = self.matcher.as_deref().map(|m| m as &dyn TcpMatcher);
        let result = match parse_packet(&packet.data, packet.link) {
            IpPacket::CutOff => {
                return Err(HuginnNetTcpError::Parse("IP header cut off".to_string()));
            }
            // Not TCP: nothing to report, not an error.
            packet if !packet.is_tcp() => return Ok(Outcome::Nothing),
            IpPacket::Ipv4(ipv4) => {
                process_ipv4_packet(&ipv4, packet.received, &mut self.tracker, matcher)?
            }
            IpPacket::Ipv6(ipv6) => {
                process_ipv6_packet(&ipv6, packet.received, &mut self.tracker, matcher)?
            }
            IpPacket::None => return Ok(Outcome::Nothing),
        };
        Ok(if result.is_empty() {
            Outcome::Nothing
        } else {
            Outcome::Result(result)
        })
    }

    // Everything comes from whole packets, so nothing is half read.
    fn finish(&mut self) {}

    fn take_counts(&mut self) -> [FlowCounts; 1] {
        [self.tracker.take_counts()]
    }

    fn accepts(packet: &Frame) -> bool {
        may_be_tcp(&packet.data, packet.link)
    }

    fn route(packet: &Frame) -> Option<usize> {
        hash_connection(&packet.data, packet.link)
    }
}
