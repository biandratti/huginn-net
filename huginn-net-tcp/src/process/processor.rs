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
use crate::shared::stats::FlowCounts;

/// Filters, parses, tracks and matches TCP packets.
///
/// Owns its connection tracker, so each worker keeps the state of its own flows.
pub struct TcpPacketProcessor {
    tracker: ConnectionTracker,
    matcher: Option<SharedTcpMatcher>,
    filter: Option<FilterConfig>,
}

impl TcpPacketProcessor {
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
    const PROTOCOL: &'static str = "tcp";
    // Same order as the checks in `kinds`.
    const RESULT_KINDS: &'static [&'static str] = &[
        #[cfg(feature = "syn")]
        "syn",
        #[cfg(feature = "syn-ack")]
        "syn_ack",
        #[cfg(feature = "mtu")]
        "client_mtu",
        #[cfg(feature = "mtu")]
        "server_mtu",
        #[cfg(feature = "uptime")]
        "client_uptime",
        #[cfg(feature = "uptime")]
        "server_uptime",
    ];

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
        let mut empty = true;
        Self::kinds(&result, |_| empty = false);
        Ok(if empty {
            Outcome::Nothing
        } else {
            Outcome::Result(result)
        })
    }

    // Everything comes from whole packets, so nothing is half read.
    fn finish(&mut self) {}

    fn take_counts(&mut self) -> FlowCounts {
        self.tracker.take_counts()
    }

    fn kinds(output: &TcpAnalysisResult, mut kind: impl FnMut(usize)) {
        #[cfg(not(any(
            feature = "syn",
            feature = "syn-ack",
            feature = "mtu",
            feature = "uptime"
        )))]
        let _ = output;
        // One per `RESULT_KINDS` entry, in the same order.
        let present = [
            #[cfg(feature = "syn")]
            output.syn.is_some(),
            #[cfg(feature = "syn-ack")]
            output.syn_ack.is_some(),
            #[cfg(feature = "mtu")]
            output.client_mtu.is_some(),
            #[cfg(feature = "mtu")]
            output.server_mtu.is_some(),
            #[cfg(feature = "uptime")]
            output.client_uptime.is_some(),
            #[cfg(feature = "uptime")]
            output.server_uptime.is_some(),
        ];
        for (index, present) in present.into_iter().enumerate() {
            if present {
                kind(index);
            }
        }
    }

    fn accepts(packet: &Frame) -> bool {
        may_be_tcp(&packet.data, packet.link)
    }

    fn route(packet: &Frame) -> Option<usize> {
        hash_connection(&packet.data, packet.link)
    }
}
