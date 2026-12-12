//! The TCP side of the shared packet processing: one [`TcpPacketProcessor`] per sequential run or per
//! worker.

use super::{ConnectionTracker, process_ipv4_packet, process_ipv6_packet};
use crate::analyzer::SharedTcpMatcher;
use crate::error::HuginnNetTcpError;
use crate::filter::FilterConfig;
use crate::filter::raw as raw_filter;
use crate::matcher_api::TcpMatcher;
use crate::output::TcpAnalysisResult;
use crate::parser::hash::hash_connection;
use crate::parser::packet::{IpPacket, parse_packet};
use crate::shared::pool::{Outcome, Processor};
use pnet::packet::ip::IpNextHeaderProtocols;
use std::num::NonZeroUsize;

/// Processes TCP packets: raw filter, parsing, connection tracking and matching.
///
/// Each processor owns its connection tracker, so a worker keeps the state of the flows routed
/// to it. Packets are routed by connection, so both directions of a handshake reach the same
/// processor.
pub struct TcpPacketProcessor {
    tracker: ConnectionTracker,
    matcher: Option<SharedTcpMatcher>,
    filter: Option<FilterConfig>,
}

impl TcpPacketProcessor {
    /// A processor tracking at most `max_connections` flows, matching with `matcher` and
    /// skipping packets `filter` rejects.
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
        "mtu",
        #[cfg(feature = "uptime")]
        "uptime",
    ];

    fn process(&mut self, packet: &[u8]) -> Result<Outcome<TcpAnalysisResult>, HuginnNetTcpError> {
        if let Some(filter) = &self.filter {
            if !raw_filter::apply(packet, filter) {
                return Ok(Outcome::Filtered);
            }
        }
        let matcher = self.matcher.as_deref().map(|m| m as &dyn TcpMatcher);
        let result = match parse_packet(packet) {
            // Not TCP: nothing for this analyzer, not a processing error.
            IpPacket::Ipv4(ipv4)
                if ipv4.get_next_level_protocol() != IpNextHeaderProtocols::Tcp =>
            {
                return Ok(Outcome::Nothing);
            }
            IpPacket::Ipv6(ipv6) if ipv6.get_next_header() != IpNextHeaderProtocols::Tcp => {
                return Ok(Outcome::Nothing);
            }
            IpPacket::Ipv4(ipv4) => process_ipv4_packet(&ipv4, &mut self.tracker, matcher)?,
            IpPacket::Ipv6(ipv6) => process_ipv6_packet(&ipv6, &mut self.tracker, matcher)?,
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

    #[cfg_attr(
        not(any(
            feature = "syn",
            feature = "syn-ack",
            feature = "mtu",
            feature = "uptime"
        )),
        allow(unused_variables, unused_mut)
    )]
    fn kinds(output: &TcpAnalysisResult, mut kind: impl FnMut(usize)) {
        // Index of the next kind in `RESULT_KINDS`; each check below moves to the next one.
        let mut index = 0usize;
        let mut next = |count: usize| {
            for _ in 0..count {
                kind(index);
            }
            index = index.saturating_add(1);
        };
        #[cfg(feature = "syn")]
        next(usize::from(output.syn.is_some()));
        #[cfg(feature = "syn-ack")]
        next(usize::from(output.syn_ack.is_some()));
        #[cfg(feature = "mtu")]
        next(usize::from(output.mtu.is_some()));
        #[cfg(feature = "uptime")]
        next(
            usize::from(output.client_uptime.is_some())
                .saturating_add(usize::from(output.server_uptime.is_some())),
        );
    }

    fn route(packet: &[u8], _workers: NonZeroUsize) -> usize {
        // A packet without a TCP connection goes to worker 0, which processes it like any other:
        // not TCP is nothing to report, an unreadable header is an error.
        hash_connection(packet).unwrap_or(0)
    }
}
