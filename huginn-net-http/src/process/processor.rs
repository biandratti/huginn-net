//! The HTTP side of the shared packet processing: one [`HttpPacketProcessor`] per sequential
//! run or per worker.

use super::flow::{FlowKey, HttpProcessors, TcpFlow};
use super::{SharedHttpMatcher, SharedObservedOsSource, process_ipv4_packet, process_ipv6_packet};
use crate::error::HuginnNetHttpError;
use crate::filter::FilterConfig;
use crate::filter::raw as raw_filter;
use crate::http::ObservedOsSource;
use crate::matcher_api::HttpMatcher;
use crate::output::HttpAnalysisResult;
use crate::parser::hash::hash_connection;
use crate::parser::packet::{IpPacket, parse_packet};
use crate::shared::pool::{Outcome, Processor};
use pnet::packet::ip::IpNextHeaderProtocols;
use std::num::NonZeroUsize;
use ttl_cache::TtlCache;

/// Processes HTTP packets: raw filter, parsing, flow reassembly and matching.
///
/// Each processor owns its flow cache, so a worker keeps the state of the flows routed to it.
/// Packets are routed by flow (both directions of a connection hash the same), so a request
/// and its response reach the same processor.
pub struct HttpPacketProcessor {
    flows: TtlCache<FlowKey, TcpFlow>,
    processors: HttpProcessors,
    matcher: Option<SharedHttpMatcher>,
    os_source: Option<SharedObservedOsSource>,
    filter: Option<FilterConfig>,
}

impl HttpPacketProcessor {
    /// A processor tracking at most `max_connections` flows, matching with `matcher`, checking
    /// the user agent against `os_source` and skipping packets `filter` rejects.
    pub fn new(
        max_connections: usize,
        matcher: Option<SharedHttpMatcher>,
        os_source: Option<SharedObservedOsSource>,
        filter: Option<FilterConfig>,
    ) -> Self {
        Self {
            flows: TtlCache::new(max_connections),
            processors: HttpProcessors::new(),
            matcher,
            os_source,
            filter,
        }
    }
}

impl Processor for HttpPacketProcessor {
    type Output = HttpAnalysisResult;
    type Error = HuginnNetHttpError;
    const PROTOCOL: &'static str = "http";
    // Same order as the checks in `kinds`.
    const RESULT_KINDS: &'static [&'static str] = &[
        #[cfg(feature = "p0f-request")]
        "request",
        #[cfg(feature = "p0f-response")]
        "response",
    ];

    fn process(
        &mut self,
        packet: &[u8],
    ) -> Result<Outcome<HttpAnalysisResult>, HuginnNetHttpError> {
        if let Some(filter) = &self.filter {
            if !raw_filter::apply(packet, filter) {
                return Ok(Outcome::Filtered);
            }
        }
        let matcher = self.matcher.as_deref().map(|m| m as &dyn HttpMatcher);
        let os_source = self
            .os_source
            .as_deref()
            .map(|s| s as &dyn ObservedOsSource);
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
            IpPacket::Ipv4(ipv4) => {
                process_ipv4_packet(&ipv4, &mut self.flows, &self.processors, matcher, os_source)?
            }
            IpPacket::Ipv6(ipv6) => {
                process_ipv6_packet(&ipv6, &mut self.flows, &self.processors, matcher, os_source)?
            }
            IpPacket::None => return Ok(Outcome::Nothing),
        };
        Ok(if result.is_empty() {
            Outcome::Nothing
        } else {
            Outcome::Result(result)
        })
    }

    #[cfg_attr(
        not(any(feature = "p0f-request", feature = "p0f-response")),
        allow(unused_variables, unused_mut)
    )]
    fn kinds(output: &HttpAnalysisResult, mut kind: impl FnMut(usize)) {
        // Index of the next kind in `RESULT_KINDS`; each check below moves to the next one.
        let mut index = 0usize;
        let mut next = |present: bool| {
            if present {
                kind(index);
            }
            index = index.saturating_add(1);
        };
        #[cfg(feature = "p0f-request")]
        next(output.http_request.is_some());
        #[cfg(feature = "p0f-response")]
        next(output.http_response.is_some());
    }

    fn route(packet: &[u8], _workers: NonZeroUsize) -> usize {
        // A packet without a TCP connection goes to worker 0, which processes it like any other:
        // not TCP is nothing to report, an unreadable header is an error.
        hash_connection(packet).unwrap_or(0)
    }
}
