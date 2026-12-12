//! HTTP implementation of the shared packet `Processor`.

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
/// Owns its flow cache: one per sequential run or per worker.
pub struct HttpPacketProcessor {
    flows: TtlCache<FlowKey, TcpFlow>,
    processors: HttpProcessors,
    matcher: Option<SharedHttpMatcher>,
    os_source: Option<SharedObservedOsSource>,
    filter: Option<FilterConfig>,
}

impl HttpPacketProcessor {
    /// Creates a processor tracking at most `max_connections` flows.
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
    // Same order as in `kinds`.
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
            // Not TCP: not an error.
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
        // Index into `RESULT_KINDS`.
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
        // No TCP connection: worker 0.
        hash_connection(packet).unwrap_or(0)
    }
}
