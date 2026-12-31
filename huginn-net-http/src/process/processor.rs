//! HTTP implementation of the shared packet `Processor`.

use super::flow::{HttpFlows, HttpProcessors};
use super::{SharedHttpMatcher, SharedObservedOsSource, process_ipv4_packet, process_ipv6_packet};
use crate::error::HuginnNetHttpError;
use crate::filter::FilterConfig;
use crate::filter::raw as raw_filter;
use crate::http::ObservedOsSource;
use crate::matcher_api::HttpMatcher;
use crate::output::HttpAnalysisResult;
use crate::parser::hash::hash_connection;
use crate::parser::packet::{IpPacket, parse_packet};
use crate::shared::link::{Frame, may_be_tcp};
use crate::shared::pool::{Outcome, Processor};
use crate::shared::stats::FlowCounts;

/// Processes HTTP packets: raw filter, parsing, flow reassembly and matching.
///
/// Owns its connections: one per sequential run or per worker.
pub struct HttpPacketProcessor {
    flows: HttpFlows,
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
            flows: HttpFlows::new(max_connections),
            processors: HttpProcessors::new(),
            matcher,
            os_source,
            filter,
        }
    }

    /// See [`HttpFlows::with_all_requests`].
    #[cfg(any(feature = "p0f-request", feature = "akamai"))]
    #[must_use]
    pub fn with_all_requests(mut self) -> Self {
        self.flows = self.flows.with_all_requests();
        self
    }
}

impl Processor for HttpPacketProcessor {
    type Output = HttpAnalysisResult;
    type Error = HuginnNetHttpError;
    const PROTOCOL: &'static str = "http";
    // Same order as in `kinds`.
    const RESULT_KINDS: &'static [&'static str] = &[
        #[cfg(any(feature = "p0f-request", feature = "akamai"))]
        "request",
        #[cfg(feature = "p0f-response")]
        "response",
    ];

    fn process(
        &mut self,
        packet: &Frame,
    ) -> Result<Outcome<HttpAnalysisResult, HuginnNetHttpError>, HuginnNetHttpError> {
        if let Some(filter) = &self.filter {
            if !raw_filter::apply(&packet.data, packet.link, filter) {
                return Ok(Outcome::Filtered);
            }
        }
        let matcher = self.matcher.as_deref().map(|m| m as &dyn HttpMatcher);
        let os_source = self
            .os_source
            .as_deref()
            .map(|s| s as &dyn ObservedOsSource);
        let (result, error) = match parse_packet(&packet.data, packet.link) {
            IpPacket::CutOff => {
                return Err(HuginnNetHttpError::Parse("IP header cut off".to_string()));
            }
            // Not TCP: not an error.
            packet if !packet.is_tcp() => return Ok(Outcome::Nothing),
            IpPacket::Ipv4(ipv4) => {
                process_ipv4_packet(&ipv4, &mut self.flows, &self.processors, matcher, os_source)?
            }
            IpPacket::Ipv6(ipv6) => {
                process_ipv6_packet(&ipv6, &mut self.flows, &self.processors, matcher, os_source)?
            }
            IpPacket::None => return Ok(Outcome::Nothing),
        };
        match (result.is_empty(), error) {
            (true, None) => Ok(Outcome::Nothing),
            (true, Some(error)) => Err(error),
            (false, None) => Ok(Outcome::Result(result)),
            (false, Some(error)) => Ok(Outcome::ResultAndError(result, error)),
        }
    }

    fn finish(&mut self) {
        self.flows.finish(&self.processors);
    }

    fn take_counts(&mut self) -> FlowCounts {
        self.flows.take_counts()
    }

    fn kinds(output: &HttpAnalysisResult, mut kind: impl FnMut(usize)) {
        #[cfg(not(any(feature = "p0f-request", feature = "p0f-response", feature = "akamai")))]
        let _ = output;
        // The number of results of each `RESULT_KINDS` entry, in the same order.
        let counts = [
            #[cfg(any(feature = "p0f-request", feature = "akamai"))]
            output.http_requests.len(),
            #[cfg(feature = "p0f-response")]
            usize::from(output.http_response.is_some()),
        ];
        for (index, count) in counts.into_iter().enumerate() {
            (0..count).for_each(|_| kind(index));
        }
    }

    fn accepts(packet: &Frame) -> bool {
        may_be_tcp(&packet.data, packet.link)
    }

    fn route(packet: &Frame) -> Option<usize> {
        hash_connection(&packet.data, packet.link)
    }
}
