//! TLS implementation of the shared `Processor`.

use super::{TlsFlows, process_ipv4_packet, process_ipv6_packet};
use crate::error::HuginnNetTlsError;
use crate::filter::FilterConfig;
use crate::filter::raw as raw_filter;
use crate::output::TlsClientOutput;
use crate::parser::hash::hash_connection;
use crate::parser::packet::{IpPacket, parse_packet};
use crate::shared::link::{Frame, may_be_tcp};
use crate::shared::pool::{Outcome, Processor};
use crate::shared::stats::{FlowCounts, FlowMetric, Protocol, ResultKinds};
use std::sync::Arc;

/// Processes TLS packets: filter, parse, reassemble the ClientHello, compute JA4.
///
/// Owns its connections: one per sequential run or per worker.
pub struct TlsPacketProcessor {
    flows: TlsFlows,
    filter: Option<FilterConfig>,
    s1_excluded_extensions: Arc<[u16]>,
}

impl TlsPacketProcessor {
    /// What it counts in the metrics.
    pub const PROTOCOL: Protocol<TlsClientOutput> = Protocol {
        name: "tls",
        result_kinds: ResultKinds::new(&[("client_hello", |_| 1)]),
        flow_metrics: &[FlowMetric::Incomplete],
    };

    /// Creates a processor tracking at most `max_connections` flows.
    pub fn new(
        max_connections: usize,
        filter: Option<FilterConfig>,
        s1_excluded_extensions: Arc<[u16]>,
    ) -> Self {
        Self { flows: TlsFlows::new(max_connections), filter, s1_excluded_extensions }
    }
}

impl Processor for TlsPacketProcessor {
    type Output = TlsClientOutput;
    type Error = HuginnNetTlsError;
    type FlowCounts = [FlowCounts; 1];
    const NAME: &'static str = Self::PROTOCOL.name;
    const PROTOCOLS: &'static [Protocol<TlsClientOutput>] = &[Self::PROTOCOL];

    fn process(
        &mut self,
        packet: &Frame,
    ) -> Result<Outcome<TlsClientOutput, HuginnNetTlsError>, HuginnNetTlsError> {
        if let Some(filter) = &self.filter {
            if !raw_filter::apply(&packet.data, packet.link, filter) {
                return Ok(Outcome::Filtered);
            }
        }
        let excluded = self.s1_excluded_extensions.as_ref();
        let output = match parse_packet(&packet.data, packet.link) {
            IpPacket::CutOff => {
                return Err(HuginnNetTlsError::Parse("IP header cut off".to_string()));
            }
            // Not TCP: not an error.
            packet if !packet.is_tcp() => return Ok(Outcome::Nothing),
            IpPacket::Ipv4(ipv4) => process_ipv4_packet(&ipv4, &mut self.flows, excluded)?,
            IpPacket::Ipv6(ipv6) => process_ipv6_packet(&ipv6, &mut self.flows, excluded)?,
            IpPacket::None => None,
        };
        Ok(output.map_or(Outcome::Nothing, Outcome::Result))
    }

    fn finish(&mut self) {
        self.flows.finish();
    }

    fn take_counts(&mut self) -> [FlowCounts; 1] {
        [self.flows.take_counts()]
    }

    fn accepts(packet: &Frame) -> bool {
        may_be_tcp(&packet.data, packet.link)
    }

    fn route(packet: &Frame) -> Option<usize> {
        hash_connection(&packet.data, packet.link)
    }
}
