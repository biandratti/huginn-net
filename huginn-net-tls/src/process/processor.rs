//! The TLS side of the shared packet processing: one [`TlsPacketProcessor`] per sequential run
//! or per worker.

use super::{FlowKey, process_ipv4_packet, process_ipv6_packet};
use crate::error::HuginnNetTlsError;
use crate::filter::FilterConfig;
use crate::filter::raw as raw_filter;
use crate::output::TlsClientOutput;
use crate::parser::TlsClientHelloReader;
use crate::parser::hash::hash_flow;
use crate::parser::packet::{IpPacket, parse_packet};
use crate::shared::pool::{Outcome, Processor};
use pnet::packet::ip::IpNextHeaderProtocols;
use std::num::NonZeroUsize;
use std::sync::Arc;
use ttl_cache::TtlCache;

/// Processes TLS packets: raw filter, parsing, ClientHello reassembly and JA4.
///
/// Each processor owns its flow cache, so a worker keeps the state of the flows routed to it.
/// Packets are routed by flow, so every segment of a ClientHello reaches the same processor.
pub struct TlsPacketProcessor {
    flows: TtlCache<FlowKey, TlsClientHelloReader>,
    filter: Option<FilterConfig>,
    s1_excluded_extensions: Arc<[u16]>,
}

impl TlsPacketProcessor {
    /// A processor tracking at most `max_connections` flows, skipping packets `filter` rejects
    /// and dropping `s1_excluded_extensions` from `JA4_s1` (with `stable-v1`).
    pub fn new(
        max_connections: usize,
        filter: Option<FilterConfig>,
        s1_excluded_extensions: Arc<[u16]>,
    ) -> Self {
        Self { flows: TtlCache::new(max_connections), filter, s1_excluded_extensions }
    }
}

impl Processor for TlsPacketProcessor {
    type Output = TlsClientOutput;
    type Error = HuginnNetTlsError;
    const PROTOCOL: &'static str = "tls";
    const RESULT_KINDS: &'static [&'static str] = &["client_hello"];

    fn process(&mut self, packet: &[u8]) -> Result<Outcome<TlsClientOutput>, HuginnNetTlsError> {
        if let Some(filter) = &self.filter {
            if !raw_filter::apply(packet, filter) {
                return Ok(Outcome::Filtered);
            }
        }
        let excluded = self.s1_excluded_extensions.as_ref();
        let output = match parse_packet(packet) {
            // Not TCP: nothing for this analyzer, not a processing error.
            IpPacket::Ipv4(ipv4)
                if ipv4.get_next_level_protocol() != IpNextHeaderProtocols::Tcp =>
            {
                return Ok(Outcome::Nothing);
            }
            IpPacket::Ipv6(ipv6) if ipv6.get_next_header() != IpNextHeaderProtocols::Tcp => {
                return Ok(Outcome::Nothing);
            }
            IpPacket::Ipv4(ipv4) => process_ipv4_packet(&ipv4, &mut self.flows, excluded)?,
            IpPacket::Ipv6(ipv6) => process_ipv6_packet(&ipv6, &mut self.flows, excluded)?,
            IpPacket::None => None,
        };
        Ok(output.map_or(Outcome::Nothing, Outcome::Result))
    }

    fn kinds(_output: &TlsClientOutput, mut kind: impl FnMut(usize)) {
        kind(0);
    }

    fn route(packet: &[u8], workers: NonZeroUsize) -> usize {
        // A packet without a readable flow goes to worker 0.
        hash_flow(packet, workers.get()).unwrap_or(0)
    }
}
