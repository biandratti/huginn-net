//! TLS implementation of the shared `Processor`.

use super::{FlowKey, TlsFlow, process_ipv4_packet, process_ipv6_packet};
use crate::error::HuginnNetTlsError;
use crate::filter::FilterConfig;
use crate::filter::raw as raw_filter;
use crate::output::TlsClientOutput;
use crate::parser::hash::hash_connection;
use crate::parser::packet::{IpPacket, parse_packet};
use crate::shared::pool::{Outcome, Processor};
use pnet::packet::ip::IpNextHeaderProtocols;
use std::num::NonZeroUsize;
use std::sync::Arc;
use ttl_cache::TtlCache;

/// Processes TLS packets: filter, parse, reassemble the ClientHello, compute JA4.
///
/// Owns its flow cache: one per sequential run or per worker.
pub struct TlsPacketProcessor {
    flows: TtlCache<FlowKey, TlsFlow>,
    filter: Option<FilterConfig>,
    s1_excluded_extensions: Arc<[u16]>,
}

impl TlsPacketProcessor {
    /// Creates a processor tracking at most `max_connections` flows.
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
            // Not TCP: not an error.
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

    fn route(packet: &[u8], _workers: NonZeroUsize) -> usize {
        // No TCP connection: worker 0.
        hash_connection(packet).unwrap_or(0)
    }
}
