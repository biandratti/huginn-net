pub mod processor;
pub mod tls;

pub use processor::TlsPacketProcessor;
pub use tls::{
    determine_tls_version, extract_tls_signature_from_client_hello, is_tls_traffic,
    parse_tls_client_hello, parse_tls_client_hello_ja4, process_tls_ipv4, process_tls_ipv6,
    process_tls_tcp,
};

use crate::error::HuginnNetTlsError;
use crate::fingerprint::ObservableTlsClient;
use crate::fingerprint::Signature;
use crate::output::{IpPort, TlsClientOutput};
use crate::shared::reassembly::{Head, StreamHead};
use pnet::packet::Packet;
use pnet::packet::tcp::{TcpFlags, TcpPacket};
use std::net::IpAddr;
use std::time::Duration;
use tracing::debug;
use ttl_cache::TtlCache;

/// Flow key: (Source IP, Destination IP, Source Port, Destination Port)
pub type FlowKey = (IpAddr, IpAddr, u16, u16);

#[derive(Clone)]
pub struct ObservablePackage {
    pub source: IpPort,
    pub destination: IpPort,
    pub tls_client: Option<ObservableTlsClient>,
}

#[inline]
pub fn process_ipv4_packet(
    ipv4: &pnet::packet::ipv4::Ipv4Packet<'_>,
    tcp_flows: &mut TtlCache<FlowKey, TlsFlow>,
    s1_excluded_extensions: &[u16],
) -> Result<Option<TlsClientOutput>, HuginnNetTlsError> {
    if ipv4.get_next_level_protocol() != pnet::packet::ip::IpNextHeaderProtocols::Tcp {
        return Err(HuginnNetTlsError::UnsupportedProtocol("IPv4".to_string()));
    }

    let tcp = match TcpPacket::new(ipv4.payload()) {
        Some(tcp) => tcp,
        None => return Ok(None),
    };

    process_tcp_packet(
        tcp,
        IpAddr::V4(ipv4.get_source()),
        IpAddr::V4(ipv4.get_destination()),
        tcp_flows,
        s1_excluded_extensions,
    )
}

#[inline]
pub fn process_ipv6_packet(
    ipv6: &pnet::packet::ipv6::Ipv6Packet<'_>,
    tcp_flows: &mut TtlCache<FlowKey, TlsFlow>,
    s1_excluded_extensions: &[u16],
) -> Result<Option<TlsClientOutput>, HuginnNetTlsError> {
    if ipv6.get_next_header() != pnet::packet::ip::IpNextHeaderProtocols::Tcp {
        return Err(HuginnNetTlsError::UnsupportedProtocol("IPv6".to_string()));
    }

    let tcp = match TcpPacket::new(ipv6.payload()) {
        Some(tcp) => tcp,
        None => return Ok(None),
    };

    process_tcp_packet(
        tcp,
        IpAddr::V6(ipv6.get_source()),
        IpAddr::V6(ipv6.get_destination()),
        tcp_flows,
        s1_excluded_extensions,
    )
}

/// Longest record a ClientHello can come in: the 5-byte header plus 2^14 bytes, the most a
/// plaintext record may carry (RFC 8446, section 5.1). Also the most bytes buffered per flow.
const MAX_CLIENT_HELLO_RECORD: usize = 16_389;

/// TLS record header length.
const RECORD_HEADER_LEN: usize = 5;

/// Handshake message type of a ClientHello.
const CLIENT_HELLO: u8 = 0x01;

/// How long a flow is tracked without its ClientHello completing.
const FLOW_TTL: Duration = Duration::from_secs(20);

/// The client side of a TCP connection, tracked for its ClientHello: from the client's SYN (or
/// from the first segment of the ClientHello when the SYN was not seen) until the connection
/// closes or the entry expires. Once the ClientHello is read the entry holds no data and only
/// keeps a retransmitted copy from being read again; a connection given up is removed.
pub struct TlsFlow {
    client: StreamHead,
}

impl TlsFlow {
    const fn new() -> Self {
        Self { client: StreamHead::new() }
    }
}

/// Does `payload` start a TLS record holding a ClientHello?
fn starts_client_hello(payload: &[u8]) -> bool {
    is_tls_traffic(payload) && payload.get(RECORD_HEADER_LEN) == Some(&CLIENT_HELLO)
}

/// Reads the ClientHello at the start of the client's data: rejected as soon as the bytes cannot
/// be one, parsed once its whole record is there.
fn read_client_hello(data: &[u8]) -> Head<Signature> {
    let Some(header) = data.get(..RECORD_HEADER_LEN) else {
        return if data.first().is_some_and(|&b| b != 0x16) {
            Head::Rejected
        } else {
            Head::Incomplete
        };
    };
    if !is_tls_traffic(header) {
        return Head::Rejected;
    }
    let record_len = usize::from(u16::from_be_bytes([header[3], header[4]]));
    let needed = record_len.saturating_add(RECORD_HEADER_LEN);
    if needed > MAX_CLIENT_HELLO_RECORD
        || data
            .get(RECORD_HEADER_LEN)
            .is_some_and(|&kind| kind != CLIENT_HELLO)
    {
        return Head::Rejected;
    }
    let Some(record) = data.get(..needed) else {
        return Head::Incomplete;
    };
    match parse_tls_client_hello(record) {
        Ok(signature) => Head::Parsed(signature),
        Err(e) => {
            debug!("ClientHello not parsed, giving up the flow: {e}");
            Head::Rejected
        }
    }
}

fn process_tcp_packet(
    tcp: TcpPacket<'_>,
    src_ip: IpAddr,
    dst_ip: IpAddr,
    tcp_flows: &mut TtlCache<FlowKey, TlsFlow>,
    s1_excluded_extensions: &[u16],
) -> Result<Option<TlsClientOutput>, HuginnNetTlsError> {
    let src_port = tcp.get_source();
    let dst_port = tcp.get_destination();
    let flow_key: FlowKey = (src_ip, dst_ip, src_port, dst_port);
    let flags = tcp.get_flags();
    let syn = flags & TcpFlags::SYN != 0;
    let payload = tcp.payload();

    // A flow starts at the client's SYN (a new SYN on the same ports starts it over), or at the
    // first segment of a ClientHello when the SYN was not seen. Nothing the server sends starts
    // one.
    if syn && flags & TcpFlags::ACK == 0 {
        let mut flow = TlsFlow::new();
        flow.client.begin(tcp.get_sequence());
        tcp_flows.insert(flow_key, flow, FLOW_TTL);
    } else if !payload.is_empty()
        && !tcp_flows.contains_key(&flow_key)
        && starts_client_hello(payload)
    {
        tcp_flows.insert(flow_key, TlsFlow::new(), FLOW_TTL);
    }

    let mut output = None;
    if !payload.is_empty() {
        if let Some(flow) = tcp_flows.get_mut(&flow_key) {
            let was_done = flow.client.is_done();
            // The SYN flag takes one sequence number: data on a SYN (TCP Fast Open) starts after.
            let sequence = tcp.get_sequence().wrapping_add(u32::from(syn));
            output = flow
                .client
                .feed(sequence, payload, MAX_CLIENT_HELLO_RECORD, read_client_hello)
                .map(|signature| TlsClientOutput {
                    source: IpPort::new(src_ip, src_port),
                    destination: IpPort::new(dst_ip, dst_port),
                    sig: observe(signature, s1_excluded_extensions),
                });
            if !was_done && flow.client.is_done() && output.is_none() {
                tcp_flows.remove(&flow_key);
            }
        }
    }

    if flags & (TcpFlags::FIN | TcpFlags::RST) != 0 {
        tcp_flows.remove(&flow_key);
        tcp_flows.remove(&(dst_ip, src_ip, dst_port, src_port));
    }

    Ok(output)
}

/// The observable fingerprints of a parsed ClientHello.
fn observe(signature: Signature, s1_excluded_extensions: &[u16]) -> ObservableTlsClient {
    let ja4 = signature.generate_ja4();
    let ja4_original = signature.generate_ja4_original();
    #[cfg(feature = "stable-v1")]
    let ja4_stable_v1 = if s1_excluded_extensions.is_empty() {
        signature.generate_ja4_stable_v1()
    } else {
        signature.generate_ja4_stable_v1_excluding(s1_excluded_extensions)
    };
    #[cfg(not(feature = "stable-v1"))]
    let _ = s1_excluded_extensions;
    ObservableTlsClient {
        version: signature.version,
        sni: signature.sni,
        alpn: signature.alpn,
        cipher_suites: signature.cipher_suites,
        extensions: signature.extensions,
        signature_algorithms: signature.signature_algorithms,
        elliptic_curves: signature.elliptic_curves,
        ja4,
        ja4_original,
        #[cfg(feature = "stable-v1")]
        ja4_stable_v1,
    }
}
