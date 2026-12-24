pub mod flow;
pub mod processor;
pub mod tls;

pub use flow::TlsFlows;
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
use pnet::packet::Packet;
use pnet::packet::tcp::{TcpFlags, TcpPacket};
use std::net::IpAddr;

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
    flows: &mut TlsFlows,
    s1_excluded_extensions: &[u16],
) -> Result<Option<TlsClientOutput>, HuginnNetTlsError> {
    if ipv4.get_next_level_protocol() != pnet::packet::ip::IpNextHeaderProtocols::Tcp {
        return Err(HuginnNetTlsError::UnsupportedProtocol("IPv4".to_string()));
    }
    // Only the first fragment has the TCP header.
    if ipv4.get_fragment_offset() > 0 {
        return Err(HuginnNetTlsError::Parse("IPv4 fragment without a TCP header".to_string()));
    }

    let tcp = TcpPacket::new(ipv4.payload())
        .ok_or_else(|| HuginnNetTlsError::Parse("Invalid TCP packet".to_string()))?;

    process_tcp_packet(
        tcp,
        IpAddr::V4(ipv4.get_source()),
        IpAddr::V4(ipv4.get_destination()),
        flows,
        s1_excluded_extensions,
    )
}

#[inline]
pub fn process_ipv6_packet(
    ipv6: &pnet::packet::ipv6::Ipv6Packet<'_>,
    flows: &mut TlsFlows,
    s1_excluded_extensions: &[u16],
) -> Result<Option<TlsClientOutput>, HuginnNetTlsError> {
    if ipv6.get_next_header() != pnet::packet::ip::IpNextHeaderProtocols::Tcp {
        return Err(HuginnNetTlsError::UnsupportedProtocol("IPv6".to_string()));
    }

    let tcp = TcpPacket::new(ipv6.payload())
        .ok_or_else(|| HuginnNetTlsError::Parse("Invalid TCP packet".to_string()))?;

    process_tcp_packet(
        tcp,
        IpAddr::V6(ipv6.get_source()),
        IpAddr::V6(ipv6.get_destination()),
        flows,
        s1_excluded_extensions,
    )
}

fn process_tcp_packet(
    tcp: TcpPacket<'_>,
    src_ip: IpAddr,
    dst_ip: IpAddr,
    flows: &mut TlsFlows,
    s1_excluded_extensions: &[u16],
) -> Result<Option<TlsClientOutput>, HuginnNetTlsError> {
    let src_port = tcp.get_source();
    let dst_port = tcp.get_destination();
    let flow_key: FlowKey = (src_ip, dst_ip, src_port, dst_port);
    let flags = tcp.get_flags();
    let syn = flags & TcpFlags::SYN != 0;
    let payload = tcp.payload();

    if syn && flags & TcpFlags::ACK == 0 {
        flows.open(flow_key, tcp.get_sequence());
    }

    let mut output = None;
    if !payload.is_empty() {
        // SYN takes one sequence number (TCP Fast Open data comes after it).
        let sequence = tcp.get_sequence().wrapping_add(u32::from(syn));
        output = flows
            .feed(flow_key, sequence, payload)
            .map(|signature| TlsClientOutput {
                source: IpPort::new(src_ip, src_port),
                destination: IpPort::new(dst_ip, dst_port),
                sig: observe(signature, s1_excluded_extensions),
            });
    }

    if flags & (TcpFlags::FIN | TcpFlags::RST) != 0 {
        flows.close(flow_key);
    }

    Ok(output)
}

/// Builds the observable fingerprints of a parsed ClientHello.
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
