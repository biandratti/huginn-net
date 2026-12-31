pub mod flow;
pub mod processor;
/// Parses TLS data: records, the ClientHello and its extensions.
pub mod tls;

pub use flow::TlsFlows;
pub use processor::TlsPacketProcessor;
pub use tls::{
    determine_tls_version, is_tls_traffic, parse_tls_client_hello, parse_tls_client_hello_contents,
    parse_tls_client_hello_ja4, process_tls_ipv4, process_tls_ipv6, process_tls_tcp,
};

use crate::error::HuginnNetTlsError;
use crate::fingerprint::ClientHello;
use crate::fingerprint::ObservableTlsClient;
use crate::output::{IpPort, TlsClientOutput};
use crate::parser::packet::IpPayload;
use pnet::packet::Packet;
use pnet::packet::tcp::{TcpFlags, TcpPacket};
use std::net::IpAddr;

/// Flow key: (Source IP, Destination IP, Source Port, Destination Port)
pub type FlowKey = (IpAddr, IpAddr, u16, u16);

/// What one packet shows, with the hosts it goes between.
#[derive(Clone)]
pub struct ObservablePackage {
    /// The host that sent the packet.
    pub source: IpPort,
    /// The host that receives it.
    pub destination: IpPort,
    /// The client, if the packet completes its ClientHello.
    pub tls_client: Option<ObservableTlsClient>,
}

/// Reads the TLS data of an IPv4 packet. It gives a result when the packet completes a ClientHello.
///
/// `s1_excluded_extensions` are more extensions to leave out of `JA4_s1`. Without `stable-v1` they
/// are not used.
///
/// # Errors
/// If the packet has no whole TCP header, or its ClientHello cannot be read.
#[inline]
pub fn process_ipv4_packet(
    ipv4: &pnet::packet::ipv4::Ipv4Packet<'_>,
    flows: &mut TlsFlows,
    s1_excluded_extensions: &[u16],
) -> Result<Option<TlsClientOutput>, HuginnNetTlsError> {
    let payload = IpPayload::from(ipv4);
    if !payload.is_tcp() {
        return Err(HuginnNetTlsError::UnsupportedProtocol("IPv4".to_string()));
    }
    // Only the first fragment has the TCP header.
    if payload.is_later_fragment {
        return Err(HuginnNetTlsError::Parse("IPv4 fragment without a TCP header".to_string()));
    }

    let tcp = payload
        .tcp()
        .ok_or_else(|| HuginnNetTlsError::Parse("Invalid TCP packet".to_string()))?;

    process_tcp_packet(
        tcp,
        IpAddr::V4(ipv4.get_source()),
        IpAddr::V4(ipv4.get_destination()),
        flows,
        s1_excluded_extensions,
    )
}

/// [`process_ipv4_packet`], for IPv6.
#[inline]
pub fn process_ipv6_packet(
    ipv6: &pnet::packet::ipv6::Ipv6Packet<'_>,
    flows: &mut TlsFlows,
    s1_excluded_extensions: &[u16],
) -> Result<Option<TlsClientOutput>, HuginnNetTlsError> {
    let payload = IpPayload::from(ipv6);
    if !payload.is_tcp() {
        return Err(HuginnNetTlsError::UnsupportedProtocol("IPv6".to_string()));
    }
    if payload.is_later_fragment {
        return Err(HuginnNetTlsError::Parse("IPv6 fragment without a TCP header".to_string()));
    }

    let tcp = payload
        .tcp()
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

    let mut client_hello = None;
    if !payload.is_empty() {
        // SYN takes one sequence number (TCP Fast Open data comes after it).
        let sequence = tcp.get_sequence().wrapping_add(u32::from(syn));
        client_hello = flows.feed(flow_key, sequence, payload);
    }

    if flags & (TcpFlags::FIN | TcpFlags::RST) != 0 {
        flows.close(flow_key);
    }

    Ok(client_hello
        .transpose()?
        .map(|client_hello| TlsClientOutput {
            source: IpPort::new(src_ip, src_port),
            destination: IpPort::new(dst_ip, dst_port),
            sig: observe(client_hello, s1_excluded_extensions),
        }))
}

/// Builds the observable fingerprints of a parsed ClientHello.
fn observe(client_hello: ClientHello, s1_excluded_extensions: &[u16]) -> ObservableTlsClient {
    let ja4 = client_hello.generate_ja4();
    let ja4_original = client_hello.generate_ja4_original();
    #[cfg(feature = "stable-v1")]
    let ja4_stable_v1 = if s1_excluded_extensions.is_empty() {
        client_hello.generate_ja4_stable_v1()
    } else {
        client_hello.generate_ja4_stable_v1_excluding(s1_excluded_extensions)
    };
    #[cfg(not(feature = "stable-v1"))]
    let _ = s1_excluded_extensions;
    ObservableTlsClient {
        client_hello,
        ja4,
        ja4_original,
        #[cfg(feature = "stable-v1")]
        ja4_stable_v1,
    }
}
