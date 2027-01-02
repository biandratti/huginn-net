mod processor;

pub(crate) use processor::{PacketProcessor, Settings};

use crate::AnalysisConfig;
use crate::error::HuginnNetError;
use crate::parser::packet::{IpPacket, IpPayload, LinkType, parse_packet};
use huginn_net_http::error::HuginnNetHttpError;
use huginn_net_http::http_process::{
    HttpFlows, HttpProcessors, ObservableHttpPackage, process_http_ipv4, process_http_ipv6,
};
#[cfg(any(feature = "http-p0f-request", feature = "http-akamai"))]
use huginn_net_http::observable::ObservableHttpRequest;
#[cfg(feature = "http-p0f-response")]
use huginn_net_http::observable::ObservableHttpResponse;
use huginn_net_tcp::ConnectionTracker;
use huginn_net_tcp::error::HuginnNetTcpError;
#[cfg(feature = "tcp-mtu")]
use huginn_net_tcp::observable::ObservableMtu;
#[cfg(any(feature = "tcp-syn", feature = "tcp-syn-ack"))]
use huginn_net_tcp::observable::ObservableTcp;
#[cfg(feature = "tcp-uptime")]
use huginn_net_tcp::observable::ObservableUptime;
use huginn_net_tcp::tcp_process::{ObservableTCPPackage, process_tcp_ipv4, process_tcp_ipv6};
use huginn_net_tls::error::HuginnNetTlsError;
use huginn_net_tls::{ObservableTlsClient, TlsClientOutput, TlsFlows};
use pnet::packet::{ipv4::Ipv4Packet, ipv6::Ipv6Packet};
use std::net::IpAddr;
use std::time::SystemTime;

/// Why no protocol could process a packet, for the metrics.
///
/// - `NotTcp`: not IP or not TCP. Not an error.
/// - `Packet`: unreadable IP or TCP header. An error for every protocol.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Stage {
    NotTcp,
    Packet,
}

/// A processing error and its stage.
pub(crate) type StageError = (Stage, HuginnNetError);

/// Errors of one packet, per protocol. A failing protocol does not stop the others.
#[derive(Debug, Default)]
pub struct ProtocolErrors {
    /// TCP error, e.g. invalid flags.
    pub tcp: Option<HuginnNetTcpError>,
    /// HTTP error.
    pub http: Option<HuginnNetHttpError>,
    /// TLS error.
    pub tls: Option<HuginnNetTlsError>,
}

impl ProtocolErrors {
    /// The errors present: TCP, HTTP, TLS.
    pub fn iter(&self) -> impl Iterator<Item = &dyn std::error::Error> {
        let tcp = self.tcp.iter().map(|e| e as &dyn std::error::Error);
        let http = self.http.iter().map(|e| e as &dyn std::error::Error);
        let tls = self.tls.iter().map(|e| e as &dyn std::error::Error);
        tcp.chain(http).chain(tls)
    }
}

/// One side of a connection.
#[derive(Clone)]
pub struct IpPort {
    /// Its address.
    pub ip: IpAddr,
    /// Its TCP port.
    pub port: u16,
}

/// What one packet shows in each protocol, before it is matched.
pub struct ObservablePackage {
    /// The host that sent the packet.
    pub source: IpPort,
    /// The host that receives it.
    pub destination: IpPort,
    /// The fingerprint of the client, from its SYN.
    #[cfg(feature = "tcp-syn")]
    pub tcp_request: Option<ObservableTcp>,
    /// The fingerprint of the server, from its SYN+ACK.
    #[cfg(feature = "tcp-syn-ack")]
    pub tcp_response: Option<ObservableTcp>,
    /// The MTU of the client, from its SYN.
    #[cfg(feature = "tcp-mtu")]
    pub client_mtu: Option<ObservableMtu>,
    /// The MTU of the server, from its SYN+ACK.
    #[cfg(feature = "tcp-mtu")]
    pub server_mtu: Option<ObservableMtu>,
    /// The uptime of the client.
    #[cfg(feature = "tcp-uptime")]
    pub client_uptime: Option<ObservableUptime>,
    /// The uptime of the server.
    #[cfg(feature = "tcp-uptime")]
    pub server_uptime: Option<ObservableUptime>,
    /// The HTTP requests that end in the packet.
    #[cfg(any(feature = "http-p0f-request", feature = "http-akamai"))]
    pub http_requests: Vec<ObservableHttpRequest>,
    /// How `http_requests` were read.
    #[cfg(any(feature = "http-p0f-request", feature = "http-akamai"))]
    pub http_transport: huginn_net_http::Transport,
    /// The HTTP response whose headers end in the packet.
    #[cfg(feature = "http-p0f-response")]
    pub http_response: Option<ObservableHttpResponse>,
    /// The TLS client, if the packet completes its ClientHello.
    pub tls_client: Option<ObservableTlsClient>,
    /// Protocols that failed on this packet. Their results are empty, except the HTTP requests that are
    /// valid.
    pub errors: ProtocolErrors,
}

/// A packet as it was captured.
#[derive(Debug, Clone, Copy)]
pub struct CapturedPacket<'a> {
    /// The raw frame.
    pub data: &'a [u8],
    /// What precedes the IP packet in it, for example [`LinkType::Ethernet`].
    pub link: LinkType,
    /// When it was captured. The uptime is measured with it.
    pub received: SystemTime,
}

impl ObservablePackage {
    /// Processes one packet with every enabled protocol.
    ///
    /// # Errors
    /// Only if no protocol can process the packet: not IP, not TCP, or an unreadable header.
    /// The error of a single protocol is in [`Self::errors`].
    pub fn extract(
        packet: CapturedPacket<'_>,
        connection_tracker: &mut ConnectionTracker,
        http_flows: &mut HttpFlows,
        http_processors: &HttpProcessors,
        tls_flows: &mut TlsFlows,
        config: &AnalysisConfig,
    ) -> Result<Self, HuginnNetError> {
        Self::extract_staged(
            packet,
            connection_tracker,
            http_flows,
            http_processors,
            tls_flows,
            config,
        )
        .map_err(|(_, error)| error)
    }

    /// [`Self::extract`], with the reason for the metrics.
    pub(crate) fn extract_staged(
        packet: CapturedPacket<'_>,
        connection_tracker: &mut ConnectionTracker,
        http_flows: &mut HttpFlows,
        http_processors: &HttpProcessors,
        tls_flows: &mut TlsFlows,
        config: &AnalysisConfig,
    ) -> Result<Self, StageError> {
        let received = packet.received;
        match parse_packet(packet.data, packet.link) {
            IpPacket::Ipv4(ipv4) => process_ip(
                connection_tracker,
                http_flows,
                http_processors,
                tls_flows,
                ipv4,
                received,
                config,
            ),
            IpPacket::Ipv6(ipv6) => process_ip(
                connection_tracker,
                http_flows,
                http_processors,
                tls_flows,
                ipv6,
                received,
                config,
            ),
            IpPacket::CutOff => {
                Err((Stage::Packet, HuginnNetError::Parse("IP header cut off".to_string())))
            }
            IpPacket::None => {
                Err((Stage::NotTcp, HuginnNetError::Parse("No valid IP packet found".to_string())))
            }
        }
    }
}

/// An IPv4 or IPv6 packet, with the functions of each protocol for it.
trait IpPacketProcessor {
    fn ip_payload(&self) -> IpPayload<'_>;
    fn get_addresses(&self) -> (IpAddr, IpAddr);
    fn process_http(
        &self,
        flows: &mut HttpFlows,
        processors: &HttpProcessors,
    ) -> Result<ObservableHttpPackage, HuginnNetHttpError>;
    fn process_tcp(
        &self,
        received: SystemTime,
        tracker: &mut ConnectionTracker,
    ) -> Result<ObservableTCPPackage, HuginnNetTcpError>;
    fn process_tls(
        &self,
        flows: &mut TlsFlows,
    ) -> Result<Option<TlsClientOutput>, HuginnNetTlsError>;
}

impl IpPacketProcessor for Ipv4Packet<'_> {
    fn ip_payload(&self) -> IpPayload<'_> {
        IpPayload::from(self)
    }

    fn get_addresses(&self) -> (IpAddr, IpAddr) {
        (IpAddr::V4(self.get_source()), IpAddr::V4(self.get_destination()))
    }

    fn process_http(
        &self,
        flows: &mut HttpFlows,
        processors: &HttpProcessors,
    ) -> Result<ObservableHttpPackage, HuginnNetHttpError> {
        process_http_ipv4(self, flows, processors)
    }

    fn process_tcp(
        &self,
        received: SystemTime,
        tracker: &mut ConnectionTracker,
    ) -> Result<ObservableTCPPackage, HuginnNetTcpError> {
        process_tcp_ipv4(self, received, tracker)
    }

    fn process_tls(
        &self,
        flows: &mut TlsFlows,
    ) -> Result<Option<TlsClientOutput>, HuginnNetTlsError> {
        huginn_net_tls::process_ipv4_packet(self, flows, &[])
    }
}

impl IpPacketProcessor for Ipv6Packet<'_> {
    fn ip_payload(&self) -> IpPayload<'_> {
        IpPayload::from(self)
    }

    fn get_addresses(&self) -> (IpAddr, IpAddr) {
        (IpAddr::V6(self.get_source()), IpAddr::V6(self.get_destination()))
    }

    fn process_http(
        &self,
        flows: &mut HttpFlows,
        processors: &HttpProcessors,
    ) -> Result<ObservableHttpPackage, HuginnNetHttpError> {
        process_http_ipv6(self, flows, processors)
    }

    fn process_tcp(
        &self,
        received: SystemTime,
        tracker: &mut ConnectionTracker,
    ) -> Result<ObservableTCPPackage, HuginnNetTcpError> {
        process_tcp_ipv6(self, received, tracker)
    }

    fn process_tls(
        &self,
        flows: &mut TlsFlows,
    ) -> Result<Option<TlsClientOutput>, HuginnNetTlsError> {
        huginn_net_tls::process_ipv6_packet(self, flows, &[])
    }
}

fn process_ip<P: IpPacketProcessor>(
    connection_tracker: &mut ConnectionTracker,
    http_flows: &mut HttpFlows,
    http_processors: &HttpProcessors,
    tls_flows: &mut TlsFlows,
    packet: P,
    received: SystemTime,
    config: &AnalysisConfig,
) -> Result<ObservablePackage, StageError> {
    let payload = packet.ip_payload();
    if !payload.is_tcp() {
        return Err((
            Stage::NotTcp,
            HuginnNetError::UnsupportedProtocol(format!(
                "IP packet with non-TCP payload: {}",
                payload.protocol
            )),
        ));
    }
    if payload.is_later_fragment {
        return Err((
            Stage::Packet,
            HuginnNetError::Parse("IP fragment without a TCP header".to_string()),
        ));
    }

    let (source_ip, destination_ip) = packet.get_addresses();
    let tcp_ports = payload
        .tcp()
        .ok_or_else(|| (Stage::Packet, HuginnNetError::Parse("Invalid TCP packet".to_string())))?;

    let source = IpPort { ip: source_ip, port: tcp_ports.get_source() };
    let destination = IpPort { ip: destination_ip, port: tcp_ports.get_destination() };

    // Each protocol on its own: one that fails must not lose the results of the others, nor keep
    // them from seeing a FIN or RST.
    let mut errors = ProtocolErrors::default();

    let http_package = if config.http_enabled {
        match packet.process_http(http_flows, http_processors) {
            Ok(mut package) => {
                errors.http = package.error.take();
                package
            }
            Err(error) => {
                errors.http = Some(error);
                ObservableHttpPackage::empty()
            }
        }
    } else {
        ObservableHttpPackage::empty()
    };

    let tcp_package = if config.tcp_enabled {
        packet
            .process_tcp(received, connection_tracker)
            .unwrap_or_else(|e| {
                errors.tcp = Some(e);
                ObservableTCPPackage::empty()
            })
    } else {
        ObservableTCPPackage::empty()
    };

    let tls_client = if config.tls_enabled {
        packet.process_tls(tls_flows).unwrap_or_else(|e| {
            errors.tls = Some(e);
            None
        })
    } else {
        None
    };

    #[cfg(not(any(
        feature = "tcp-syn",
        feature = "tcp-syn-ack",
        feature = "tcp-mtu",
        feature = "tcp-uptime"
    )))]
    let _ = &tcp_package;
    #[cfg(not(any(
        feature = "http-p0f-request",
        feature = "http-p0f-response",
        feature = "http-akamai"
    )))]
    let _ = &http_package;
    Ok(ObservablePackage {
        source,
        destination,
        #[cfg(feature = "tcp-syn")]
        tcp_request: tcp_package.tcp_request,
        #[cfg(feature = "tcp-syn-ack")]
        tcp_response: tcp_package.tcp_response,
        #[cfg(feature = "tcp-mtu")]
        client_mtu: tcp_package.client_mtu,
        #[cfg(feature = "tcp-mtu")]
        server_mtu: tcp_package.server_mtu,
        #[cfg(feature = "tcp-uptime")]
        client_uptime: tcp_package.client_uptime,
        #[cfg(feature = "tcp-uptime")]
        server_uptime: tcp_package.server_uptime,
        #[cfg(any(feature = "http-p0f-request", feature = "http-akamai"))]
        http_requests: http_package.http_requests,
        #[cfg(any(feature = "http-p0f-request", feature = "http-akamai"))]
        http_transport: http_package.transport,
        #[cfg(feature = "http-p0f-response")]
        http_response: http_package.http_response,
        tls_client: tls_client.map(|output| output.sig),
        errors,
    })
}

/// Processes one IPv4 packet. Errors as in [`ObservablePackage::extract`].
pub fn process_ipv4(
    connection_tracker: &mut ConnectionTracker,
    http_flows: &mut HttpFlows,
    http_processors: &HttpProcessors,
    tls_flows: &mut TlsFlows,
    packet: Ipv4Packet<'_>,
    received: SystemTime,
    config: &AnalysisConfig,
) -> Result<ObservablePackage, HuginnNetError> {
    process_ip(
        connection_tracker,
        http_flows,
        http_processors,
        tls_flows,
        packet,
        received,
        config,
    )
    .map_err(|(_, error)| error)
}

/// Processes one IPv6 packet. Errors as in [`ObservablePackage::extract`].
pub fn process_ipv6(
    connection_tracker: &mut ConnectionTracker,
    http_flows: &mut HttpFlows,
    http_processors: &HttpProcessors,
    tls_flows: &mut TlsFlows,
    packet: Ipv6Packet<'_>,
    received: SystemTime,
    config: &AnalysisConfig,
) -> Result<ObservablePackage, HuginnNetError> {
    process_ip(
        connection_tracker,
        http_flows,
        http_processors,
        tls_flows,
        packet,
        received,
        config,
    )
    .map_err(|(_, error)| error)
}
