use crate::AnalysisConfig;
use crate::error::HuginnNetError;
use crate::parser::packet::{IpPacket, parse_packet};
use huginn_net_http::error::HuginnNetHttpError;
use huginn_net_http::http_process::{FlowKey, HttpProcessors, ObservableHttpPackage, TcpFlow};
#[cfg(feature = "http-p0f-request")]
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
use huginn_net_tcp::tcp_process::ObservableTCPPackage;
use huginn_net_tls::error::HuginnNetTlsError;
use huginn_net_tls::{FlowKey as TlsFlowKey, ObservableTlsClient, ObservableTlsPackage, TlsFlow};
use pnet::packet::ip::IpNextHeaderProtocols;
use pnet::packet::{Packet, ipv4::Ipv4Packet, ipv6::Ipv6Packet, tcp::TcpPacket};
use std::net::IpAddr;
use ttl_cache::TtlCache;

/// Where processing a packet stopped, for the statistics.
///
/// - `NotTcp`: not an IP packet, or not TCP: nothing for any protocol, not an error.
/// - `Packet`: the IP or TCP header could not be read: an error for every protocol.
/// - `Tcp`, `Http`, `Tls`: that protocol's processing failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Stage {
    NotTcp,
    Packet,
    Tcp,
    Http,
    Tls,
}

/// A processing error and the stage it happened at.
pub(crate) type StageError = (Stage, HuginnNetError);

#[derive(Clone)]
pub struct IpPort {
    pub ip: IpAddr,
    pub port: u16,
}

pub struct ObservablePackage {
    pub source: IpPort,
    pub destination: IpPort,
    #[cfg(feature = "tcp-syn")]
    pub tcp_request: Option<ObservableTcp>,
    #[cfg(feature = "tcp-syn-ack")]
    pub tcp_response: Option<ObservableTcp>,
    #[cfg(feature = "tcp-mtu")]
    pub mtu: Option<ObservableMtu>,
    #[cfg(feature = "tcp-uptime")]
    pub client_uptime: Option<ObservableUptime>,
    #[cfg(feature = "tcp-uptime")]
    pub server_uptime: Option<ObservableUptime>,
    #[cfg(feature = "http-p0f-request")]
    pub http_request: Option<ObservableHttpRequest>,
    #[cfg(feature = "http-p0f-response")]
    pub http_response: Option<ObservableHttpResponse>,
    pub tls_client: Option<ObservableTlsClient>,
}

impl ObservablePackage {
    pub fn extract(
        packet: &[u8],
        connection_tracker: &mut ConnectionTracker,
        http_flows: &mut TtlCache<FlowKey, TcpFlow>,
        http_processors: &HttpProcessors,
        tls_flows: &mut TtlCache<TlsFlowKey, TlsFlow>,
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

    /// [`Self::extract`], with the stage an error happened at.
    pub(crate) fn extract_staged(
        packet: &[u8],
        connection_tracker: &mut ConnectionTracker,
        http_flows: &mut TtlCache<FlowKey, TcpFlow>,
        http_processors: &HttpProcessors,
        tls_flows: &mut TtlCache<TlsFlowKey, TlsFlow>,
        config: &AnalysisConfig,
    ) -> Result<Self, StageError> {
        match parse_packet(packet) {
            IpPacket::Ipv4(ip_data) => match Ipv4Packet::new(ip_data) {
                Some(ipv4) => process_ip(
                    connection_tracker,
                    http_flows,
                    http_processors,
                    tls_flows,
                    ipv4,
                    config,
                ),
                None => Err((
                    Stage::Packet,
                    HuginnNetError::UnexpectedPackage("Invalid IPv4 packet".to_string()),
                )),
            },
            IpPacket::Ipv6(ip_data) => match Ipv6Packet::new(ip_data) {
                Some(ipv6) => process_ip(
                    connection_tracker,
                    http_flows,
                    http_processors,
                    tls_flows,
                    ipv6,
                    config,
                ),
                None => Err((
                    Stage::Packet,
                    HuginnNetError::UnexpectedPackage("Invalid IPv6 packet".to_string()),
                )),
            },
            IpPacket::None => Err((
                Stage::NotTcp,
                HuginnNetError::UnexpectedPackage("No valid IP packet found".to_string()),
            )),
        }
    }
}

trait IpPacketProcessor: Packet {
    fn is_tcp(&self) -> bool;
    fn get_protocol_error(&self) -> String;
    fn get_addresses(&self) -> (IpAddr, IpAddr);
    fn process_http_with_data(
        data: &[u8],
        http_flows: &mut TtlCache<FlowKey, TcpFlow>,
        http_processors: &HttpProcessors,
    ) -> Result<ObservableHttpPackage, HuginnNetError>;
    fn process_tcp_with_data(
        data: &[u8],
        connection_tracker: &mut ConnectionTracker,
    ) -> Result<ObservableTCPPackage, HuginnNetError>;
    fn process_tls_with_data(
        data: &[u8],
        tls_flows: &mut TtlCache<TlsFlowKey, TlsFlow>,
    ) -> Result<ObservableTlsPackage, HuginnNetError>;
}

impl IpPacketProcessor for Ipv4Packet<'_> {
    fn is_tcp(&self) -> bool {
        self.get_next_level_protocol() == IpNextHeaderProtocols::Tcp
    }

    fn get_protocol_error(&self) -> String {
        format!(
            "unsupported IPv4 packet with non-TCP payload: {}",
            self.get_next_level_protocol()
        )
    }

    fn get_addresses(&self) -> (IpAddr, IpAddr) {
        (IpAddr::V4(self.get_source()), IpAddr::V4(self.get_destination()))
    }

    fn process_http_with_data(
        data: &[u8],
        http_flows: &mut TtlCache<FlowKey, TcpFlow>,
        http_processors: &HttpProcessors,
    ) -> Result<ObservableHttpPackage, HuginnNetError> {
        if let Some(packet) = Ipv4Packet::new(data) {
            huginn_net_http::http_process::process_http_ipv4(&packet, http_flows, http_processors)
                .map_err(|e| match e {
                    HuginnNetHttpError::Parse(msg) => HuginnNetError::Parse(msg),
                    HuginnNetHttpError::UnsupportedProtocol(msg) => {
                        HuginnNetError::UnsupportedProtocol(msg)
                    }
                    e @ (HuginnNetHttpError::InvalidConfig(_) | HuginnNetHttpError::Io(_)) => {
                        HuginnNetError::Parse(e.to_string())
                    }
                    HuginnNetHttpError::NoSettingsFrame => {
                        HuginnNetError::Parse("No SETTINGS frame found".to_string())
                    }
                    HuginnNetHttpError::MalformedPseudoHeaders(msg) => HuginnNetError::Parse(msg),
                })
        } else {
            Err(HuginnNetError::UnexpectedPackage("Invalid IPv4 packet data".to_string()))
        }
    }

    fn process_tcp_with_data(
        data: &[u8],
        connection_tracker: &mut ConnectionTracker,
    ) -> Result<ObservableTCPPackage, HuginnNetError> {
        if let Some(packet) = Ipv4Packet::new(data) {
            huginn_net_tcp::tcp_process::process_tcp_ipv4(&packet, connection_tracker).map_err(
                |e| match e {
                    HuginnNetTcpError::Parse(msg) => HuginnNetError::Parse(msg),
                    HuginnNetTcpError::UnsupportedProtocol(msg) => {
                        HuginnNetError::UnsupportedProtocol(msg)
                    }
                    HuginnNetTcpError::InvalidTcpFlags(flags) => {
                        HuginnNetError::InvalidTcpFlags(flags)
                    }
                    HuginnNetTcpError::UnexpectedPackage(msg) => {
                        HuginnNetError::UnexpectedPackage(msg)
                    }
                    e @ (HuginnNetTcpError::InvalidConfig(_) | HuginnNetTcpError::Io(_)) => {
                        HuginnNetError::Parse(e.to_string())
                    }
                },
            )
        } else {
            Err(HuginnNetError::UnexpectedPackage("Invalid IPv4 packet data".to_string()))
        }
    }

    fn process_tls_with_data(
        data: &[u8],
        tls_flows: &mut TtlCache<TlsFlowKey, TlsFlow>,
    ) -> Result<ObservableTlsPackage, HuginnNetError> {
        if let Some(packet) = Ipv4Packet::new(data) {
            huginn_net_tls::process_ipv4_packet(&packet, tls_flows, &[])
                .map(tls_package)
                .map_err(|e| match e {
                    HuginnNetTlsError::Parse(msg) => HuginnNetError::Parse(msg),
                    HuginnNetTlsError::UnsupportedProtocol(msg) => {
                        HuginnNetError::UnsupportedProtocol(msg)
                    }
                    e @ (HuginnNetTlsError::InvalidConfig(_) | HuginnNetTlsError::Io(_)) => {
                        HuginnNetError::Parse(e.to_string())
                    }
                    HuginnNetTlsError::NotClientHello => {
                        HuginnNetError::Parse("TLS record is not a ClientHello".to_string())
                    }
                    HuginnNetTlsError::Unknown => {
                        HuginnNetError::Parse("Unknown TLS error".to_string())
                    }
                })
        } else {
            Err(HuginnNetError::UnexpectedPackage("Invalid IPv4 packet data".to_string()))
        }
    }
}

impl IpPacketProcessor for Ipv6Packet<'_> {
    fn is_tcp(&self) -> bool {
        self.get_next_header() == IpNextHeaderProtocols::Tcp
    }

    fn get_protocol_error(&self) -> String {
        format!("IPv6 packet with non-TCP payload: {}", self.get_next_header())
    }

    fn get_addresses(&self) -> (IpAddr, IpAddr) {
        (IpAddr::V6(self.get_source()), IpAddr::V6(self.get_destination()))
    }

    fn process_http_with_data(
        data: &[u8],
        http_flows: &mut TtlCache<FlowKey, TcpFlow>,
        http_processors: &HttpProcessors,
    ) -> Result<ObservableHttpPackage, HuginnNetError> {
        if let Some(packet) = Ipv6Packet::new(data) {
            huginn_net_http::http_process::process_http_ipv6(&packet, http_flows, http_processors)
                .map_err(|e| match e {
                    HuginnNetHttpError::Parse(msg) => HuginnNetError::Parse(msg),
                    HuginnNetHttpError::UnsupportedProtocol(msg) => {
                        HuginnNetError::UnsupportedProtocol(msg)
                    }
                    e @ (HuginnNetHttpError::InvalidConfig(_) | HuginnNetHttpError::Io(_)) => {
                        HuginnNetError::Parse(e.to_string())
                    }
                    HuginnNetHttpError::NoSettingsFrame => {
                        HuginnNetError::Parse("No SETTINGS frame found".to_string())
                    }
                    HuginnNetHttpError::MalformedPseudoHeaders(msg) => HuginnNetError::Parse(msg),
                })
        } else {
            Err(HuginnNetError::UnexpectedPackage("Invalid IPv6 packet data".to_string()))
        }
    }

    fn process_tcp_with_data(
        data: &[u8],
        connection_tracker: &mut ConnectionTracker,
    ) -> Result<ObservableTCPPackage, HuginnNetError> {
        if let Some(packet) = Ipv6Packet::new(data) {
            huginn_net_tcp::tcp_process::process_tcp_ipv6(&packet, connection_tracker).map_err(
                |e| match e {
                    HuginnNetTcpError::Parse(msg) => HuginnNetError::Parse(msg),
                    HuginnNetTcpError::UnsupportedProtocol(msg) => {
                        HuginnNetError::UnsupportedProtocol(msg)
                    }
                    HuginnNetTcpError::InvalidTcpFlags(flags) => {
                        HuginnNetError::InvalidTcpFlags(flags)
                    }
                    HuginnNetTcpError::UnexpectedPackage(msg) => {
                        HuginnNetError::UnexpectedPackage(msg)
                    }
                    e @ (HuginnNetTcpError::InvalidConfig(_) | HuginnNetTcpError::Io(_)) => {
                        HuginnNetError::Parse(e.to_string())
                    }
                },
            )
        } else {
            Err(HuginnNetError::UnexpectedPackage("Invalid IPv6 packet data".to_string()))
        }
    }

    fn process_tls_with_data(
        data: &[u8],
        tls_flows: &mut TtlCache<TlsFlowKey, TlsFlow>,
    ) -> Result<ObservableTlsPackage, HuginnNetError> {
        if let Some(packet) = Ipv6Packet::new(data) {
            huginn_net_tls::process_ipv6_packet(&packet, tls_flows, &[])
                .map(tls_package)
                .map_err(|e| match e {
                    HuginnNetTlsError::Parse(msg) => HuginnNetError::Parse(msg),
                    HuginnNetTlsError::UnsupportedProtocol(msg) => {
                        HuginnNetError::UnsupportedProtocol(msg)
                    }
                    e @ (HuginnNetTlsError::InvalidConfig(_) | HuginnNetTlsError::Io(_)) => {
                        HuginnNetError::Parse(e.to_string())
                    }
                    HuginnNetTlsError::NotClientHello => {
                        HuginnNetError::Parse("TLS record is not a ClientHello".to_string())
                    }
                    HuginnNetTlsError::Unknown => {
                        HuginnNetError::Parse("Unknown TLS error".to_string())
                    }
                })
        } else {
            Err(HuginnNetError::UnexpectedPackage("Invalid IPv6 packet data".to_string()))
        }
    }
}

/// The TLS result of a packet, from the TLS crate's flow tracking.
fn tls_package(output: Option<huginn_net_tls::TlsClientOutput>) -> ObservableTlsPackage {
    ObservableTlsPackage { tls_client: output.map(|output| output.sig) }
}

fn process_ip<P: IpPacketProcessor>(
    connection_tracker: &mut ConnectionTracker,
    http_flows: &mut TtlCache<FlowKey, TcpFlow>,
    http_processors: &HttpProcessors,
    tls_flows: &mut TtlCache<TlsFlowKey, TlsFlow>,
    packet: P,
    config: &AnalysisConfig,
) -> Result<ObservablePackage, StageError> {
    if !packet.is_tcp() {
        return Err((
            Stage::NotTcp,
            HuginnNetError::UnsupportedProtocol(packet.get_protocol_error()),
        ));
    }

    let (source_ip, destination_ip) = packet.get_addresses();
    let tcp_ports = TcpPacket::new(packet.payload()).ok_or_else(|| {
        (
            Stage::Packet,
            HuginnNetError::UnexpectedPackage("Invalid TCP packet".to_string()),
        )
    })?;

    let source = IpPort { ip: source_ip, port: tcp_ports.get_source() };
    let destination = IpPort { ip: destination_ip, port: tcp_ports.get_destination() };

    let packet_data = packet.packet();

    let http_response = if config.http_enabled {
        P::process_http_with_data(packet_data, http_flows, http_processors)
            .map_err(|e| (Stage::Http, e))?
    } else {
        ObservableHttpPackage::empty()
    };

    let tcp_response: ObservableTCPPackage = if config.tcp_enabled {
        P::process_tcp_with_data(packet_data, connection_tracker).map_err(|e| (Stage::Tcp, e))?
    } else {
        ObservableTCPPackage::empty()
    };

    let tls_response = if config.tls_enabled {
        P::process_tls_with_data(packet_data, tls_flows).map_err(|e| (Stage::Tls, e))?
    } else {
        ObservableTlsPackage { tls_client: None }
    };

    handle_http_tcp_tlc(Ok(http_response), Ok(tcp_response), Ok(tls_response), source, destination)
        .map_err(|e| (Stage::Packet, e))
}

pub fn process_ipv4(
    connection_tracker: &mut ConnectionTracker,
    http_flows: &mut TtlCache<FlowKey, TcpFlow>,
    http_processors: &HttpProcessors,
    tls_flows: &mut TtlCache<TlsFlowKey, TlsFlow>,
    packet: Ipv4Packet<'_>,
    config: &AnalysisConfig,
) -> Result<ObservablePackage, HuginnNetError> {
    process_ip(connection_tracker, http_flows, http_processors, tls_flows, packet, config)
        .map_err(|(_, error)| error)
}

pub fn process_ipv6(
    connection_tracker: &mut ConnectionTracker,
    http_flows: &mut TtlCache<FlowKey, TcpFlow>,
    http_processors: &HttpProcessors,
    tls_flows: &mut TtlCache<TlsFlowKey, TlsFlow>,
    packet: Ipv6Packet<'_>,
    config: &AnalysisConfig,
) -> Result<ObservablePackage, HuginnNetError> {
    process_ip(connection_tracker, http_flows, http_processors, tls_flows, packet, config)
        .map_err(|(_, error)| error)
}

fn handle_http_tcp_tlc(
    http_response: Result<ObservableHttpPackage, HuginnNetError>,
    tcp_response: Result<ObservableTCPPackage, HuginnNetError>,
    tls_response: Result<ObservableTlsPackage, HuginnNetError>,
    source: IpPort,
    destination: IpPort,
) -> Result<ObservablePackage, HuginnNetError> {
    match (http_response, tcp_response, tls_response) {
        #[cfg_attr(
            not(any(
                feature = "tcp-syn",
                feature = "tcp-syn-ack",
                feature = "tcp-mtu",
                feature = "tcp-uptime",
                feature = "http-p0f-request",
                feature = "http-p0f-response"
            )),
            allow(unused_variables)
        )]
        (Ok(http_package), Ok(tcp_package), Ok(tls_package)) => {
            #[cfg(not(any(
                feature = "tcp-syn",
                feature = "tcp-syn-ack",
                feature = "tcp-mtu",
                feature = "tcp-uptime"
            )))]
            let _ = &tcp_package;
            #[cfg(not(any(feature = "http-p0f-request", feature = "http-p0f-response")))]
            let _ = &http_package;
            Ok(ObservablePackage {
                source,
                destination,
                #[cfg(feature = "tcp-syn")]
                tcp_request: tcp_package.tcp_request,
                #[cfg(feature = "tcp-syn-ack")]
                tcp_response: tcp_package.tcp_response,
                #[cfg(feature = "tcp-mtu")]
                mtu: tcp_package.mtu,
                #[cfg(feature = "tcp-uptime")]
                client_uptime: tcp_package.client_uptime,
                #[cfg(feature = "tcp-uptime")]
                server_uptime: tcp_package.server_uptime,
                #[cfg(feature = "http-p0f-request")]
                http_request: http_package.http_request,
                #[cfg(feature = "http-p0f-response")]
                http_response: http_package.http_response,
                tls_client: tls_package.tls_client,
            })
        }
        (Err(http_err), _, _) => Err(http_err),
        (_, Err(tcp_err), _) => Err(tcp_err),
        (_, _, Err(tls_err)) => Err(tls_err),
    }
}
