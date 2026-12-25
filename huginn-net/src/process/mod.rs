use crate::AnalysisConfig;
use crate::error::HuginnNetError;
use crate::parser::packet::{IpPacket, LinkType, parse_packet};
use huginn_net_http::error::HuginnNetHttpError;
use huginn_net_http::http_process::{HttpFlows, HttpProcessors, ObservableHttpPackage};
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
use huginn_net_tls::{ObservableTlsClient, ObservableTlsPackage, TlsFlows};
use pnet::packet::ip::IpNextHeaderProtocols;
use pnet::packet::{Packet, ipv4::Ipv4Packet, ipv6::Ipv6Packet, tcp::TcpPacket};
use std::net::IpAddr;
use std::time::SystemTime;

/// Why no protocol could process a packet, for the statistics.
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
    pub tcp: Option<HuginnNetError>,
    /// HTTP error.
    pub http: Option<HuginnNetError>,
    /// TLS error.
    pub tls: Option<HuginnNetError>,
}

impl ProtocolErrors {
    /// The errors present: TCP, HTTP, TLS.
    pub fn iter(&self) -> impl Iterator<Item = &HuginnNetError> {
        self.tcp.iter().chain(&self.http).chain(&self.tls)
    }
}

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
    pub client_mtu: Option<ObservableMtu>,
    #[cfg(feature = "tcp-mtu")]
    pub server_mtu: Option<ObservableMtu>,
    #[cfg(feature = "tcp-uptime")]
    pub client_uptime: Option<ObservableUptime>,
    #[cfg(feature = "tcp-uptime")]
    pub server_uptime: Option<ObservableUptime>,
    #[cfg(feature = "http-p0f-request")]
    pub http_request: Option<ObservableHttpRequest>,
    #[cfg(feature = "http-p0f-response")]
    pub http_response: Option<ObservableHttpResponse>,
    pub tls_client: Option<ObservableTlsClient>,
    /// Protocols that failed on this packet. Their results are empty.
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

    /// [`Self::extract`], with the reason for the statistics.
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
            IpPacket::None => Err((
                Stage::NotTcp,
                HuginnNetError::UnexpectedPackage("No valid IP packet found".to_string()),
            )),
        }
    }
}

trait IpPacketProcessor: Packet {
    fn is_tcp(&self) -> bool;
    /// Whether it is an IP fragment after the first, which has no TCP header.
    fn is_later_fragment(&self) -> bool;
    fn get_protocol_error(&self) -> String;
    fn get_addresses(&self) -> (IpAddr, IpAddr);
    fn process_http_with_data(
        data: &[u8],
        http_flows: &mut HttpFlows,
        http_processors: &HttpProcessors,
    ) -> Result<ObservableHttpPackage, HuginnNetError>;
    fn process_tcp_with_data(
        data: &[u8],
        received: SystemTime,
        connection_tracker: &mut ConnectionTracker,
    ) -> Result<ObservableTCPPackage, HuginnNetError>;
    fn process_tls_with_data(
        data: &[u8],
        tls_flows: &mut TlsFlows,
    ) -> Result<ObservableTlsPackage, HuginnNetError>;
}

impl IpPacketProcessor for Ipv4Packet<'_> {
    fn is_tcp(&self) -> bool {
        self.get_next_level_protocol() == IpNextHeaderProtocols::Tcp
    }

    fn is_later_fragment(&self) -> bool {
        self.get_fragment_offset() > 0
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
        http_flows: &mut HttpFlows,
        http_processors: &HttpProcessors,
    ) -> Result<ObservableHttpPackage, HuginnNetError> {
        if let Some(packet) = Ipv4Packet::new(data) {
            huginn_net_http::http_process::process_http_ipv4(&packet, http_flows, http_processors)
                .map_err(|e| match e {
                    HuginnNetHttpError::Parse(msg) => HuginnNetError::Parse(msg),
                    HuginnNetHttpError::UnsupportedProtocol(msg) => {
                        HuginnNetError::UnsupportedProtocol(msg)
                    }
                    e @ (HuginnNetHttpError::InvalidConfig(_)
                    | HuginnNetHttpError::Io(_)
                    | HuginnNetHttpError::NoRequestHeaders) => HuginnNetError::Parse(e.to_string()),
                    HuginnNetHttpError::NoSettingsFrame => {
                        HuginnNetError::Parse("No SETTINGS frame found".to_string())
                    }
                    HuginnNetHttpError::MalformedPseudoHeaders(msg)
                    | HuginnNetHttpError::MalformedFrame(msg) => HuginnNetError::Parse(msg),
                })
        } else {
            Err(HuginnNetError::UnexpectedPackage("Invalid IPv4 packet data".to_string()))
        }
    }

    fn process_tcp_with_data(
        data: &[u8],
        received: SystemTime,
        connection_tracker: &mut ConnectionTracker,
    ) -> Result<ObservableTCPPackage, HuginnNetError> {
        if let Some(packet) = Ipv4Packet::new(data) {
            huginn_net_tcp::tcp_process::process_tcp_ipv4(&packet, received, connection_tracker)
                .map_err(|e| match e {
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
                })
        } else {
            Err(HuginnNetError::UnexpectedPackage("Invalid IPv4 packet data".to_string()))
        }
    }

    fn process_tls_with_data(
        data: &[u8],
        tls_flows: &mut TlsFlows,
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

    /// Never: in IPv6 the next header of a fragment is the fragment header, not TCP.
    fn is_later_fragment(&self) -> bool {
        false
    }

    fn get_protocol_error(&self) -> String {
        format!("IPv6 packet with non-TCP payload: {}", self.get_next_header())
    }

    fn get_addresses(&self) -> (IpAddr, IpAddr) {
        (IpAddr::V6(self.get_source()), IpAddr::V6(self.get_destination()))
    }

    fn process_http_with_data(
        data: &[u8],
        http_flows: &mut HttpFlows,
        http_processors: &HttpProcessors,
    ) -> Result<ObservableHttpPackage, HuginnNetError> {
        if let Some(packet) = Ipv6Packet::new(data) {
            huginn_net_http::http_process::process_http_ipv6(&packet, http_flows, http_processors)
                .map_err(|e| match e {
                    HuginnNetHttpError::Parse(msg) => HuginnNetError::Parse(msg),
                    HuginnNetHttpError::UnsupportedProtocol(msg) => {
                        HuginnNetError::UnsupportedProtocol(msg)
                    }
                    e @ (HuginnNetHttpError::InvalidConfig(_)
                    | HuginnNetHttpError::Io(_)
                    | HuginnNetHttpError::NoRequestHeaders) => HuginnNetError::Parse(e.to_string()),
                    HuginnNetHttpError::NoSettingsFrame => {
                        HuginnNetError::Parse("No SETTINGS frame found".to_string())
                    }
                    HuginnNetHttpError::MalformedPseudoHeaders(msg)
                    | HuginnNetHttpError::MalformedFrame(msg) => HuginnNetError::Parse(msg),
                })
        } else {
            Err(HuginnNetError::UnexpectedPackage("Invalid IPv6 packet data".to_string()))
        }
    }

    fn process_tcp_with_data(
        data: &[u8],
        received: SystemTime,
        connection_tracker: &mut ConnectionTracker,
    ) -> Result<ObservableTCPPackage, HuginnNetError> {
        if let Some(packet) = Ipv6Packet::new(data) {
            huginn_net_tcp::tcp_process::process_tcp_ipv6(&packet, received, connection_tracker)
                .map_err(|e| match e {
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
                })
        } else {
            Err(HuginnNetError::UnexpectedPackage("Invalid IPv6 packet data".to_string()))
        }
    }

    fn process_tls_with_data(
        data: &[u8],
        tls_flows: &mut TlsFlows,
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

fn tls_package(output: Option<huginn_net_tls::TlsClientOutput>) -> ObservableTlsPackage {
    ObservableTlsPackage { tls_client: output.map(|output| output.sig) }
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
    if !packet.is_tcp() {
        return Err((
            Stage::NotTcp,
            HuginnNetError::UnsupportedProtocol(packet.get_protocol_error()),
        ));
    }
    if packet.is_later_fragment() {
        return Err((
            Stage::Packet,
            HuginnNetError::UnexpectedPackage("IP fragment without a TCP header".to_string()),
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

    // Each protocol on its own: one that fails must not lose the results of the others, nor keep
    // them from seeing a FIN or RST.
    let mut errors = ProtocolErrors::default();

    let http_package = if config.http_enabled {
        P::process_http_with_data(packet_data, http_flows, http_processors).unwrap_or_else(|e| {
            errors.http = Some(e);
            ObservableHttpPackage::empty()
        })
    } else {
        ObservableHttpPackage::empty()
    };

    let tcp_package = if config.tcp_enabled {
        P::process_tcp_with_data(packet_data, received, connection_tracker).unwrap_or_else(|e| {
            errors.tcp = Some(e);
            ObservableTCPPackage::empty()
        })
    } else {
        ObservableTCPPackage::empty()
    };

    let tls_package = if config.tls_enabled {
        P::process_tls_with_data(packet_data, tls_flows).unwrap_or_else(|e| {
            errors.tls = Some(e);
            ObservableTlsPackage { tls_client: None }
        })
    } else {
        ObservableTlsPackage { tls_client: None }
    };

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
        client_mtu: tcp_package.client_mtu,
        #[cfg(feature = "tcp-mtu")]
        server_mtu: tcp_package.server_mtu,
        #[cfg(feature = "tcp-uptime")]
        client_uptime: tcp_package.client_uptime,
        #[cfg(feature = "tcp-uptime")]
        server_uptime: tcp_package.server_uptime,
        #[cfg(feature = "http-p0f-request")]
        http_request: http_package.http_request,
        #[cfg(feature = "http-p0f-response")]
        http_response: http_package.http_response,
        tls_client: tls_package.tls_client,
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
