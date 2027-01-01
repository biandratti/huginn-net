use crate::error::HuginnNetTcpError;
#[cfg(feature = "mtu")]
use crate::mtu;
#[cfg(feature = "mtu")]
use crate::mtu::ObservableMtu;
#[cfg(feature = "uptime")]
use crate::output::HostRole;
use crate::parser::packet::IpPayload;
use crate::process::ConnectionTracker;
use crate::process::flow_state::{Event, Segment};
use crate::tcp;
#[cfg(any(feature = "syn", feature = "syn-ack"))]
use crate::tcp::observable::{ObservableTcp, P0fTcp};
use crate::tcp::{IpOptions, IpVersion, Quirk, QuirkSet, Ttl};
#[cfg(any(feature = "syn", feature = "syn-ack"))]
use crate::tcp::{PayloadSize, TcpOptions};
#[cfg(feature = "uptime")]
use crate::uptime::ObservableUptime;
use pnet::packet::{
    ipv4::{Ipv4Flags, Ipv4Packet},
    ipv6::Ipv6Packet,
    tcp::{TcpFlags, TcpPacket},
};
use std::net::IpAddr;
use std::time::SystemTime;

/// The two ECN bits (RFC 3168, section 5).
const ECN: u8 = 0b11;
/// The reserved flag, which must be zero (RFC 791, section 3.1). `Ipv4Flags` does not have it.
const IP4_MBZ: u8 = 0b100;

/// What one packet shows of the host that sent it.
pub struct ObservableTCPPackage {
    /// The fingerprint of the client, from its SYN.
    #[cfg(feature = "syn")]
    pub tcp_request: Option<ObservableTcp>,
    /// The fingerprint of the server, from its SYN+ACK.
    #[cfg(feature = "syn-ack")]
    pub tcp_response: Option<ObservableTcp>,
    /// The MTU of the client, from its SYN.
    #[cfg(feature = "mtu")]
    pub client_mtu: Option<ObservableMtu>,
    /// The MTU of the server, from its SYN+ACK.
    #[cfg(feature = "mtu")]
    pub server_mtu: Option<ObservableMtu>,
    /// The uptime of the client.
    #[cfg(feature = "uptime")]
    pub client_uptime: Option<ObservableUptime>,
    /// The uptime of the server.
    #[cfg(feature = "uptime")]
    pub server_uptime: Option<ObservableUptime>,
}

impl ObservableTCPPackage {
    /// Nothing.
    #[inline]
    pub fn empty() -> Self {
        Self {
            #[cfg(feature = "syn")]
            tcp_request: None,
            #[cfg(feature = "syn-ack")]
            tcp_response: None,
            #[cfg(feature = "mtu")]
            client_mtu: None,
            #[cfg(feature = "mtu")]
            server_mtu: None,
            #[cfg(feature = "uptime")]
            client_uptime: None,
            #[cfg(feature = "uptime")]
            server_uptime: None,
        }
    }
}

/// What the IP header carries for TCP fingerprinting.
pub struct IpHeader {
    /// IP version.
    pub version: IpVersion,
    /// Initial TTL guessed from the observed TTL.
    pub ittl: Ttl,
    /// Type of service (IPv4 DSCP, IPv6 traffic class).
    pub tos: u8,
    /// Length of the IPv4 options or the IPv6 extension headers.
    pub olen: u8,
    /// IP header length in bytes, with `olen`.
    pub header_bytes: u16,
    /// Length of what follows the IP header in bytes, even if the capture cut it.
    pub payload_bytes: usize,
    /// Source address.
    pub source: IpAddr,
    /// Destination address.
    pub destination: IpAddr,
}

/// Whether it is a SYN without ACK, which opens a connection.
pub fn from_client(tcp_flags: u8) -> bool {
    use TcpFlags::{ACK, SYN};
    tcp_flags & SYN != 0 && tcp_flags & ACK == 0
}

/// Whether it is a SYN+ACK, which answers a SYN.
pub fn from_server(tcp_flags: u8) -> bool {
    use TcpFlags::{ACK, SYN};
    tcp_flags & SYN != 0 && tcp_flags & ACK != 0
}

/// Whether these flags can be in one packet. `tcp_type` is `tcp_flags` with only SYN, ACK, FIN and
/// RST.
///
/// A packet needs one of those four, and SYN, FIN and RST exclude each other.
pub fn is_valid(tcp_flags: u8, tcp_type: u8) -> bool {
    use TcpFlags::{FIN, RST, SYN};

    !(((tcp_flags & SYN) == SYN && (tcp_flags & (FIN | RST)) != 0)
        || (tcp_flags & (FIN | RST)) == (FIN | RST)
        || tcp_type == 0)
}

/// SYN and SYN+ACK only.
pub fn is_fingerprintable(tcp_type: u8) -> bool {
    use TcpFlags::{ACK, SYN};

    tcp_type == SYN || tcp_type == (SYN | ACK)
}

/// Reads one IPv4 packet: its fingerprint, MTU and uptime, as the features allow.
///
/// # Errors
/// If it is not TCP, is a fragment, or its TCP header or flags are not valid.
#[inline]
pub fn process_tcp_ipv4(
    packet: &Ipv4Packet<'_>,
    received: SystemTime,
    connection_tracker: &mut ConnectionTracker,
) -> Result<ObservableTCPPackage, HuginnNetTcpError> {
    process_segment(TcpSegment::ipv4(packet)?, received, connection_tracker)
}

/// Reads one IPv6 packet: its fingerprint, MTU and uptime, as the features allow.
///
/// # Errors
/// If it is not TCP, is a fragment, or its TCP header or flags are not valid.
#[inline]
pub fn process_tcp_ipv6(
    packet: &Ipv6Packet<'_>,
    received: SystemTime,
    connection_tracker: &mut ConnectionTracker,
) -> Result<ObservableTCPPackage, HuginnNetTcpError> {
    process_segment(TcpSegment::ipv6(packet)?, received, connection_tracker)
}

/// A TCP packet, with what its IP header tells.
pub(super) struct TcpSegment<'a> {
    tcp: TcpPacket<'a>,
    ip: IpHeader,
    /// The ones of the IP header.
    quirks: QuirkSet,
}

impl<'a> TcpSegment<'a> {
    /// # Errors
    /// If it is not TCP, is a fragment, or has no whole TCP header.
    #[inline]
    pub(super) fn ipv4(packet: &'a Ipv4Packet<'_>) -> Result<Self, HuginnNetTcpError> {
        let payload = IpPayload::from(packet);
        let tcp = tcp_packet("IPv4", &payload)?;

        let mut quirks = QuirkSet::EMPTY;
        if packet.get_ecn() != 0 {
            quirks.insert(Quirk::Ecn);
        }
        if (packet.get_flags() & IP4_MBZ) != 0 {
            quirks.insert(Quirk::MustBeZero);
        }
        if (packet.get_flags() & Ipv4Flags::DontFragment) != 0 {
            quirks.insert(Quirk::Df);
            if packet.get_identification() != 0 {
                quirks.insert(Quirk::NonZeroID);
            }
        } else if packet.get_identification() == 0 {
            quirks.insert(Quirk::ZeroID);
        }

        let ip = IpHeader {
            version: IpVersion::V4,
            ittl: tcp::ttl::calculate_ttl(packet.get_ttl()),
            tos: packet.get_dscp(),
            olen: IpOptions::calculate_ipv4_length(packet),
            // IHL counts 32-bit words.
            header_bytes: u16::from(packet.get_header_length()).saturating_mul(4),
            payload_bytes: payload.length,
            source: IpAddr::V4(packet.get_source()),
            destination: IpAddr::V4(packet.get_destination()),
        };
        Ok(Self { tcp, ip, quirks })
    }

    /// # Errors
    /// If it is not TCP, is a fragment, has no whole TCP header, or its extension headers are
    /// longer than `olen` can count.
    #[inline]
    pub(super) fn ipv6(packet: &'a Ipv6Packet<'_>) -> Result<Self, HuginnNetTcpError> {
        let payload = IpPayload::from(packet);
        let tcp = tcp_packet("IPv6", &payload)?;
        let olen = u8::try_from(payload.extensions)
            .map_err(|_| HuginnNetTcpError::Parse("IPv6 extension headers too long".to_string()))?;

        let mut quirks = QuirkSet::EMPTY;
        if packet.get_flow_label() != 0 {
            quirks.insert(Quirk::FlowID);
        }
        if (packet.get_traffic_class() & ECN) != 0 {
            quirks.insert(Quirk::Ecn);
        }

        let ip = IpHeader {
            version: IpVersion::V6,
            ittl: tcp::ttl::calculate_ttl(packet.get_hop_limit()),
            tos: packet.get_traffic_class() >> 2,
            olen,
            // The IPv6 header is always 40 bytes.
            header_bytes: u16::from(olen).saturating_add(40),
            payload_bytes: payload.length,
            source: IpAddr::V6(packet.get_source()),
            destination: IpAddr::V6(packet.get_destination()),
        };
        Ok(Self { tcp, ip, quirks })
    }

    pub(super) fn source(&self) -> (IpAddr, u16) {
        (self.ip.source, self.tcp.get_source())
    }

    pub(super) fn destination(&self) -> (IpAddr, u16) {
        (self.ip.destination, self.tcp.get_destination())
    }
}

/// The TCP packet of an IP packet. All of it is needed: a fragment is an error.
fn tcp_packet<'a>(ip: &str, payload: &IpPayload<'a>) -> Result<TcpPacket<'a>, HuginnNetTcpError> {
    if !payload.is_tcp() {
        return Err(HuginnNetTcpError::UnsupportedProtocol(ip.to_string()));
    }
    if payload.is_fragment {
        return Err(HuginnNetTcpError::Parse(format!("{ip} fragment")));
    }
    payload.tcp().ok_or_else(|| {
        HuginnNetTcpError::Parse("TCP header cut off or with a wrong length".to_string())
    })
}

/// Builds the observation shared by SYN and SYN+ACK fingerprint paths.
#[cfg(any(feature = "syn", feature = "syn-ack"))]
fn tcp_observation(
    ip: IpHeader,
    tcp: &TcpPacket<'_>,
    options: TcpOptions,
    quirks: QuirkSet,
    peer_mss: Option<u16>,
    payload_len: u32,
) -> ObservableTcp {
    let tot_hdr = ip
        .header_bytes
        .saturating_add(u16::from(tcp.get_data_offset()).saturating_mul(4));

    let p0f = P0fTcp {
        version: ip.version,
        ittl: ip.ittl,
        olen: ip.olen,
        mss: options.mss,
        wsize: tcp.get_window(),
        tot_hdr,
        wscale: options.wscale,
        timestamp: options.timestamp,
        olayout: options.olayout,
        quirks,
        pclass: if payload_len == 0 {
            PayloadSize::Zero
        } else {
            PayloadSize::NonZero
        },
        peer_mss,
        tos: ip.tos,
    };
    ObservableTcp { p0f, malformed: options.malformed }
}

/// The quirks of the TCP header and its options, in a SYN or SYN+ACK.
#[cfg(any(feature = "syn", feature = "syn-ack"))]
fn tcp_quirks(tcp: &TcpPacket<'_>, tcp_type: u8, options: &TcpOptions) -> QuirkSet {
    use TcpFlags::{ACK, CWR, ECE, PSH, SYN, URG};

    let flags: u8 = tcp.get_flags();
    let mut quirks = QuirkSet::EMPTY;
    if (flags & (ECE | CWR)) != 0 {
        quirks.insert(Quirk::Ecn);
    }
    if tcp.get_sequence() == 0 {
        quirks.insert(Quirk::SeqNumZero);
    }
    if flags & ACK == ACK {
        if tcp.get_acknowledgement() == 0 {
            quirks.insert(Quirk::AckNumZero);
        }
    } else if tcp.get_acknowledgement() != 0 {
        quirks.insert(Quirk::AckNumNonZero);
    }
    if flags & URG == URG {
        quirks.insert(Quirk::Urg);
    } else if tcp.get_urgent_ptr() != 0 {
        quirks.insert(Quirk::NonZeroURG);
    }
    if flags & PSH == PSH {
        quirks.insert(Quirk::Push);
    }
    quirks
        | if tcp_type == SYN {
            options.quirks
        } else {
            // A SYN+ACK echoes a timestamp: it is only odd in a SYN.
            let echoed = QuirkSet::EMPTY.with(Quirk::PeerTimestampNonZero);
            options.quirks.difference(echoed)
        }
}

/// Reads one TCP segment: its fingerprint, MTU and uptime, as the features allow.
pub(super) fn process_segment(
    segment: TcpSegment<'_>,
    received: SystemTime,
    connection_tracker: &mut ConnectionTracker,
) -> Result<ObservableTCPPackage, HuginnNetTcpError> {
    use TcpFlags::{ACK, FIN, RST, SYN};

    let (sender, receiver) = (segment.source(), segment.destination());
    let TcpSegment { tcp, ip, quirks } = segment;
    let flags: u8 = tcp.get_flags();
    let tcp_type: u8 = flags & (SYN | ACK | FIN | RST);
    if !is_valid(flags, tcp_type) {
        return Err(HuginnNetTcpError::InvalidTcpFlags(flags));
    }

    let tcp_header = usize::from(tcp.get_data_offset()).saturating_mul(4);
    let payload_len = ip
        .payload_bytes
        .checked_sub(tcp_header)
        .and_then(|len| u32::try_from(len).ok())
        .ok_or_else(|| HuginnNetTcpError::Parse("wrong TCP segment length".to_string()))?;
    let event = connection_tracker.flows.follow(&Segment {
        sender,
        receiver,
        tcp_type,
        sequence: tcp.get_sequence(),
        payload_len,
        raw_options: tcp.get_options_raw(),
        received,
    });

    #[cfg(not(any(feature = "syn", feature = "syn-ack")))]
    let _ = quirks;

    #[cfg(any(
        feature = "syn",
        feature = "syn-ack",
        feature = "mtu",
        feature = "uptime"
    ))]
    let mut package = ObservableTCPPackage::empty();
    #[cfg(not(any(
        feature = "syn",
        feature = "syn-ack",
        feature = "mtu",
        feature = "uptime"
    )))]
    let package = ObservableTCPPackage::empty();

    match event {
        Event::Syn(options) => {
            #[cfg(feature = "mtu")]
            {
                package.client_mtu = options
                    .mss
                    .and_then(|mss| mtu::mtu_from_mss(ip.version, mss));
            }
            #[cfg(feature = "syn")]
            {
                let quirks = quirks | tcp_quirks(&tcp, tcp_type, &options);
                package.tcp_request =
                    Some(tcp_observation(ip, &tcp, options, quirks, None, payload_len));
            }
            #[cfg(not(any(feature = "syn", feature = "mtu")))]
            let _ = options;
        }
        Event::SynAck { options, peer_mss } => {
            #[cfg(feature = "mtu")]
            {
                package.server_mtu = options
                    .mss
                    .and_then(|mss| mtu::mtu_from_mss(ip.version, mss));
            }
            #[cfg(feature = "syn-ack")]
            {
                let quirks = quirks | tcp_quirks(&tcp, tcp_type, &options);
                package.tcp_response =
                    Some(tcp_observation(ip, &tcp, options, quirks, peer_mss, payload_len));
            }
            #[cfg(not(feature = "syn-ack"))]
            let _ = (options, peer_mss);
        }
        #[cfg(feature = "uptime")]
        Event::Uptime(HostRole::Client, uptime) => package.client_uptime = Some(uptime),
        #[cfg(feature = "uptime")]
        Event::Uptime(HostRole::Server, uptime) => package.server_uptime = Some(uptime),
        Event::Nothing => {}
    }
    Ok(package)
}
