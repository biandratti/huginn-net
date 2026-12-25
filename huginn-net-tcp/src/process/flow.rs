use crate::error::HuginnNetTcpError;
#[cfg(feature = "mtu")]
use crate::mtu;
#[cfg(feature = "mtu")]
use crate::mtu::ObservableMtu;
#[cfg(feature = "uptime")]
use crate::output::HostRole;
use crate::process::ConnectionTracker;
#[cfg(any(feature = "syn-ack", feature = "mtu"))]
use crate::process::flow_state::{FlowKey, SynAckDisposition};
use crate::tcp;
#[cfg(any(feature = "syn", feature = "syn-ack"))]
use crate::tcp::observable::{ObservableTcp, TcpObservation};
use crate::tcp::{IpOptions, IpVersion, Quirk, QuirkSet, Ttl, parse_options_raw};
#[cfg(any(feature = "syn", feature = "syn-ack"))]
use crate::tcp::{ParsedTcpOptions, PayloadSize};
#[cfg(feature = "uptime")]
use crate::uptime::{Connection, ObservableUptime, TcpTimestamp};
use pnet::packet::ip::IpNextHeaderProtocols;
use pnet::packet::{
    Packet,
    ipv4::{Ipv4Flags, Ipv4Packet},
    ipv6::Ipv6Packet,
    tcp::{TcpFlags, TcpPacket},
};
use std::net::IpAddr;
use std::time::SystemTime;

#[cfg(any(feature = "syn-ack", feature = "mtu", feature = "uptime"))]
const SYN_ACK: u8 = TcpFlags::SYN | TcpFlags::ACK;

/// Congestion encountered
const IP_TOS_CE: u8 = 0x01;
/// ECN supported
const IP_TOS_ECT: u8 = 0x02;
/// Must be zero
const IP4_MBZ: u8 = 0b0100;

// Internal representation of a TCP package
pub struct ObservableTCPPackage {
    #[cfg(feature = "syn")]
    pub tcp_request: Option<ObservableTcp>,
    #[cfg(feature = "syn-ack")]
    pub tcp_response: Option<ObservableTcp>,
    #[cfg(feature = "mtu")]
    pub client_mtu: Option<ObservableMtu>,
    #[cfg(feature = "mtu")]
    pub server_mtu: Option<ObservableMtu>,
    #[cfg(feature = "uptime")]
    pub client_uptime: Option<ObservableUptime>,
    #[cfg(feature = "uptime")]
    pub server_uptime: Option<ObservableUptime>,
}

impl ObservableTCPPackage {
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
    /// IP options length.
    pub olen: u8,
    /// IP header length in bytes.
    pub header_bytes: u16,
    /// Source address.
    pub source: IpAddr,
    /// Destination address.
    pub destination: IpAddr,
}

pub fn from_client(tcp_flags: u8) -> bool {
    use TcpFlags::{ACK, SYN};
    tcp_flags & SYN != 0 && tcp_flags & ACK == 0
}

pub fn from_server(tcp_flags: u8) -> bool {
    use TcpFlags::{ACK, SYN};
    tcp_flags & SYN != 0 && tcp_flags & ACK != 0
}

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

#[inline]
pub fn process_tcp_ipv4(
    packet: &Ipv4Packet<'_>,
    received: SystemTime,
    connection_tracker: &mut ConnectionTracker,
) -> Result<ObservableTCPPackage, HuginnNetTcpError> {
    if packet.get_next_level_protocol() != IpNextHeaderProtocols::Tcp {
        return Err(HuginnNetTcpError::UnsupportedProtocol("IPv4".to_string()));
    }

    if packet.get_fragment_offset() > 0
        || (packet.get_flags() & Ipv4Flags::MoreFragments) == Ipv4Flags::MoreFragments
    {
        return Err(HuginnNetTcpError::UnexpectedPackage("IPv4".to_string()));
    }

    let version = IpVersion::V4;
    let ttl_observed: u8 = packet.get_ttl();
    let ttl: Ttl = tcp::ttl::calculate_ttl(ttl_observed);
    let tos: u8 = packet.get_dscp();
    let olen: u8 = IpOptions::calculate_ipv4_length(packet);
    let mut quirks = QuirkSet::EMPTY;

    if (packet.get_ecn() & (IP_TOS_CE | IP_TOS_ECT)) != 0 {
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
        version,
        ittl: ttl,
        tos,
        olen,
        // IHL counts 32-bit words.
        header_bytes: u16::from(packet.get_header_length()).saturating_mul(4),
        source: IpAddr::V4(packet.get_source()),
        destination: IpAddr::V4(packet.get_destination()),
    };

    TcpPacket::new(packet.payload())
        .ok_or_else(|| HuginnNetTcpError::UnexpectedPackage("TCP packet too short".to_string()))
        .and_then(|tcp_packet| visit_tcp(connection_tracker, &tcp_packet, ip, quirks, received))
}

#[inline]
pub fn process_tcp_ipv6(
    packet: &Ipv6Packet<'_>,
    received: SystemTime,
    connection_tracker: &mut ConnectionTracker,
) -> Result<ObservableTCPPackage, HuginnNetTcpError> {
    if packet.get_next_header() != IpNextHeaderProtocols::Tcp {
        return Err(HuginnNetTcpError::UnsupportedProtocol("IPv6".to_string()));
    }
    let version = IpVersion::V6;
    let ttl_observed: u8 = packet.get_hop_limit();
    let ttl: Ttl = tcp::ttl::calculate_ttl(ttl_observed);
    let tos: u8 = packet.get_traffic_class() >> 2;
    let mut quirks = QuirkSet::EMPTY;

    if packet.get_flow_label() != 0 {
        quirks.insert(Quirk::FlowID);
    }
    if (packet.get_traffic_class() & (IP_TOS_CE | IP_TOS_ECT)) != 0 {
        quirks.insert(Quirk::Ecn);
    }

    // The IPv6 header is always 40 bytes.
    let ip = IpHeader {
        version,
        ittl: ttl,
        tos,
        // Length of the IPv6 extension headers: always 0, packets with any are rejected above.
        olen: 0,
        header_bytes: 40,
        source: IpAddr::V6(packet.get_source()),
        destination: IpAddr::V6(packet.get_destination()),
    };

    TcpPacket::new(packet.payload())
        .ok_or_else(|| HuginnNetTcpError::UnexpectedPackage("TCP packet too short".to_string()))
        .and_then(|tcp_packet| visit_tcp(connection_tracker, &tcp_packet, ip, quirks, received))
}

/// Builds the observation shared by SYN and SYN+ACK fingerprint paths.
#[cfg(any(feature = "syn", feature = "syn-ack"))]
fn tcp_observation(
    ip: IpHeader,
    tcp: &TcpPacket<'_>,
    options: ParsedTcpOptions,
    quirks: QuirkSet,
    peer_mss: Option<u16>,
) -> TcpObservation {
    let tot_hdr = ip
        .header_bytes
        .saturating_add(u16::from(tcp.get_data_offset()).saturating_mul(4));

    TcpObservation {
        version: ip.version,
        ittl: ip.ittl,
        olen: ip.olen,
        mss: options.mss,
        wsize: tcp.get_window(),
        tot_hdr,
        wscale: options.wscale,
        olayout: options.olayout,
        quirks,
        pclass: if tcp.payload().is_empty() {
            PayloadSize::Zero
        } else {
            PayloadSize::NonZero
        },
        peer_mss,
        tos: ip.tos,
    }
}

/// Reads one TCP segment: its fingerprint, MTU and uptime, as the features allow.
fn visit_tcp(
    connection_tracker: &mut ConnectionTracker,
    tcp: &TcpPacket<'_>,
    ip: IpHeader,
    mut quirks: QuirkSet,
    received: SystemTime,
) -> Result<ObservableTCPPackage, HuginnNetTcpError> {
    use TcpFlags::{ACK, CWR, ECE, FIN, PSH, RST, SYN, URG};
    // `syn` alone keeps no per-connection state.
    #[cfg(not(any(feature = "uptime", feature = "syn-ack", feature = "mtu")))]
    let _ = connection_tracker;
    #[cfg(not(any(
        feature = "syn",
        feature = "syn-ack",
        feature = "mtu",
        feature = "uptime"
    )))]
    let _ = ip;

    let flags: u8 = tcp.get_flags();

    let tcp_type: u8 = flags & (SYN | ACK | FIN | RST);
    if !is_valid(flags, tcp_type) {
        return Err(HuginnNetTcpError::InvalidTcpFlags(flags));
    }

    #[cfg(not(all(
        feature = "syn",
        feature = "syn-ack",
        feature = "mtu",
        feature = "uptime"
    )))]
    {
        // `syn-ack` alone still needs to see the SYN: the peer MSS lives there.
        // It does not emit a client OS match when `syn` is off, only flow state.
        let needs_request_side = cfg!(feature = "syn")
            || cfg!(feature = "mtu")
            || cfg!(feature = "uptime")
            || cfg!(feature = "syn-ack");
        let needs_response_side =
            cfg!(feature = "syn-ack") || cfg!(feature = "mtu") || cfg!(feature = "uptime");
        let from_client = from_client(flags);
        if (from_client && !needs_request_side) || (!from_client && !needs_response_side) {
            return Ok(ObservableTCPPackage::empty());
        }
    }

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
    } else if tcp.get_acknowledgement() != 0 && flags & RST == 0 {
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

    let options = parse_options_raw(tcp.get_options_raw());
    quirks |= if tcp_type == SYN {
        options.quirks
    } else {
        // Every later segment echoes a timestamp: it is only odd in a SYN.
        let echoed = QuirkSet::EMPTY.with(Quirk::PeerTimestampNonZero);
        options.quirks.difference(echoed)
    };

    #[cfg(feature = "uptime")]
    let (client_uptime, server_uptime) = match options.timestamp {
        Some(ts_val) => {
            let timestamps = &mut connection_tracker.timestamps;
            let timestamp = TcpTimestamp { ts_val, received };
            let sender = Connection {
                src_ip: ip.source,
                src_port: tcp.get_source(),
                dst_ip: ip.destination,
                dst_port: tcp.get_destination(),
            };
            let uptime = match tcp_type {
                SYN => {
                    timestamps.syn(sender, timestamp);
                    None
                }
                SYN_ACK => {
                    timestamps.syn_ack(sender, timestamp);
                    None
                }
                _ => timestamps.uptime(&sender, timestamp),
            };
            match uptime {
                Some((HostRole::Client, uptime)) => (Some(uptime), None),
                Some((HostRole::Server, uptime)) => (None, Some(uptime)),
                None => (None, None),
            }
        }
        None => (None, None),
    };
    #[cfg(not(feature = "uptime"))]
    let _ = received;

    // The SYN is recorded even if nothing of the client is reported: a new one starts the
    // connection over, and its MSS is for the SYN+ACK.
    #[cfg(any(feature = "syn-ack", feature = "mtu"))]
    let syn_ack = match tcp_type {
        SYN => {
            let key = FlowKey::from_syn(
                ip.source,
                tcp.get_source(),
                ip.destination,
                tcp.get_destination(),
            );
            connection_tracker.flows.note_syn(key, options.mss);
            None
        }
        SYN_ACK => {
            let key = FlowKey::from_syn_ack(
                ip.source,
                tcp.get_source(),
                ip.destination,
                tcp.get_destination(),
            );
            Some(connection_tracker.flows.begin_syn_ack(key))
        }
        _ => None,
    };

    // Each side announces its MSS once, in the handshake.
    #[cfg(feature = "mtu")]
    let (client_mtu, server_mtu) = {
        let mtu = options
            .mss
            .and_then(|mss| mtu::mtu_from_mss(ip.version, mss));
        match (tcp_type, &syn_ack) {
            (SYN, _) => (mtu, None),
            (_, Some(SynAckDisposition::First { .. })) => (None, mtu),
            _ => (None, None),
        }
    };

    // (request, response): a SYN fills the first, a SYN+ACK the second.
    #[cfg(any(feature = "syn", feature = "syn-ack"))]
    let fingerprint: (Option<ObservableTcp>, Option<ObservableTcp>) =
        if !is_fingerprintable(tcp_type) {
            (None, None)
        } else if tcp_type == SYN {
            #[cfg(feature = "syn")]
            {
                let matching = tcp_observation(ip, tcp, options, quirks, None);
                (Some(ObservableTcp { matching }), None)
            }
            // `syn-ack` only: the SYN was recorded above for peer MSS; nothing to emit.
            #[cfg(not(feature = "syn"))]
            {
                (None, None)
            }
        } else {
            #[cfg(feature = "syn-ack")]
            {
                match syn_ack {
                    Some(SynAckDisposition::First { peer_mss }) => {
                        let matching = tcp_observation(ip, tcp, options, quirks, peer_mss);
                        (None, Some(ObservableTcp { matching }))
                    }
                    Some(SynAckDisposition::Duplicate) | None => (None, None),
                }
            }
            #[cfg(not(feature = "syn-ack"))]
            {
                (None, None)
            }
        };

    Ok(ObservableTCPPackage {
        #[cfg(feature = "syn")]
        tcp_request: fingerprint.0,
        #[cfg(feature = "syn-ack")]
        tcp_response: fingerprint.1,
        #[cfg(feature = "mtu")]
        client_mtu,
        #[cfg(feature = "mtu")]
        server_mtu,
        #[cfg(feature = "uptime")]
        client_uptime,
        #[cfg(feature = "uptime")]
        server_uptime,
    })
}
