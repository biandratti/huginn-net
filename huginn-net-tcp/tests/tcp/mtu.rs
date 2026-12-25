use huginn_net_tcp::mtu::mtu_from_mss;
use huginn_net_tcp::output::{HostRole, MTUOutput};
use huginn_net_tcp::shared::link::{Frame, LinkType};
use huginn_net_tcp::shared::pool::{Outcome, Processor};
use huginn_net_tcp::tcp::IpVersion;
use huginn_net_tcp::{TcpAnalysisResult, TcpPacketProcessor};

fn mtu(version: IpVersion, mss: u16) -> Option<u16> {
    mtu_from_mss(version, mss).map(|mtu| mtu.value)
}

#[test]
fn test_mtu_is_the_mss_and_the_headers_without_options() {
    assert_eq!(mtu(IpVersion::V4, 1460), Some(1500));
    assert_eq!(mtu(IpVersion::V6, 1440), Some(1500));
    // PPPoE
    assert_eq!(mtu(IpVersion::V4, 1452), Some(1492));
}

/// No made up value: neither 40 for an MSS of 0, nor 65535 for one that does not fit.
#[test]
fn test_no_mtu_from_an_mss_that_makes_no_sense() {
    for version in [IpVersion::V4, IpVersion::V6] {
        assert_eq!(mtu(version, 0), None);
        assert_eq!(mtu(version, u16::MAX), None);
    }
    assert_eq!(mtu(IpVersion::V4, 65_495), Some(65_535));
    assert_eq!(mtu(IpVersion::V4, 65_496), None);
}

/// IPv4 or IPv6 packet with these flags and options, from the client or, if it has an ACK, from the
/// server.
fn packet(version: IpVersion, flags: u8, options: &[u8]) -> Frame {
    let (from, to) = if flags & 0x10 == 0 { (1, 80) } else { (80, 1) };
    let words = u8::try_from(options.len() / 4).unwrap_or_else(|e| panic!("too long: {e}"));
    let mut tcp = vec![0u8; 20];
    tcp[1] = from;
    tcp[3] = to;
    tcp[12] = words.saturating_add(5) << 4; // data offset
    tcp[13] = flags;
    tcp.extend_from_slice(options);

    let mut packet = if version == IpVersion::V6 {
        let mut ip = vec![0u8; 40];
        ip[0] = 0x60;
        ip[5] = tcp.len() as u8; // payload length
        ip[6] = 6; // TCP
        ip
    } else {
        // With 4 bytes of IP options, that do not count for the MTU either.
        let mut ip = vec![0u8; 24];
        ip[0] = 0x46;
        ip[3] = tcp.len().saturating_add(24) as u8; // total length
        ip[9] = 6; // TCP
        ip
    };
    packet.extend_from_slice(&tcp);
    Frame::new(LinkType::RawIp, packet)
}

/// The MTU of a result, checking that it is in the field of its side only.
fn mtu_of(result: TcpAnalysisResult) -> Option<MTUOutput> {
    match (result.client_mtu, result.server_mtu) {
        (Some(mtu), None) => {
            assert_eq!(mtu.role, HostRole::Client);
            assert_eq!((mtu.source.port, mtu.destination.port), (CLIENT, SERVER));
            assert!(mtu.to_string().starts_with("[TCP MTU - Client] "), "{mtu}");
            Some(mtu)
        }
        (None, Some(mtu)) => {
            assert_eq!(mtu.role, HostRole::Server);
            assert_eq!((mtu.source.port, mtu.destination.port), (SERVER, CLIENT));
            assert!(mtu.to_string().starts_with("[TCP MTU - Server] "), "{mtu}");
            Some(mtu)
        }
        (None, None) => None,
        (Some(_), Some(_)) => panic!("one packet, two sides"),
    }
}

/// Host and MTU reported for each of the packets of one connection.
fn reported<const N: usize>(packets: [Frame; N]) -> [Option<(u16, u16)>; N] {
    let mut processor = TcpPacketProcessor::new(100, None, None);
    packets.map(|packet| match processor.process(&packet) {
        Ok(Outcome::Result(result)) => mtu_of(result).map(|mtu| (mtu.source.port, mtu.mtu)),
        Ok(_) => None,
        Err(e) => panic!("packet failed: {e}"),
    })
}

const SYN: u8 = 0x02;
const ACK: u8 = 0x10;
const SYN_ACK: u8 = 0x12;
const CLIENT: u16 = 1;
const SERVER: u16 = 80;
const MSS_1460: &[u8] = &[2, 4, 0x05, 0xb4];
const MSS_1360: &[u8] = &[2, 4, 0x05, 0x50];

/// The TCP options of each system take a different length, on the same Ethernet link.
#[test]
fn test_mtu_does_not_depend_on_the_options_of_the_syn() {
    let windows: &[u8] = &[2, 4, 0x05, 0xb4, 1, 3, 3, 8, 1, 1, 4, 2];
    let linux: &[u8] = &[2, 4, 0x05, 0xb4, 4, 2, 8, 10, 0, 0, 0, 9, 0, 0, 0, 0, 1, 3, 3, 7];
    let macos: &[u8] =
        &[2, 4, 0x05, 0xb4, 1, 3, 3, 6, 1, 1, 8, 10, 0, 0, 0, 9, 0, 0, 0, 0, 4, 2, 0, 0];
    for options in [MSS_1460, windows, linux, macos] {
        for (flags, host) in [(SYN, CLIENT), (SYN_ACK, SERVER)] {
            let v4 = packet(IpVersion::V4, flags, options);
            assert_eq!(reported([v4]), [Some((host, 1500))], "{options:?}");
            let v6 = packet(IpVersion::V6, flags, options);
            assert_eq!(reported([v6]), [Some((host, 1520))], "{options:?}");
        }
    }
    assert_eq!(reported([packet(IpVersion::V4, SYN, &[])]), [None], "no MSS");
}

/// Each side has its own MTU, and a SYN or SYN+ACK sent again tells nothing new.
#[test]
fn test_mtu_of_the_server_is_reported_once_per_connection() {
    let syn = || packet(IpVersion::V4, SYN, MSS_1460);
    let syn_ack = || packet(IpVersion::V4, SYN_ACK, MSS_1360);
    let ack = packet(IpVersion::V4, ACK, MSS_1460);
    let client = Some((CLIENT, 1500));
    let server = Some((SERVER, 1400));
    assert_eq!(
        reported([syn(), syn_ack(), syn_ack(), ack, syn(), syn_ack()]),
        [client, server, None, None, None, None]
    );
}
