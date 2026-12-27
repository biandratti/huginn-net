//! TLS ClientHello split across segments (e.g. post-quantum key shares), in and out of order.

use huginn_net::{AnalysisConfig, CapturedPacket, Database, HuginnNet, LinkType};
use pnet::packet::ip::IpNextHeaderProtocols;
use pnet::packet::ipv4::MutableIpv4Packet;
use pnet::packet::tcp::{MutableTcpPacket, TcpFlags};
use std::net::Ipv4Addr;
use std::time::SystemTime;

const CLIENT: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 1);
const SERVER: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 2);
const CLIENT_PORT: u16 = 50000;
const SERVER_PORT: u16 = 443;
const PSH_ACK: u8 = TcpFlags::PSH | TcpFlags::ACK;
const SNI: &str = "example.com";

#[derive(Clone, Copy)]
enum Dir {
    ToServer,
    ToClient,
}

/// IPv4 + TCP, no link layer.
fn packet(dir: Dir, seq: u32, flags: u8, payload: &[u8]) -> Vec<u8> {
    let (src, dst, sport, dport) = match dir {
        Dir::ToServer => (CLIENT, SERVER, CLIENT_PORT, SERVER_PORT),
        Dir::ToClient => (SERVER, CLIENT, SERVER_PORT, CLIENT_PORT),
    };
    let total = 40usize.saturating_add(payload.len());
    let mut buffer = vec![0u8; total];
    {
        let mut ip = MutableIpv4Packet::new(&mut buffer)
            .unwrap_or_else(|| panic!("buffer too small for IPv4"));
        ip.set_version(4);
        ip.set_header_length(5);
        ip.set_total_length(u16::try_from(total).unwrap_or_else(|e| panic!("too long: {e}")));
        ip.set_ttl(64);
        ip.set_next_level_protocol(IpNextHeaderProtocols::Tcp);
        ip.set_source(src);
        ip.set_destination(dst);
    }
    {
        let mut tcp = MutableTcpPacket::new(&mut buffer[20..])
            .unwrap_or_else(|| panic!("buffer too small for TCP"));
        tcp.set_source(sport);
        tcp.set_destination(dport);
        tcp.set_sequence(seq);
        tcp.set_data_offset(5);
        tcp.set_flags(flags);
        tcp.set_window(65535);
        tcp.set_payload(payload);
    }
    buffer
}

fn u16_len(len: usize) -> [u8; 2] {
    u16::try_from(len)
        .unwrap_or_else(|e| panic!("too long: {e}"))
        .to_be_bytes()
}

/// TLS 1.2 ClientHello with an SNI and `padding` bytes of padding, to span several segments.
fn client_hello(padding: usize) -> Vec<u8> {
    let mut extensions = Vec::new();
    let host = SNI.as_bytes();
    extensions.extend_from_slice(&0x0000u16.to_be_bytes());
    extensions.extend_from_slice(&u16_len(host.len().saturating_add(5)));
    extensions.extend_from_slice(&u16_len(host.len().saturating_add(3)));
    extensions.push(0x00);
    extensions.extend_from_slice(&u16_len(host.len()));
    extensions.extend_from_slice(host);
    extensions.extend_from_slice(&0x0015u16.to_be_bytes());
    extensions.extend_from_slice(&u16_len(padding));
    extensions.resize(extensions.len().saturating_add(padding), 0);

    let mut body = vec![0x03, 0x03];
    body.extend_from_slice(&[0u8; 32]);
    body.push(0x00);
    body.extend_from_slice(&u16_len(4));
    body.extend_from_slice(&0x1301u16.to_be_bytes());
    body.extend_from_slice(&0xc02fu16.to_be_bytes());
    body.extend_from_slice(&[0x01, 0x00]);
    body.extend_from_slice(&u16_len(extensions.len()));
    body.extend_from_slice(&extensions);

    let body_len = u32::try_from(body.len()).unwrap_or_else(|e| panic!("too long: {e}"));
    let mut handshake = vec![0x01];
    handshake.extend_from_slice(&body_len.to_be_bytes()[1..]);
    handshake.extend_from_slice(&body);

    let mut record = vec![0x16, 0x03, 0x01];
    record.extend_from_slice(&u16_len(handshake.len()));
    record.extend_from_slice(&handshake);
    record
}

fn offset(seq: u32, len: usize) -> u32 {
    seq.wrapping_add(u32::try_from(len).unwrap_or_else(|e| panic!("too long: {e}")))
}

fn captured(data: &[u8]) -> CapturedPacket<'_> {
    CapturedPacket { data, link: LinkType::RawIp, received: SystemTime::now() }
}

fn analyzer(db: &Database) -> HuginnNet<'_> {
    let config = AnalysisConfig { matcher_enabled: false, ..Default::default() };
    HuginnNet::new(Some(db), 1000, Some(config))
        .unwrap_or_else(|e| panic!("construct HuginnNet: {e}"))
}

/// Feeds the handshake, then `segments` as (offset from the first client data byte, bytes).
/// Returns the SNI of every ClientHello read.
fn read_snis(segments: &[(usize, &[u8])]) -> Vec<String> {
    let db = Database::load_default().unwrap_or_else(|e| panic!("load p0f database: {e}"));
    let mut analyzer = analyzer(&db);
    let client_isn = 1000u32;
    let mut snis = Vec::new();
    let mut packets = vec![
        packet(Dir::ToServer, client_isn, TcpFlags::SYN, &[]),
        packet(Dir::ToClient, 5000, TcpFlags::SYN | TcpFlags::ACK, &[]),
    ];
    for (at, data) in segments {
        let seq = offset(client_isn.wrapping_add(1), *at);
        packets.push(packet(Dir::ToServer, seq, PSH_ACK, data));
    }
    for bytes in &packets {
        if let Some(tls) = analyzer.analyze_tcp(captured(bytes)).tls_client {
            let name = tls.sig.sni.ok().flatten();
            snis.push(name.unwrap_or_else(|| panic!("no SNI")));
        }
    }
    snis
}

#[test]
fn test_split_client_hello_is_fingerprinted() {
    let hello = client_hello(1800);
    let (head, tail) = hello.split_at(1460);
    assert_eq!(read_snis(&[(0, head), (head.len(), tail)]), [SNI]);
}

#[test]
fn test_split_client_hello_out_of_order_is_fingerprinted() {
    let hello = client_hello(1800);
    let (head, tail) = hello.split_at(1460);
    assert_eq!(read_snis(&[(head.len(), tail), (0, head), (0, head)]), [SNI]);
}

#[test]
fn test_client_hello_in_one_segment_is_fingerprinted_once() {
    let hello = client_hello(0);
    assert_eq!(read_snis(&[(0, &hello), (0, &hello)]), [SNI]);
}

/// No SYN, ACK, FIN or RST: TCP rejects these flags.
#[test]
fn test_client_hello_is_read_from_a_packet_tcp_rejects() {
    let db = Database::load_default().unwrap_or_else(|e| panic!("load p0f database: {e}"));
    let mut analyzer = analyzer(&db);
    analyzer.analyze_tcp(captured(&packet(Dir::ToServer, 1000, TcpFlags::SYN, &[])));
    let hello = packet(Dir::ToServer, 1001, TcpFlags::PSH, &client_hello(0));
    assert!(analyzer.analyze_tcp(captured(&hello)).tls_client.is_some());
}

/// FIN with RST: TCP rejects these flags, TLS still forgets the connection.
#[test]
fn test_connection_is_closed_by_a_packet_tcp_rejects() {
    let db = Database::load_default().unwrap_or_else(|e| panic!("load p0f database: {e}"));
    let mut analyzer = analyzer(&db);
    let hello = client_hello(1800);
    let (head, tail) = hello.split_at(1460);
    let tail_seq = offset(1001, head.len());
    analyzer.analyze_tcp(captured(&packet(Dir::ToServer, 1000, TcpFlags::SYN, &[])));
    analyzer.analyze_tcp(captured(&packet(Dir::ToServer, 1001, PSH_ACK, head)));
    let reset = packet(Dir::ToClient, 5001, TcpFlags::FIN | TcpFlags::RST, &[]);
    analyzer.analyze_tcp(captured(&reset));
    let result = analyzer.analyze_tcp(captured(&packet(Dir::ToServer, tail_seq, PSH_ACK, tail)));
    assert!(result.tls_client.is_none());
}
