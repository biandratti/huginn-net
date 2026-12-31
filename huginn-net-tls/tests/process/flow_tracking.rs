//! TLS flow tracking and ClientHello reassembly.

use huginn_net_tls::{TlsClientOutput, TlsFlows, process_ipv4_packet};
use pnet::packet::ip::IpNextHeaderProtocols;
use pnet::packet::ipv4::{Ipv4Packet, MutableIpv4Packet};
use pnet::packet::tcp::{MutableTcpPacket, TcpFlags};
use std::net::Ipv4Addr;

const CLIENT: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 1);
const SERVER: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 2);
const CLIENT_PORT: u16 = 50000;
const SERVER_PORT: u16 = 443;
const CLIENT_ISN: u32 = 1000;
const SERVER_ISN: u32 = 5000;
const PSH_ACK: u8 = TcpFlags::PSH | TcpFlags::ACK;
const SNI: &str = "example.com";

/// Packet direction.
#[derive(Clone, Copy)]
enum Dir {
    ToServer,
    ToClient,
}

/// An IPv4 + TCP packet (no link layer).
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

/// TLS 1.2 ClientHello record with an SNI and `padding` bytes of padding extension.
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

/// A ServerHello record.
fn server_hello() -> Vec<u8> {
    let mut body = vec![0x03, 0x03];
    body.extend_from_slice(&[0u8; 32]);
    body.push(0x00);
    body.extend_from_slice(&0x1301u16.to_be_bytes());
    body.push(0x00);
    body.extend_from_slice(&u16_len(0));
    let mut handshake = vec![0x02, 0x00];
    handshake.extend_from_slice(&u16_len(body.len()));
    handshake.extend_from_slice(&body);
    let mut record = vec![0x16, 0x03, 0x03];
    record.extend_from_slice(&u16_len(handshake.len()));
    record.extend_from_slice(&handshake);
    record
}

fn offset(seq: u32, len: usize) -> u32 {
    seq.wrapping_add(u32::try_from(len).unwrap_or_else(|e| panic!("too long: {e}")))
}

struct Flows {
    connections: TlsFlows,
}

impl Flows {
    fn new() -> Self {
        Self { connections: TlsFlows::new(100) }
    }

    fn feed(&mut self, dir: Dir, seq: u32, flags: u8, payload: &[u8]) -> Option<TlsClientOutput> {
        self.feed_packet(&packet(dir, seq, flags, payload))
    }

    fn feed_packet(&mut self, bytes: &[u8]) -> Option<TlsClientOutput> {
        let ip = Ipv4Packet::new(bytes).unwrap_or_else(|| panic!("invalid IPv4 packet"));
        process_ipv4_packet(&ip, &mut self.connections, &[])
            .unwrap_or_else(|e| panic!("processing failed: {e}"))
    }

    fn tracked(&mut self) -> usize {
        self.connections.tracked()
    }

    fn handshake(&mut self) {
        self.handshake_from(CLIENT_ISN);
    }

    fn handshake_from(&mut self, client_isn: u32) {
        self.feed(Dir::ToServer, client_isn, TcpFlags::SYN, &[]);
        self.feed(Dir::ToClient, SERVER_ISN, TcpFlags::SYN | TcpFlags::ACK, &[]);
    }
}

fn sni(output: Option<TlsClientOutput>) -> String {
    output
        .unwrap_or_else(|| panic!("ClientHello not read"))
        .sig
        .client_hello
        .sni
        .unwrap_or_else(|| panic!("no SNI"))
}

#[test]
fn test_client_hello_is_read_once_until_the_connection_closes() {
    let mut flows = Flows::new();
    flows.handshake();
    assert_eq!(flows.tracked(), 1);
    let hello = client_hello(0);
    let out = flows.feed(Dir::ToServer, CLIENT_ISN.wrapping_add(1), PSH_ACK, &hello);
    assert_eq!(sni(out), SNI);
    // Retransmission.
    assert!(
        flows
            .feed(Dir::ToServer, CLIENT_ISN.wrapping_add(1), PSH_ACK, &hello)
            .is_none()
    );
    assert_eq!(flows.tracked(), 1);
    flows.feed(Dir::ToClient, 9000, TcpFlags::FIN | TcpFlags::ACK, &[]);
    assert_eq!(flows.tracked(), 0);
}

#[test]
fn test_split_client_hello_is_reassembled_in_sequence_order() {
    let mut flows = Flows::new();
    flows.handshake();
    let hello = client_hello(1800);
    let (head, tail) = hello.split_at(1460);
    let head_seq = CLIENT_ISN.wrapping_add(1);

    // Out of order: the tail first.
    assert!(
        flows
            .feed(Dir::ToServer, offset(head_seq, head.len()), PSH_ACK, tail)
            .is_none()
    );
    assert_eq!(sni(flows.feed(Dir::ToServer, head_seq, PSH_ACK, head)), SNI);
}

#[test]
fn test_retransmitted_segment_is_ignored() {
    let mut flows = Flows::new();
    flows.handshake();
    let hello = client_hello(1800);
    let (head, tail) = hello.split_at(1460);
    let head_seq = CLIENT_ISN.wrapping_add(1);

    for _ in 0..3 {
        assert!(flows.feed(Dir::ToServer, head_seq, PSH_ACK, head).is_none());
    }
    let out = flows.feed(Dir::ToServer, offset(head_seq, head.len()), PSH_ACK, tail);
    assert_eq!(sni(out), SNI);
}

#[test]
fn test_server_data_is_never_buffered() {
    let mut flows = Flows::new();
    // Capture started after the handshake: server data must not start a flow.
    let mut seq = SERVER_ISN.wrapping_add(1);
    let hello = server_hello();
    assert!(flows.feed(Dir::ToClient, seq, PSH_ACK, &hello).is_none());
    seq = offset(seq, hello.len());
    let data = [0x17u8, 0x03, 0x03, 0x05, 0xa0, 0, 0, 0, 0, 0];
    for _ in 0..100 {
        assert!(flows.feed(Dir::ToClient, seq, PSH_ACK, &data).is_none());
        seq = offset(seq, data.len());
    }
    assert_eq!(flows.tracked(), 0);
}

#[test]
fn test_client_hello_without_the_syn_is_read() {
    let mut flows = Flows::new();
    // Capture started after the SYN.
    let hello = client_hello(1800);
    let (head, tail) = hello.split_at(1460);
    let head_seq = 77_000u32;
    assert!(flows.feed(Dir::ToServer, head_seq, PSH_ACK, head).is_none());
    assert_eq!(flows.tracked(), 1);
    let out = flows.feed(Dir::ToServer, offset(head_seq, head.len()), PSH_ACK, tail);
    assert_eq!(sni(out), SNI);
    // Retransmission after the read.
    assert!(flows.feed(Dir::ToServer, head_seq, PSH_ACK, head).is_none());
}

#[test]
fn test_connection_that_is_not_tls_is_given_up() {
    let mut flows = Flows::new();
    flows.handshake();
    let request = b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";
    assert!(
        flows
            .feed(Dir::ToServer, CLIENT_ISN.wrapping_add(1), PSH_ACK, request)
            .is_none()
    );
    assert_eq!(flows.tracked(), 0);
}

/// Also inside the 5 bytes of the record header, and before the very last byte.
#[test]
fn test_client_hello_split_at_any_byte_is_read() {
    let hello = client_hello(0);
    let start = CLIENT_ISN.wrapping_add(1);
    for cut in 1..hello.len() {
        let (first, second) = hello.split_at(cut);
        let mut flows = Flows::new();
        flows.handshake();
        assert!(
            flows.feed(Dir::ToServer, start, PSH_ACK, first).is_none(),
            "read too early, cut at {cut}"
        );
        assert_eq!(flows.tracked(), 1, "given up, cut at {cut}");
        let output = flows.feed(Dir::ToServer, offset(start, cut), PSH_ACK, second);
        assert!(output.is_some(), "not read, cut at {cut}");
    }
}

/// The first bytes are enough to tell that it is not a ClientHello.
#[test]
fn test_other_data_is_given_up_at_its_first_bytes() {
    let server_hello = server_hello();
    for start in [&b"G"[..], &[0x17, 0x03], &server_hello[..6]] {
        let mut flows = Flows::new();
        flows.handshake();
        let output = flows.feed(Dir::ToServer, CLIENT_ISN.wrapping_add(1), PSH_ACK, start);
        assert!(output.is_none(), "{start:02x?}");
        assert_eq!(flows.tracked(), 0, "{start:02x?}");
    }
}

#[test]
fn test_client_hello_of_the_longest_record_is_read() {
    let padding = 16_389usize.saturating_sub(client_hello(0).len());
    let hello = client_hello(padding);
    assert_eq!(hello[3..5], [0x40, 0x00], "record length 2^14");

    let mut flows = Flows::new();
    flows.handshake();
    let mut sequence = CLIENT_ISN.wrapping_add(1);
    let mut output = None;
    for segment in hello.chunks(1460) {
        assert!(output.is_none(), "read too early");
        output = flows.feed(Dir::ToServer, sequence, PSH_ACK, segment);
        sequence = offset(sequence, segment.len());
    }
    assert_eq!(sni(output), SNI);
}

#[test]
fn test_record_longer_than_a_client_hello_can_be_is_given_up() {
    let mut flows = Flows::new();
    flows.handshake();
    // Record length 2^14 + 1, over the plaintext limit.
    let header = [0x16u8, 0x03, 0x01, 0x40, 0x01, 0x01, 0x00, 0x40, 0x00];
    assert!(
        flows
            .feed(Dir::ToServer, CLIENT_ISN.wrapping_add(1), PSH_ACK, &header)
            .is_none()
    );
    assert_eq!(flows.tracked(), 0);
}

#[test]
fn test_fin_or_rst_from_either_side_removes_the_flow() {
    for (closer, flag) in [
        (Dir::ToServer, TcpFlags::FIN),
        (Dir::ToClient, TcpFlags::FIN),
        (Dir::ToServer, TcpFlags::RST),
        (Dir::ToClient, TcpFlags::RST),
    ] {
        let mut flows = Flows::new();
        flows.handshake();
        let hello = client_hello(1800);
        flows.feed(Dir::ToServer, CLIENT_ISN.wrapping_add(1), PSH_ACK, &hello[..1460]);
        assert_eq!(flows.tracked(), 1);
        flows.feed(closer, 9000, flag | TcpFlags::ACK, &[]);
        assert_eq!(flows.tracked(), 0);
    }
}

#[test]
fn test_new_syn_on_the_same_ports_is_read_again() {
    let mut flows = Flows::new();
    for client_isn in [CLIENT_ISN, 9000] {
        flows.handshake_from(client_isn);
        let start = client_isn.wrapping_add(1);
        let out = flows.feed(Dir::ToServer, start, PSH_ACK, &client_hello(0));
        assert_eq!(sni(out), SNI);
    }
}

#[test]
fn test_client_hello_in_the_syn_is_read() {
    let mut flows = Flows::new();
    // TCP Fast Open: ClientHello on the SYN.
    let out = flows.feed(Dir::ToServer, CLIENT_ISN, TcpFlags::SYN, &client_hello(0));
    assert_eq!(sni(out), SNI);
}

#[test]
fn test_client_hello_across_the_sequence_wrap_is_reassembled() {
    let mut flows = Flows::new();
    let isn = u32::MAX.wrapping_sub(10);
    flows.handshake_from(isn);
    let hello = client_hello(1800);
    let (head, tail) = hello.split_at(1460);
    let head_seq = isn.wrapping_add(1);
    let tail_seq = offset(head_seq, head.len());
    assert!(tail_seq < head_seq, "the tail must start after the wrap");

    assert!(flows.feed(Dir::ToServer, tail_seq, PSH_ACK, tail).is_none());
    assert_eq!(sni(flows.feed(Dir::ToServer, head_seq, PSH_ACK, head)), SNI);
}

/// `packet` to the server, sent from another client port.
fn from_port(port: u16, seq: u32, flags: u8, payload: &[u8]) -> Vec<u8> {
    let mut bytes = packet(Dir::ToServer, seq, flags, payload);
    bytes[20..22].copy_from_slice(&port.to_be_bytes());
    bytes
}

/// More connections than the limit, opened while a ClientHello is half read, do not lose it.
#[test]
fn test_other_connections_do_not_evict_a_half_read_client_hello() {
    let request: &[u8] = b"GET / HTTP/1.1\r\n\r\n";
    for data in [None, Some(request)] {
        let mut flows = Flows::new();
        flows.handshake();
        let hello = client_hello(1800);
        let (head, tail) = hello.split_at(1460);
        let head_seq = CLIENT_ISN.wrapping_add(1);
        assert!(flows.feed(Dir::ToServer, head_seq, PSH_ACK, head).is_none());

        for port in 1000..1500 {
            flows.feed_packet(&from_port(port, 1, TcpFlags::SYN, &[]));
            if let Some(data) = data {
                flows.feed_packet(&from_port(port, 2, PSH_ACK, data));
            }
        }

        let out = flows.feed(Dir::ToServer, offset(head_seq, head.len()), PSH_ACK, tail);
        assert_eq!(sni(out), SNI);
    }
}

/// A burst that pushes out the SYN of a connection does not lose its ClientHello.
#[test]
fn test_client_hello_is_read_after_its_syn_was_evicted() {
    let mut flows = Flows::new();
    flows.handshake();
    for port in 1000..1500 {
        flows.feed_packet(&from_port(port, 1, TcpFlags::SYN, &[]));
    }
    let out = flows.feed(Dir::ToServer, CLIENT_ISN.wrapping_add(1), PSH_ACK, &client_hello(0));
    assert_eq!(sni(out), SNI);
}

/// A packet carrying a ClientHello, with the given IPv4 flags and fragment offset.
fn client_hello_fragment(flags_and_offset: u16) -> Vec<u8> {
    let mut bytes = packet(Dir::ToServer, CLIENT_ISN.wrapping_add(1), PSH_ACK, &client_hello(0));
    bytes[6..8].copy_from_slice(&flags_and_offset.to_be_bytes());
    bytes
}

#[test]
fn test_first_ip_fragment_is_read() {
    let mut flows = Flows::new();
    flows.handshake();
    assert!(flows.feed_packet(&client_hello_fragment(0x2000)).is_some());
}

/// Only the first fragment has a TCP header: the data of the others may look like one.
#[test]
fn test_later_ip_fragment_is_an_error() {
    let mut flows = Flows::new();
    flows.handshake();
    // With more fragments to come, and the last one.
    for flags_and_offset in [0x2010u16, 0x0010] {
        let bytes = client_hello_fragment(flags_and_offset);
        let ip = Ipv4Packet::new(&bytes).unwrap_or_else(|| panic!("invalid IPv4 packet"));
        assert!(process_ipv4_packet(&ip, &mut flows.connections, &[]).is_err());
    }
    // The connection was not touched.
    assert!(flows.feed_packet(&client_hello_fragment(0)).is_some());
}

#[test]
fn test_tcp_header_cut_short_is_an_error() {
    let mut flows = Flows::new();
    let mut bytes = packet(Dir::ToServer, CLIENT_ISN, TcpFlags::SYN, &[]);
    bytes.truncate(28);
    let ip = Ipv4Packet::new(&bytes).unwrap_or_else(|| panic!("invalid IPv4 packet"));
    assert!(process_ipv4_packet(&ip, &mut flows.connections, &[]).is_err());
}

/// Sent before the second ClientHello in middlebox compatibility mode.
const CHANGE_CIPHER_SPEC: [u8; 6] = [0x14, 0x03, 0x03, 0x00, 0x01, 0x01];

/// Reads `client_hello(0)` on a new connection. Returns the sequence number of what follows it.
fn read_first_hello(flows: &mut Flows) -> u32 {
    flows.handshake();
    let hello = client_hello(0);
    let start = CLIENT_ISN.wrapping_add(1);
    assert_eq!(sni(flows.feed(Dir::ToServer, start, PSH_ACK, &hello)), SNI);
    offset(start, hello.len())
}

/// The server can ask for another ClientHello (HelloRetryRequest): one more fingerprint.
#[test]
fn test_second_client_hello_of_a_connection_is_read() {
    let second = client_hello(100);
    let after_ccs = [&CHANGE_CIPHER_SPEC, second.as_slice()].concat();
    // The version of a record is ignored (RFC 9846, 5.1).
    let mut after_other_ccs = after_ccs.clone();
    after_other_ccs[2] = 0x01;
    for data in [&second, &after_ccs, &after_other_ccs] {
        let mut flows = Flows::new();
        let mut seq = read_first_hello(&mut flows);
        // Early data does not hide it.
        let early_data = [0x17u8, 0x03, 0x03, 0x00, 0x03, 1, 2, 3];
        assert!(
            flows
                .feed(Dir::ToServer, seq, PSH_ACK, &early_data)
                .is_none()
        );
        seq = offset(seq, early_data.len());
        assert_eq!(sni(flows.feed(Dir::ToServer, seq, PSH_ACK, data)), SNI);
    }
}

/// TLS can start after other data: STARTTLS in mail, CONNECT in a proxy, SSLRequest in PostgreSQL.
#[test]
fn test_client_hello_after_other_data_is_read() {
    for first in [
        &b"EHLO client.example.com\r\n"[..],
        b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n",
        &[0, 0, 0, 8, 4, 210, 22, 47],
    ] {
        let mut flows = Flows::new();
        flows.handshake();
        let start = CLIENT_ISN.wrapping_add(1);
        assert!(flows.feed(Dir::ToServer, start, PSH_ACK, first).is_none());
        let seq = offset(start, first.len());
        assert_eq!(sni(flows.feed(Dir::ToServer, seq, PSH_ACK, &client_hello(0))), SNI);
    }
}

#[test]
fn test_split_second_client_hello_is_reassembled() {
    let mut flows = Flows::new();
    let seq = read_first_hello(&mut flows);
    let second = client_hello(1800);
    let (head, tail) = second.split_at(1460);
    assert!(flows.feed(Dir::ToServer, seq, PSH_ACK, head).is_none());
    let tail_seq = offset(seq, head.len());
    assert_eq!(sni(flows.feed(Dir::ToServer, tail_seq, PSH_ACK, tail)), SNI);
}

/// TCP sends a lost packet again, with the same sequence number: the client sent one ClientHello.
#[test]
fn test_copies_of_a_client_hello_are_not_read_again() {
    let mut flows = Flows::new();
    let first = client_hello(0);
    let first_seq = CLIENT_ISN.wrapping_add(1);
    let second_seq = read_first_hello(&mut flows);
    assert!(
        flows
            .feed(Dir::ToServer, first_seq, PSH_ACK, &first)
            .is_none()
    );

    let second = client_hello(100);
    assert!(
        flows
            .feed(Dir::ToServer, second_seq, PSH_ACK, &second)
            .is_some()
    );
    assert!(
        flows
            .feed(Dir::ToServer, second_seq, PSH_ACK, &second)
            .is_none()
    );
    assert!(
        flows
            .feed(Dir::ToServer, first_seq, PSH_ACK, &first)
            .is_none()
    );
}

/// RFC 9293, 3.10.7.4: a SYN inside a connection does not start another.
#[test]
fn test_late_copy_of_the_syn_is_ignored() {
    let start = CLIENT_ISN.wrapping_add(1);
    let hello = client_hello(0);
    // The second time the first SYN is lost, or comes after the data.
    for with_syn in [true, false] {
        let mut flows = Flows::new();
        if with_syn {
            flows.handshake();
        }
        assert_eq!(sni(flows.feed(Dir::ToServer, start, PSH_ACK, &hello)), SNI);
        flows.feed(Dir::ToServer, CLIENT_ISN, TcpFlags::SYN, &[]);
        assert!(flows.feed(Dir::ToServer, start, PSH_ACK, &hello).is_none(), "{with_syn}");
    }
}

/// Same ClientHello, other connections: a fingerprint each.
#[test]
fn test_every_connection_has_its_fingerprint() {
    let mut flows = Flows::new();
    let hello = client_hello(0);
    let read = (1000u16..1010)
        .filter(|&port| {
            flows.feed_packet(&from_port(port, 1, TcpFlags::SYN, &[]));
            flows
                .feed_packet(&from_port(port, 2, PSH_ACK, &hello))
                .is_some()
        })
        .count();
    assert_eq!(read, 10);
}

/// Sends a client packet from each port. Returns how many ClientHellos were read.
fn from_ports(flows: &mut Flows, ports: std::ops::Range<u16>, bytes: &[u8]) -> usize {
    ports
        .filter(|port| {
            let mut bytes = bytes.to_vec();
            bytes[20..22].copy_from_slice(&port.to_be_bytes());
            flows.feed_packet(&bytes).is_some()
        })
        .count()
}

#[test]
fn test_half_read_client_hellos_lost_for_lack_of_room_are_counted() {
    let mut flows = Flows::new();
    let hello = client_hello(0);
    let (start, end) = hello.split_at(40);
    let first = CLIENT_ISN.wrapping_add(1);
    let syn = packet(Dir::ToServer, CLIENT_ISN, TcpFlags::SYN, &[]);
    let start = packet(Dir::ToServer, first, PSH_ACK, start);
    let end = packet(Dir::ToServer, offset(first, 40), PSH_ACK, end);
    from_ports(&mut flows, 1000..1200, &syn);
    from_ports(&mut flows, 1000..1100, &start);
    assert_eq!(flows.connections.take_counts().evicted, 0, "there is room for 100");
    from_ports(&mut flows, 1100..1200, &start);
    assert_eq!(from_ports(&mut flows, 1000..1200, &end), 100);
    assert_eq!(flows.connections.take_counts().evicted, 100);
    assert_eq!(flows.connections.take_counts().evicted, 0, "counted once");
}

#[test]
fn test_connections_forgotten_without_a_loss_are_not_counted() {
    let mut flows = Flows::new();
    let syn = packet(Dir::ToServer, CLIENT_ISN, TcpFlags::SYN, &[]);
    let hello = packet(Dir::ToServer, CLIENT_ISN.wrapping_add(1), PSH_ACK, &client_hello(0));
    from_ports(&mut flows, 1000..1200, &syn);
    assert_eq!(from_ports(&mut flows, 1000..1200, &hello), 200);
    assert_eq!(flows.connections.take_counts().evicted, 0);
}

/// How many ClientHellos were incomplete in a connection with these packets of the client.
fn incomplete(packets: &[(u32, u8, &[u8])]) -> u64 {
    let mut flows = Flows::new();
    flows.handshake();
    for (seq, flags, payload) in packets {
        flows.feed(Dir::ToServer, *seq, *flags, payload);
    }
    let ended = flows.connections.take_counts();
    flows.connections.finish();
    let open = flows.connections.take_counts();
    assert_eq!(flows.connections.take_counts().incomplete, 0, "counted once");
    ended.incomplete.saturating_add(open.incomplete)
}

#[test]
fn test_client_hellos_half_read_at_the_end_are_counted() {
    let hello = client_hello(0);
    let (start, end) = hello.split_at(40);
    let first = CLIENT_ISN.wrapping_add(1);
    let next = offset(first, 40);
    let last = offset(first, hello.len());
    let half = (first, PSH_ACK, start);

    assert_eq!(incomplete(&[half]), 1, "end of the capture");
    assert_eq!(incomplete(&[half, (next, TcpFlags::RST, &[])]), 1, "RST");
    assert_eq!(incomplete(&[half, (next, TcpFlags::FIN, &[])]), 1, "FIN");
    assert_eq!(incomplete(&[half, (9000, TcpFlags::SYN, &[])]), 1, "ports used again");
    let whole = (first, PSH_ACK, hello.as_slice());
    assert_eq!(incomplete(&[whole, (last, PSH_ACK, start)]), 1, "the second one");

    assert_eq!(incomplete(&[]), 0);
    assert_eq!(incomplete(&[whole]), 0);
    assert_eq!(incomplete(&[half, (next, TcpFlags::FIN | PSH_ACK, end)]), 0);
    assert_eq!(incomplete(&[(first, PSH_ACK, b"GET / HTTP/1.1\r\n")]), 0, "not TLS");
    assert_eq!(incomplete(&[(next, PSH_ACK, end)]), 0, "it may be another protocol");
}

/// A part never arrives, and too much follows it.
#[test]
fn test_client_hello_with_a_missing_part_is_an_error() {
    let hello = client_hello(4000);
    let first = CLIENT_ISN.wrapping_add(1);
    let errors = |start: &[u8]| {
        let mut flows = Flows::new();
        flows.handshake();
        flows.feed(Dir::ToServer, first, PSH_ACK, start);
        let mut errors = Vec::new();
        for at in (1500..20_000).step_by(1400) {
            let bytes = packet(Dir::ToServer, offset(first, at), PSH_ACK, &[0; 1400]);
            let ip = Ipv4Packet::new(&bytes).unwrap_or_else(|| panic!("invalid IPv4 packet"));
            if let Err(e) = process_ipv4_packet(&ip, &mut flows.connections, &[]) {
                errors.push(e.to_string());
            }
        }
        flows.connections.finish();
        assert_eq!(flows.connections.take_counts().incomplete, 0, "it is counted as an error");
        errors
    };
    let missing = errors(&hello[..1400]);
    assert!(
        matches!(&missing[..], [e] if e.contains("Part of a ClientHello")),
        "{missing:?}"
    );
    assert!(errors(&[]).is_empty(), "it may be another protocol");
}
