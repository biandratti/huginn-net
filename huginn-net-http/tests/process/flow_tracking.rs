//! HTTP flow tracking and reassembly.

use huginn_net_http::HuginnNetHttpError;
use huginn_net_http::http_process::{
    HttpFlows, HttpProcessors, MAX_BUFFERED_BYTES, ObservableHttpPackage, process_http_ipv4,
    process_http_ipv6,
};
use huginn_net_http::http2_parser::HTTP2_CONNECTION_PREFACE;
use pnet::packet::ip::IpNextHeaderProtocols;
use pnet::packet::ipv4::{Ipv4Packet, MutableIpv4Packet};
use pnet::packet::ipv6::Ipv6Packet;
use pnet::packet::tcp::{MutableTcpPacket, TcpFlags, TcpPacket};
use std::net::Ipv4Addr;

const CLIENT: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 1);
const SERVER: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 2);
const CLIENT_PORT: u16 = 50000;
const SERVER_PORT: u16 = 80;

const REQUEST: &[u8] =
    b"GET / HTTP/1.1\r\nHost: example.com\r\nUser-Agent: curl/8.0\r\nAccept: */*\r\n\r\n";
const RESPONSE: &[u8] =
    b"HTTP/1.1 200 OK\r\nServer: nginx\r\nContent-Type: text/html\r\nContent-Length: 0\r\n\r\n";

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

struct Flows {
    connections: HttpFlows,
    processors: HttpProcessors,
}

impl Flows {
    fn new() -> Self {
        Self { connections: HttpFlows::new(100), processors: HttpProcessors::new() }
    }

    fn feed(&mut self, dir: Dir, seq: u32, flags: u8, payload: &[u8]) -> ObservableHttpPackage {
        self.feed_packet(&packet(dir, seq, flags, payload))
    }

    fn feed_packet(&mut self, bytes: &[u8]) -> ObservableHttpPackage {
        self.try_packet(bytes)
            .unwrap_or_else(|e| panic!("processing failed: {e}"))
    }

    fn try_packet(&mut self, bytes: &[u8]) -> Result<ObservableHttpPackage, HuginnNetHttpError> {
        let ip = Ipv4Packet::new(bytes).unwrap_or_else(|| panic!("invalid IPv4 packet"));
        process_http_ipv4(&ip, &mut self.connections, &self.processors)
    }

    /// Sends `data` in segments of `size` bytes. Returns how many heads were read and how many errors.
    fn send(&mut self, dir: Dir, data: &[u8], size: usize) -> (usize, usize) {
        let mut seq = match dir {
            Dir::ToServer => 1001u32,
            Dir::ToClient => 5001,
        };
        let (mut heads, mut errors) = (0usize, 0usize);
        for segment in data.chunks(size) {
            match self.try_packet(&packet(dir, seq, PSH_ACK, segment)) {
                Ok(read) if read.http_request.is_some() || read.http_response.is_some() => {
                    heads = heads.saturating_add(1);
                }
                Ok(_) => {}
                Err(_) => errors = errors.saturating_add(1),
            }
            seq = seq.wrapping_add(u32::try_from(segment.len()).unwrap_or(0));
        }
        (heads, errors)
    }

    fn tracked(&mut self) -> usize {
        self.connections.tracked()
    }

    fn handshake(&mut self) {
        self.feed(Dir::ToServer, 1000, TcpFlags::SYN, &[]);
        self.feed(Dir::ToClient, 5000, TcpFlags::SYN | TcpFlags::ACK, &[]);
    }
}

const PSH_ACK: u8 = TcpFlags::PSH | TcpFlags::ACK;

#[test]
fn test_full_exchange_parses_both_sides_and_removes_the_flow() {
    let mut flows = Flows::new();
    flows.handshake();
    assert_eq!(flows.tracked(), 1);

    let request = flows.feed(Dir::ToServer, 1001, PSH_ACK, REQUEST);
    assert!(request.http_request.is_some());
    assert!(request.http_response.is_none());

    // Removed on the server's packet, though keyed by the client.
    let response = flows.feed(Dir::ToClient, 5001, PSH_ACK, RESPONSE);
    assert!(response.http_response.is_some());
    assert_eq!(flows.tracked(), 0);
}

#[test]
fn test_split_request_is_reassembled_in_sequence_order() {
    let mut flows = Flows::new();
    flows.handshake();
    let (head, tail) = REQUEST.split_at(20);
    let tail_seq = 1001u32.saturating_add(u32::try_from(head.len()).unwrap_or(0));

    // Tail first.
    assert!(
        flows
            .feed(Dir::ToServer, tail_seq, PSH_ACK, tail)
            .http_request
            .is_none()
    );
    assert!(
        flows
            .feed(Dir::ToServer, 1001, PSH_ACK, head)
            .http_request
            .is_some()
    );
}

#[test]
fn test_retransmitted_segment_is_ignored() {
    let mut flows = Flows::new();
    flows.handshake();
    let (head, tail) = REQUEST.split_at(20);
    let tail_seq = 1001u32.saturating_add(u32::try_from(head.len()).unwrap_or(0));

    // Enough copies to pass the buffer limit if they were counted.
    let copies = MAX_BUFFERED_BYTES
        .saturating_div(head.len())
        .saturating_add(2);
    for _ in 0..copies {
        assert!(
            flows
                .feed(Dir::ToServer, 1001, PSH_ACK, head)
                .http_request
                .is_none()
        );
    }
    let request = flows.feed(Dir::ToServer, tail_seq, PSH_ACK, tail);
    let request = request
        .http_request
        .unwrap_or_else(|| panic!("request not parsed"));
    assert_eq!(request.user_agent.as_deref(), Some("curl/8.0"));
    let headers: Vec<&str> = request.headers.iter().map(|h| h.name.as_str()).collect();
    assert_eq!(headers, ["Host", "User-Agent", "Accept"]);
}

#[test]
fn test_no_flow_without_the_client_syn() {
    let mut flows = Flows::new();
    // Server side only (late capture, asymmetric routing): no swapped flow.
    flows.feed(Dir::ToClient, 5000, TcpFlags::SYN | TcpFlags::ACK, &[]);
    assert_eq!(flows.tracked(), 0);
    for i in 0..100u32 {
        let seq = 5001u32.saturating_add(i.saturating_mul(1000));
        let out = flows.feed(Dir::ToClient, seq, PSH_ACK, RESPONSE);
        assert!(out.http_request.is_none() && out.http_response.is_none());
    }
    assert_eq!(flows.tracked(), 0);
}

#[test]
fn test_side_that_is_not_http_is_given_up_and_the_flow_removed() {
    let mut flows = Flows::new();
    flows.handshake();
    // TLS on both sides: each side is given up on its first segment.
    let tls = [0x16u8, 0x03, 0x01, 0x00, 0x40, 0x01, 0x00, 0x00, 0x3c, 0x03];
    assert!(
        flows
            .feed(Dir::ToServer, 1001, PSH_ACK, &tls)
            .http_request
            .is_none()
    );
    assert_eq!(flows.tracked(), 1);
    assert!(
        flows
            .feed(Dir::ToClient, 5001, PSH_ACK, &tls)
            .http_response
            .is_none()
    );
    assert_eq!(flows.tracked(), 0);
}

/// A long head is a fingerprint, up to 32 KB. Over that it is one error, whatever the size of the
/// segments: with 1024 bytes, one ends exactly at the limit.
#[test]
fn test_long_heads() {
    let head = |len: usize| {
        let start = "GET / HTTP/1.1\r\nHost: a\r\nCookie: a=";
        let value = "b".repeat(len.saturating_sub(start.len()).saturating_sub(4));
        format!("{start}{value}\r\n\r\n").into_bytes()
    };
    let many: String = (0..1000).map(|i| format!("X-{i}: {i}\r\n")).collect();
    let many = format!("GET / HTTP/1.1\r\n{many}\r\n").into_bytes();
    let uri = format!("GET /{} HTTP/1.1\r\n\r\n", "a".repeat(20_000)).into_bytes();
    for size in [536, 1024, 1460] {
        for (data, expected) in [
            (&many, (1, 0)),
            (&uri, (1, 0)),
            (&head(12_000), (1, 0)),
            (&head(MAX_BUFFERED_BYTES), (1, 0)),
            (&head(MAX_BUFFERED_BYTES.saturating_mul(2)), (0, 1)),
        ] {
            let mut flows = Flows::new();
            flows.handshake();
            let read = flows.send(Dir::ToServer, data, size);
            assert_eq!(read, expected, "{} bytes in segments of {size}", data.len());
            // The other side is still read.
            assert_eq!(flows.send(Dir::ToClient, RESPONSE, size), (1, 0));
            assert_eq!(flows.tracked(), 0);
        }
    }
}

/// A broken head is one error, and what comes after it is not read.
#[test]
fn test_broken_heads_are_errors() {
    // HTTP/2 headers that point to an entry of the table that does not exist.
    let broken_headers = [0u8, 0, 1, 1, 4, 0, 0, 0, 1, 0xfe];
    let settings = [0u8, 0, 0, 4, 0, 0, 0, 0, 0];
    let http2_request = [HTTP2_CONNECTION_PREFACE, &settings, &broken_headers].concat();
    let http2_response = [settings.as_slice(), &broken_headers].concat();
    let cases: [(Dir, &[u8]); 4] = [
        (Dir::ToServer, b"GET /\x01 HTTP/1.1\r\nHost: a\r\n\r\n"),
        (Dir::ToClient, b"HTTP/1.1 200 \x01\r\nServer: a\r\n\r\n"),
        (Dir::ToServer, &http2_request),
        (Dir::ToClient, &http2_response),
    ];
    for (dir, head) in cases {
        let mut flows = Flows::new();
        flows.handshake();
        let data = [head, &[b'a'; 5000]].concat();
        assert_eq!(flows.send(dir, &data, 1460), (0, 1), "{}", head.escape_ascii());
    }
}

/// Data of other protocols is not an HTTP error, even if it looks like the start of HTTP.
#[test]
fn test_other_protocols_are_not_errors() {
    // The last three are shaped as HTTP/2: HEADERS without SETTINGS before, SETTINGS in a stream, and
    // a first frame on stream 0 that is not SETTINGS.
    let headers = [0u8, 0, 1, 1, 4, 0, 0, 0, 1, 0xfe];
    let settings_in_a_stream = [&[0u8, 0, 0, 4, 0, 0, 0, 0, 1], headers.as_slice()].concat();
    let ping_first = [&[0u8, 0, 0, 6, 0, 0, 0, 0, 0], headers.as_slice()].concat();
    let cases: [(Dir, &[u8]); 6] = [
        (Dir::ToServer, b"SSH-2.0-OpenSSH_9.6\r\n"),
        (Dir::ToServer, b"OPTIONS rtsp://a RTSP/1.0\r\n"),
        (Dir::ToClient, b"SSH-2.0-OpenSSH_9.6\r\n"),
        (Dir::ToClient, &headers),
        (Dir::ToClient, &settings_in_a_stream),
        (Dir::ToClient, &ping_first),
    ];
    for (dir, start) in cases {
        let mut flows = Flows::new();
        flows.handshake();
        let data = [start, &[b'a'; 40_000]].concat();
        assert_eq!(flows.send(dir, &data, 1460), (0, 0), "{}", start.escape_ascii());
    }
}

#[test]
fn test_client_half_close_still_gets_the_response() {
    let mut flows = Flows::new();
    flows.handshake();
    flows.feed(Dir::ToServer, 1001, PSH_ACK, REQUEST);
    // Client half-close before the response (`shutdown(SHUT_WR)`).
    let request_end = 1001u32.wrapping_add(u32::try_from(REQUEST.len()).unwrap_or(u32::MAX));
    flows.feed(Dir::ToServer, request_end, TcpFlags::FIN | TcpFlags::ACK, &[]);
    assert_eq!(flows.tracked(), 1);

    let response = flows.feed(Dir::ToClient, 5001, PSH_ACK, RESPONSE);
    assert!(response.http_response.is_some());
    assert_eq!(flows.tracked(), 0);
}

#[test]
fn test_request_carrying_the_fin_still_gets_the_response() {
    let mut flows = Flows::new();
    flows.handshake();
    let request = flows.feed(Dir::ToServer, 1001, TcpFlags::FIN | PSH_ACK, REQUEST);
    assert!(request.http_request.is_some());
    assert!(
        flows
            .feed(Dir::ToClient, 5001, PSH_ACK, RESPONSE)
            .http_response
            .is_some()
    );
}

#[test]
fn test_fin_from_both_sides_removes_the_flow() {
    for (first, second) in [(Dir::ToServer, Dir::ToClient), (Dir::ToClient, Dir::ToServer)] {
        let mut flows = Flows::new();
        flows.handshake();
        flows.feed(first, 9000, TcpFlags::FIN | TcpFlags::ACK, &[]);
        assert_eq!(flows.tracked(), 1);
        flows.feed(second, 9000, TcpFlags::FIN | TcpFlags::ACK, &[]);
        assert_eq!(flows.tracked(), 0);
    }
}

#[test]
fn test_rst_removes_the_flow_from_either_side() {
    for closer in [Dir::ToServer, Dir::ToClient] {
        let mut flows = Flows::new();
        flows.handshake();
        flows.feed(Dir::ToServer, 1001, PSH_ACK, REQUEST);
        assert_eq!(flows.tracked(), 1);
        flows.feed(closer, 9000, TcpFlags::RST, &[]);
        assert_eq!(flows.tracked(), 0);
    }
}

#[test]
fn test_new_syn_on_the_same_ports_starts_the_flow_over() {
    let mut flows = Flows::new();
    flows.handshake();
    assert!(
        flows
            .feed(Dir::ToServer, 1001, PSH_ACK, REQUEST)
            .http_request
            .is_some()
    );
    // Port reuse: another initial sequence number.
    flows.feed(Dir::ToServer, 9000, TcpFlags::SYN, &[]);
    assert!(
        flows
            .feed(Dir::ToServer, 9001, PSH_ACK, REQUEST)
            .http_request
            .is_some()
    );
}

#[test]
fn test_request_in_the_syn_is_parsed() {
    let mut flows = Flows::new();
    // TCP Fast Open.
    let out = flows.feed(Dir::ToServer, 1000, TcpFlags::SYN, REQUEST);
    assert!(out.http_request.is_some());
}

#[test]
fn test_request_across_the_sequence_wrap_is_reassembled() {
    let mut flows = Flows::new();
    let isn = u32::MAX.saturating_sub(10);
    flows.feed(Dir::ToServer, isn, TcpFlags::SYN, &[]);
    flows.feed(Dir::ToClient, 5000, TcpFlags::SYN | TcpFlags::ACK, &[]);
    let (head, tail) = REQUEST.split_at(20);
    let head_seq = isn.wrapping_add(1);
    let tail_seq = head_seq.wrapping_add(u32::try_from(head.len()).unwrap_or(0));
    assert!(tail_seq < head_seq, "the tail must start after the wrap");

    // Tail (after the wrap) first.
    assert!(
        flows
            .feed(Dir::ToServer, tail_seq, PSH_ACK, tail)
            .http_request
            .is_none()
    );
    assert!(
        flows
            .feed(Dir::ToServer, head_seq, PSH_ACK, head)
            .http_request
            .is_some()
    );
}

/// More connections than the limit: only opened, or carrying TLS.
fn open_many(flows: &mut Flows, tls: bool) {
    let client_hello = [0x16u8, 0x03, 0x01, 0x02, 0x00, 0x01, 0x00, 0x01, 0xfc, 0x03];
    for port in 1000u16..1500 {
        let mut packets = vec![packet(Dir::ToServer, 1, TcpFlags::SYN, &[])];
        if tls {
            packets.push(packet(Dir::ToServer, 2, PSH_ACK, &client_hello));
        }
        for mut bytes in packets {
            bytes[20..22].copy_from_slice(&port.to_be_bytes());
            flows.feed_packet(&bytes);
        }
    }
}

#[test]
fn test_other_connections_do_not_evict_a_half_read_request() {
    for tls in [false, true] {
        let mut flows = Flows::new();
        flows.handshake();
        let (head, tail) = REQUEST.split_at(20);
        assert!(
            flows
                .feed(Dir::ToServer, 1001, PSH_ACK, head)
                .http_request
                .is_none()
        );
        open_many(&mut flows, tls);
        let out = flows.feed(Dir::ToServer, 1021, PSH_ACK, tail);
        assert!(out.http_request.is_some(), "request lost, tls: {tls}");
    }
}

#[test]
fn test_other_connections_do_not_evict_a_request_waiting_for_its_response() {
    for tls in [false, true] {
        let mut flows = Flows::new();
        flows.handshake();
        flows.feed(Dir::ToServer, 1001, PSH_ACK, REQUEST);
        open_many(&mut flows, tls);
        let out = flows.feed(Dir::ToClient, 5001, PSH_ACK, RESPONSE);
        assert!(out.http_response.is_some(), "response lost, tls: {tls}");
    }
}

/// A packet carrying [`REQUEST`], with the given IPv4 flags and fragment offset.
fn request_fragment(flags_and_offset: u16) -> Vec<u8> {
    let mut bytes = packet(Dir::ToServer, 1001, PSH_ACK, REQUEST);
    bytes[6..8].copy_from_slice(&flags_and_offset.to_be_bytes());
    bytes
}

#[test]
fn test_first_ip_fragment_is_read() {
    let mut flows = Flows::new();
    flows.handshake();
    let out = flows.feed_packet(&request_fragment(0x2000));
    assert!(out.http_request.is_some());
}

/// Only the first fragment has a TCP header: the data of the others may look like one.
#[test]
fn test_later_ip_fragment_is_an_error() {
    let mut flows = Flows::new();
    flows.handshake();
    // With more fragments to come, and the last one.
    for flags_and_offset in [0x2010u16, 0x0010] {
        let bytes = request_fragment(flags_and_offset);
        let ip = Ipv4Packet::new(&bytes).unwrap_or_else(|| panic!("invalid IPv4 packet"));
        assert!(process_http_ipv4(&ip, &mut flows.connections, &flows.processors).is_err());
    }
    // The connection was not touched.
    assert!(
        flows
            .feed(Dir::ToServer, 1001, PSH_ACK, REQUEST)
            .http_request
            .is_some()
    );
}

/// Not a packet without HTTP: nothing says what it had.
#[test]
fn test_cut_off_tcp_header_is_an_error() {
    let ipv4 = packet(Dir::ToServer, 1001, PSH_ACK, REQUEST);
    let (_, tcp) = ipv4.split_at(Ipv4Packet::minimum_packet_size());
    let mut ipv6 = vec![0; Ipv6Packet::minimum_packet_size()];
    ipv6[0] = 0x60;
    ipv6[4..6].copy_from_slice(&(tcp.len() as u16).to_be_bytes());
    ipv6[6] = IpNextHeaderProtocols::Tcp.0;
    ipv6.extend(tcp);

    let cut = |packet: &[u8], header: usize| {
        packet[..header + TcpPacket::minimum_packet_size() - 1].to_vec()
    };
    let ipv4 = cut(&ipv4, Ipv4Packet::minimum_packet_size());
    let ipv6 = cut(&ipv6, Ipv6Packet::minimum_packet_size());
    let ipv4 = Ipv4Packet::new(&ipv4).unwrap_or_else(|| panic!("invalid IPv4 packet"));
    let ipv6 = Ipv6Packet::new(&ipv6).unwrap_or_else(|| panic!("invalid IPv6 packet"));
    let Flows { connections, processors, .. } = &mut Flows::new();
    let results = [
        process_http_ipv4(&ipv4, connections, processors),
        process_http_ipv6(&ipv6, connections, processors),
    ];
    for result in results {
        assert!(
            matches!(&result, Err(HuginnNetHttpError::Parse(e)) if e == "Invalid TCP packet"),
            "{:?}",
            result.err()
        );
    }
}

/// Sends a client packet from each port. Returns how many requests were read.
fn from_ports(flows: &mut Flows, ports: std::ops::Range<u16>, bytes: &[u8]) -> usize {
    ports
        .filter(|port| {
            let mut bytes = bytes.to_vec();
            bytes[20..22].copy_from_slice(&port.to_be_bytes());
            flows.feed_packet(&bytes).http_request.is_some()
        })
        .count()
}

#[test]
fn test_requests_lost_for_lack_of_room_are_counted() {
    let mut flows = Flows::new();
    let syn = packet(Dir::ToServer, 1000, TcpFlags::SYN, &[]);
    let request = packet(Dir::ToServer, 1001, PSH_ACK, REQUEST);
    assert_eq!(from_ports(&mut flows, 1000..1100, &syn), 0);
    assert_eq!(flows.connections.take_evicted(), 0, "there is room for 100");
    assert_eq!(from_ports(&mut flows, 1100..1200, &syn), 0);
    assert_eq!(from_ports(&mut flows, 1000..1200, &request), 100);
    assert_eq!(flows.connections.take_evicted(), 100);
    assert_eq!(flows.connections.take_evicted(), 0, "counted once");
}

#[test]
fn test_half_read_requests_lost_for_lack_of_room_are_counted() {
    let mut flows = Flows::new();
    let syn = packet(Dir::ToServer, 1000, TcpFlags::SYN, &[]);
    let (start, end) = REQUEST.split_at(20);
    let start = packet(Dir::ToServer, 1001, PSH_ACK, start);
    let end = packet(Dir::ToServer, 1021, PSH_ACK, end);
    for port in 1000..1200 {
        from_ports(&mut flows, port..port.saturating_add(1), &syn);
        from_ports(&mut flows, port..port.saturating_add(1), &start);
    }
    assert_eq!(from_ports(&mut flows, 1000..1200, &end), 100);
    assert_eq!(flows.connections.take_evicted(), 100);
}

#[test]
fn test_connections_one_after_another_are_not_counted() {
    let mut flows = Flows::new();
    let syn = packet(Dir::ToServer, 1000, TcpFlags::SYN, &[]);
    let request = packet(Dir::ToServer, 1001, PSH_ACK, REQUEST);
    let reset = packet(Dir::ToServer, 1100, TcpFlags::RST, &[]);
    for port in 1000..1200u16 {
        let port = port..port.saturating_add(1);
        from_ports(&mut flows, port.clone(), &syn);
        assert_eq!(from_ports(&mut flows, port.clone(), &request), 1);
        from_ports(&mut flows, port, &reset);
    }
    assert_eq!(flows.connections.take_evicted(), 0);
}

const INTERIM: &[u8] = b"HTTP/1.1 103 Early Hints\r\nLink: </a.css>\r\n\r\n";

/// The server's results when it sends `data` in segments of `size` bytes.
fn responses(data: &[u8], size: usize) -> Vec<(Option<u16>, String)> {
    let mut flows = Flows::new();
    flows.handshake();
    flows.feed(Dir::ToServer, 1001, PSH_ACK, REQUEST);
    let mut seq = 5001u32;
    let mut read = Vec::new();
    for segment in data.chunks(size) {
        let package = flows.feed(Dir::ToClient, seq, PSH_ACK, segment);
        read.extend(
            package
                .http_response
                .map(|response| (response.status_code, response.matching.to_string())),
        );
        seq = seq.wrapping_add(u32::try_from(segment.len()).unwrap_or_else(|e| panic!("{e}")));
    }
    read
}

/// RFC 9110, 15.2: a 1xx response is interim, and there can be several.
#[test]
fn test_interim_responses_are_skipped() {
    let expected = responses(RESPONSE, usize::MAX);
    assert_eq!(expected[0].0, Some(200));
    let data = [b"HTTP/1.1 100 Continue\r\n\r\n", INTERIM, INTERIM, RESPONSE].concat();
    for size in 1..=data.len() {
        assert_eq!(responses(&data, size), expected, "segments of {size} bytes");
    }
    assert_eq!(responses(INTERIM, usize::MAX), []);
}

/// After it the connection is no longer HTTP/1: no other response comes.
#[test]
fn test_switching_protocols_is_the_response() {
    let data =
        b"HTTP/1.1 101 Switching Protocols\r\nServer: nginx\r\nUpgrade: websocket\r\n\r\n\x81";
    let read = responses(data, usize::MAX);
    assert_eq!(read.len(), 1);
    assert_eq!(read[0].0, Some(101));
}

/// SETTINGS and a response whose header block goes on in a CONTINUATION frame.
#[test]
fn test_http2_response_in_any_segments() {
    let data = [
        &[0, 0, 0, 4, 0, 0, 0, 0, 0][..],
        // HEADERS with `:status: 200`, and `server: nginx` in the CONTINUATION.
        &[0, 0, 1, 1, 0, 0, 0, 0, 1, 0x88],
        &[0, 0, 8, 9, 4, 0, 0, 0, 1, 0x0f, 39, 5],
        b"nginx",
    ]
    .concat();
    let expected = responses(&data, usize::MAX);
    assert_eq!(expected.len(), 1);
    assert_eq!(expected[0].0, Some(200));
    assert!(expected[0].1.ends_with(":nginx"), "{}", expected[0].1);
    for size in 1..data.len() {
        assert_eq!(responses(&data, size), expected, "segments of {size} bytes");
    }
}

/// RFC 9293, 3.10.7.4: a SYN inside a connection does not start another.
#[test]
fn test_late_copy_of_the_syn_is_ignored() {
    let mut flows = Flows::new();
    flows.handshake();
    let request = flows.feed(Dir::ToServer, 1001, PSH_ACK, REQUEST);
    assert!(request.http_request.is_some());

    flows.feed(Dir::ToServer, 1000, TcpFlags::SYN, &[]);
    let copy = flows.feed(Dir::ToServer, 1001, PSH_ACK, REQUEST);
    assert!(copy.http_request.is_none());
    let response = flows.feed(Dir::ToClient, 5001, PSH_ACK, RESPONSE);
    assert!(response.http_response.is_some());
}
