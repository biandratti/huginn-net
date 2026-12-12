//! HTTP flow tracking: a flow starts at the client's SYN only, each side is parsed once, a side
//! that is not HTTP or grows past `MAX_BUFFERED_BYTES` is given up, retransmissions are ignored,
//! a FIN closes only the side that sent it, and the flow is removed once both sides are done
//! or on a RST from either side.

use huginn_net_http::http_process::{
    FlowKey, HttpProcessors, MAX_BUFFERED_BYTES, ObservableHttpPackage, TcpFlow, process_http_ipv4,
};
use pnet::packet::ip::IpNextHeaderProtocols;
use pnet::packet::ipv4::{Ipv4Packet, MutableIpv4Packet};
use pnet::packet::tcp::{MutableTcpPacket, TcpFlags};
use std::net::Ipv4Addr;
use ttl_cache::TtlCache;

const CLIENT: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 1);
const SERVER: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 2);
const CLIENT_PORT: u16 = 50000;
const SERVER_PORT: u16 = 80;

const REQUEST: &[u8] =
    b"GET / HTTP/1.1\r\nHost: example.com\r\nUser-Agent: curl/8.0\r\nAccept: */*\r\n\r\n";
const RESPONSE: &[u8] =
    b"HTTP/1.1 200 OK\r\nServer: nginx\r\nContent-Type: text/html\r\nContent-Length: 0\r\n\r\n";

/// Which way a packet goes.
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
    cache: TtlCache<FlowKey, TcpFlow>,
    processors: HttpProcessors,
}

impl Flows {
    fn new() -> Self {
        Self { cache: TtlCache::new(100), processors: HttpProcessors::new() }
    }

    fn feed(&mut self, dir: Dir, seq: u32, flags: u8, payload: &[u8]) -> ObservableHttpPackage {
        let bytes = packet(dir, seq, flags, payload);
        let ip = Ipv4Packet::new(&bytes).unwrap_or_else(|| panic!("invalid IPv4 packet"));
        process_http_ipv4(&ip, &mut self.cache, &self.processors)
            .unwrap_or_else(|e| panic!("processing failed: {e}"))
    }

    fn tracked(&mut self) -> usize {
        self.cache.iter().count()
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

    // The response completes the flow; it is removed although the server sent it.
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

    // Out of order: the tail first.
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

    // Retransmitted until its copies alone would pass the buffer limit: they must not count
    // (nor be reassembled twice), so the request still parses.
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
    // Only the server side is visible (capture started late, asymmetric routing): the SYN+ACK
    // must not start a flow with client and server swapped.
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
    // A TLS record on both sides: each side is given up on its first segment.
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

#[test]
fn test_side_past_the_buffer_limit_is_given_up() {
    let mut flows = Flows::new();
    flows.handshake();
    // A request head that never ends: many header lines, no blank line.
    let line =
        b"X-Filler: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\r\n";
    let mut seq = 1001u32;
    let first = b"GET / HTTP/1.1\r\nHost: example.com\r\n";
    flows.feed(Dir::ToServer, seq, PSH_ACK, first);
    seq = seq.saturating_add(u32::try_from(first.len()).unwrap_or(0));
    let mut sent = first.len();
    while sent <= MAX_BUFFERED_BYTES {
        assert!(
            flows
                .feed(Dir::ToServer, seq, PSH_ACK, line)
                .http_request
                .is_none()
        );
        seq = seq.saturating_add(u32::try_from(line.len()).unwrap_or(0));
        sent = sent.saturating_add(line.len());
    }
    // The head ends now, but the side was given up at the limit.
    assert!(
        flows
            .feed(Dir::ToServer, seq, PSH_ACK, b"\r\n")
            .http_request
            .is_none()
    );
    // The server side is still tracked.
    assert!(
        flows
            .feed(Dir::ToClient, 5001, PSH_ACK, RESPONSE)
            .http_response
            .is_some()
    );
    assert_eq!(flows.tracked(), 0);
}

#[test]
fn test_client_half_close_still_gets_the_response() {
    let mut flows = Flows::new();
    flows.handshake();
    flows.feed(Dir::ToServer, 1001, PSH_ACK, REQUEST);
    // The client closes its side before the server answers (`nc -N`, `shutdown(SHUT_WR)`).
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
    // Port reuse: a new connection with the same 4-tuple is parsed again.
    flows.handshake();
    assert!(
        flows
            .feed(Dir::ToServer, 1001, PSH_ACK, REQUEST)
            .http_request
            .is_some()
    );
}

#[test]
fn test_request_in_the_syn_is_parsed() {
    let mut flows = Flows::new();
    // TCP Fast Open: the request rides on the SYN.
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

    // The tail (low sequence number, after the wrap) first.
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
