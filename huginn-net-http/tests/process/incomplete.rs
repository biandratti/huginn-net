//! Requests and responses half read when their connection ended.

use crate::connection::{Dir, Flows, PSH_ACK, REQUEST, RESPONSE, packet};
use huginn_net_http::http_process::HttpFlows;
use huginn_net_http::http2_parser::HTTP2_CONNECTION_PREFACE;
use pnet::packet::tcp::TcpFlags;

type Sent<'a> = (Dir, u32, u8, &'a [u8]);

const SETTINGS: &[u8] = &[0, 0, 0, 4, 0, 0, 0, 0, 0];
/// `:method: GET`, `:scheme: https`, `:path: /`.
const HTTP2_REQUEST: &[u8] = &[0, 0, 3, 1, 5, 0, 0, 0, 1, 0x82, 0x87, 0x84];
/// `:status: 200`.
const HTTP2_RESPONSE: &[u8] = &[0, 0, 1, 1, 4, 0, 0, 0, 1, 0x88];

fn client(data: &[u8]) -> Sent<'_> {
    (Dir::ToServer, 1001, PSH_ACK, data)
}

fn server(data: &[u8]) -> Sent<'_> {
    (Dir::ToClient, 5001, PSH_ACK, data)
}

/// The messages incomplete when the packets end their connection, and at the end of the capture.
fn ends(connections: HttpFlows, packets: &[Sent<'_>]) -> (u64, u64) {
    let mut flows = Flows::new();
    flows.connections = connections;
    flows.handshake();
    for (dir, seq, flags, payload) in packets {
        flows.feed(*dir, *seq, *flags, payload);
    }
    let ended = flows.connections.take_counts();
    flows.connections.finish(&flows.processors);
    let open = flows.connections.take_counts();
    assert_eq!(flows.connections.take_counts().incomplete, 0, "counted once");
    (ended.incomplete, open.incomplete)
}

fn incomplete(packets: &[Sent<'_>]) -> (u64, u64) {
    ends(HttpFlows::new(100), packets)
}

fn incomplete_of_all(packets: &[Sent<'_>]) -> (u64, u64) {
    ends(HttpFlows::new(100).with_all_requests(), packets)
}

fn after(data: &[u8]) -> u32 {
    let size = u32::try_from(data.len()).unwrap_or_else(|e| panic!("too long: {e}"));
    1001u32.wrapping_add(size)
}

#[test]
fn test_whole_messages_are_not_counted() {
    let fin = (Dir::ToServer, after(REQUEST), TcpFlags::FIN, [].as_slice());
    assert_eq!(incomplete(&[]), (0, 0));
    assert_eq!(incomplete(&[client(REQUEST)]), (0, 0), "the response did not start");
    assert_eq!(incomplete(&[client(REQUEST), server(RESPONSE)]), (0, 0));
    assert_eq!(incomplete(&[client(REQUEST), fin, server(RESPONSE)]), (0, 0));
    assert_eq!(incomplete_of_all(&[client(REQUEST), server(RESPONSE)]), (0, 0));
}

#[test]
fn test_every_way_to_end_is_counted() {
    let half = client(&REQUEST[..20]);
    let end = |dir, flags| (dir, 1021, flags, [].as_slice());
    assert_eq!(incomplete(&[half]), (0, 1), "end of the capture");
    assert_eq!(incomplete(&[half, end(Dir::ToServer, TcpFlags::RST)]), (1, 0));
    assert_eq!(incomplete(&[half, end(Dir::ToClient, TcpFlags::RST)]), (1, 0));
    assert_eq!(incomplete(&[half, end(Dir::ToServer, TcpFlags::FIN)]), (1, 0));
    assert_eq!(
        incomplete(&[half, end(Dir::ToClient, TcpFlags::FIN)]),
        (0, 1),
        "the client may send"
    );
    assert_eq!(
        incomplete(&[half, (Dir::ToServer, 9000, TcpFlags::SYN, &[])]),
        (1, 0),
        "new SYN"
    );
    // The FIN brings the rest.
    let rest = (Dir::ToServer, 1021, TcpFlags::FIN | PSH_ACK, &REQUEST[20..]);
    assert_eq!(incomplete(&[half, rest]), (0, 0));
}

#[test]
fn test_responses_are_counted() {
    let half = server(&RESPONSE[..20]);
    let reset = (Dir::ToClient, 5021, TcpFlags::RST, [].as_slice());
    assert_eq!(incomplete(&[client(REQUEST), half]), (0, 1));
    assert_eq!(incomplete(&[client(REQUEST), half, reset]), (1, 0));
    assert_eq!(incomplete(&[client(&REQUEST[..20]), half, reset]), (2, 0), "both");
    let interim = server(b"HTTP/1.1 100 Continue\r\n\r\n");
    assert_eq!(incomplete(&[client(REQUEST), interim]), (0, 1), "the final one is missing");
}

#[test]
fn test_only_what_is_http_for_certain_is_counted() {
    assert_eq!(incomplete(&[client(b"GET /a")]), (0, 0));
    assert_eq!(incomplete(&[client(b"\x16\x03\x01\x00")]), (0, 0));
    let second = (Dir::ToServer, 1021, PSH_ACK, &REQUEST[20..]);
    assert_eq!(incomplete(&[second]), (0, 0), "the first packet is missing");
    assert_eq!(incomplete(&[client(REQUEST), server(&[0, 0, 0, 4, 0])]), (0, 0));
}

#[test]
fn test_http2_messages_are_counted_from_their_headers() {
    let opening = [HTTP2_CONNECTION_PREFACE, SETTINGS].concat();
    let request = [&opening, HTTP2_REQUEST].concat();
    assert_eq!(incomplete(&[client(&opening)]), (0, 0), "no request started");
    assert_eq!(incomplete(&[client(&request[..request.len() - 1])]), (0, 1));
    assert_eq!(incomplete(&[client(&request)]), (0, 0));
    // HEADERS without END_HEADERS.
    let mut open = request.clone();
    open[opening.len() + 4] = 1;
    assert_eq!(incomplete(&[client(&open)]), (0, 1));

    let response = [SETTINGS, HTTP2_RESPONSE].concat();
    assert_eq!(incomplete(&[client(&request), server(SETTINGS)]), (0, 0), "no response started");
    assert_eq!(incomplete(&[client(&request), server(&response[..18])]), (0, 1));
    assert_eq!(incomplete(&[client(&request), server(&response)]), (0, 0));
}

#[test]
fn test_every_request_of_a_connection_is_counted() {
    let next = after(REQUEST);
    let second = (Dir::ToServer, next, PSH_ACK, &REQUEST[..20]);
    assert_eq!(incomplete_of_all(&[client(REQUEST), second]), (0, 1));
    assert_eq!(incomplete(&[client(REQUEST), second]), (0, 0), "only the first is read");
    // A body half read: its request was reported.
    let post = b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 10\r\n\r\nabc";
    assert_eq!(incomplete_of_all(&[client(post)]), (0, 0));

    let request = [HTTP2_CONNECTION_PREFACE, SETTINGS, HTTP2_REQUEST].concat();
    let mut new = HTTP2_REQUEST.to_vec();
    new[8] = 3;
    let next = after(&request);
    let half = |frame| (Dir::ToServer, next, PSH_ACK, frame);
    assert_eq!(incomplete_of_all(&[client(&request), half(&new[..10])]), (0, 1));
    let trailers = half(&HTTP2_REQUEST[..10]);
    assert_eq!(incomplete_of_all(&[client(&request), trailers]), (0, 0), "trailers");
    let data = half(&[0, 0, 9, 0, 0, 0, 0, 0, 1, 7]);
    assert_eq!(incomplete_of_all(&[client(&request), data]), (0, 0), "a body");
}

/// A part never arrives, and too much follows it: an error, as for a request.
#[test]
fn test_response_with_a_missing_part_is_an_error() {
    let errors = |start: &[u8]| {
        let mut flows = Flows::new();
        flows.handshake();
        flows.feed(Dir::ToServer, 1001, PSH_ACK, REQUEST);
        flows.feed(Dir::ToClient, 5001, PSH_ACK, start);
        let mut errors = Vec::new();
        for seq in (5100..45_000).step_by(1400) {
            let read = flows
                .try_packet(&packet(Dir::ToClient, seq, PSH_ACK, &[b'x'; 1400]))
                .unwrap_or_else(|e| panic!("processing failed: {e}"));
            errors.extend(read.error.map(|e| e.to_string()));
        }
        flows.connections.finish(&flows.processors);
        assert_eq!(flows.connections.take_counts().incomplete, 0, "it is counted as an error");
        errors
    };
    let missing = errors(&RESPONSE[..20]);
    assert!(
        matches!(&missing[..], [e] if e.contains("Part of an HTTP response")),
        "{missing:?}"
    );
    assert!(errors(&[]).is_empty(), "it may be another protocol");
}
