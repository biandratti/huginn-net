//! Every request of a connection.

use crate::connection::{Dir, Flows, PSH_ACK, REQUEST, RESPONSE, packet};
use huginn_net_http::http_process::{HttpFlows, MAX_BUFFERED_BYTES, ObservableHttpPackage};
use huginn_net_http::http2_parser::HTTP2_CONNECTION_PREFACE;
use huginn_net_http::{Http2Processor, Malformed, Parsed};
use pnet::packet::tcp::TcpFlags;

const START: u32 = 1001;

fn all_requests() -> Flows {
    let mut flows = Flows::new();
    flows.connections = HttpFlows::new(100).with_all_requests();
    flows
}

fn open() -> Flows {
    let mut flows = all_requests();
    flows.handshake();
    flows
}

fn uris(read: ObservableHttpPackage) -> Vec<String> {
    read.http_requests
        .into_iter()
        .filter_map(|request| request.uri)
        .collect()
}

fn size(data: &[u8]) -> u32 {
    u32::try_from(data.len()).unwrap_or_else(|e| panic!("too long: {e}"))
}

/// The URIs read from the client, and the errors.
fn read(flows: &mut Flows, segments: &[(u32, &[u8])]) -> (Vec<String>, Vec<String>) {
    let (mut requests, mut errors) = (Vec::new(), Vec::new());
    let ack = (u32::MAX / 2, &[][..]);
    for (sequence, data) in segments.iter().chain([&ack]) {
        match flows.try_packet(&packet(Dir::ToServer, *sequence, PSH_ACK, data)) {
            Ok(read) => requests.extend(uris(read)),
            Err(error) => errors.push(error.to_string()),
        }
    }
    (requests, errors)
}

fn segments(data: &[u8], size: usize) -> Vec<(u32, &[u8])> {
    (START..).step_by(size).zip(data.chunks(size)).collect()
}

/// Checks what is read of `data`, whatever its segments.
fn check(data: &[u8], uris: &[&str], error: Option<&str>) {
    for size in (1..100).chain([536, 1460, 60_000]) {
        let mut segments = segments(data, size);
        for order in ["in order", "each two swapped"] {
            let (requests, errors) = read(&mut open(), &segments);
            assert_eq!(requests, uris, "segments of {size} bytes, {order}");
            match (error, errors.as_slice()) {
                (None, []) => {}
                (Some(expected), [error]) if error.contains(expected) => {}
                _ => panic!("segments of {size} bytes, {order}: {errors:?}, not {error:?}"),
            }
            segments.chunks_exact_mut(2).for_each(|two| two.swap(0, 1));
        }
    }
}

fn get(uri: &str) -> Vec<u8> {
    format!("GET {uri} HTTP/1.1\r\nHost: a\r\n\r\n").into_bytes()
}

fn post(uri: &str, headers: &str, body: &[u8]) -> Vec<u8> {
    [format!("POST {uri} HTTP/1.1\r\nHost: a\r\n{headers}\r\n").as_bytes(), body].concat()
}

#[test]
fn test_only_the_first_request_by_default() {
    let mut flows = Flows::new();
    flows.handshake();
    let data = [get("/1"), get("/2")].concat();
    assert_eq!(read(&mut flows, &segments(&data, 20)).0, ["/1"]);
}

#[test]
fn test_requests_one_after_another() {
    check(&[get("/1"), get("/2"), get("/3")].concat(), &["/1", "/2", "/3"], None);
}

/// The bodies look like requests: they must not be read.
#[test]
fn test_bodies_are_skipped() {
    let body = get("/body");
    let length = body.len();
    let chunk = [format!("{length:x};a=b\r\n").as_bytes(), &body, b"\r\n"].concat();
    let trailers = b"0\r\nGET: /body HTTP/1.1\r\n\r\n";
    let chunks = [chunk.as_slice(), &chunk, trailers].concat();
    for post in [
        post("/2", &format!("Content-Length: {length}\r\n"), &body),
        post("/2", &format!("Content-Length: {length}, {length}\r\n"), &body),
        post("/2", "Content-Length: 0\r\n", b""),
        post("/2", "Transfer-Encoding: chunked\r\n", &chunks),
        post("/2", "Transfer-Encoding: gzip\r\ntransfer-encoding: Chunked\r\n", &chunks),
        // The chunks count, not the length (RFC 9112, 6.3).
        post("/2", "Content-Length: 5\r\nTransfer-Encoding: chunked\r\n", &chunks),
        // An empty line after the body (RFC 9112, 2.2).
        post("/2", &format!("Content-Length: {length}\r\n"), &[&body, &b"\r\n"[..]].concat()),
    ] {
        check(&[get("/1"), post, get("/3")].concat(), &["/1", "/2", "/3"], None);
    }
}

/// Where the next request starts is unknown: nothing else is read, and it is one error.
#[test]
fn test_a_body_without_a_known_end_is_an_error() {
    let old = b"POST /2 HTTP/1.0\r\nTransfer-Encoding: chunked\r\n\r\n";
    for (post, error) in [
        (post("/2", "Content-Length: +5\r\n", b"12345"), "Content-Length"),
        (post("/2", "Content-Length: \r\n", b""), "Content-Length"),
        (
            post("/2", "Content-Length: 5\r\nContent-Length: 6\r\n", b"12345"),
            "Content-Length",
        ),
        (post("/2", "Content-Length: 99999999999999999999\r\n", b""), "Content-Length"),
        (
            post("/2", "Transfer-Encoding: chunked, gzip\r\n", b"0\r\n\r\n"),
            "Transfer-Encoding",
        ),
        (old.to_vec(), "Transfer-Encoding"),
        (post("/2", "Content-Length : 5\r\n", b"12345"), "malformed header"),
        (post("/2", "Transfer-Encoding: chunked\r\n", b"\r\n"), "without a size"),
        (post("/2", "Transfer-Encoding: chunked\r\n", b"5x\r\n"), "broken size"),
        (
            post("/2", "Transfer-Encoding: chunked\r\n", b"1\r\nabc\r\n"),
            "longer than its size",
        ),
    ] {
        let data = [get("/1"), post, b"rest".to_vec()].concat();
        check(&data, &["/1", "/2"], Some(error));
    }
}

#[test]
fn test_a_broken_request_after_others_is_an_error() {
    check(
        &[get("/1"), b"GET /\x01 HTTP/1.1\r\n\r\n".to_vec()].concat(),
        &["/1"],
        Some("Failed"),
    );
    check(
        &[get("/1"), b"\x16\x03\x01\x00\x40".to_vec()].concat(),
        &["/1"],
        Some("Not a request"),
    );
    check(
        &[get("/1"), b"not a request\r\n".to_vec()].concat(),
        &["/1"],
        Some("Not a request"),
    );
    let long = [get("/1"), vec![b'a'; MAX_BUFFERED_BYTES + 1]].concat();
    let (requests, errors) = read(&mut open(), &segments(&long, 1460));
    assert_eq!(requests, ["/1"]);
    assert_eq!(errors.len(), 1, "{errors:?}");
    assert!(errors[0].contains("too large"), "{errors:?}");
}

/// Another protocol can follow them, and it is not a broken request. Or a request, if the server
/// refuses.
#[test]
fn test_requests_that_may_change_the_protocol() {
    let connect = b"CONNECT a:443 HTTP/1.1\r\nHost: a\r\n\r\n".to_vec();
    let websocket =
        b"GET /2 HTTP/1.1\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n".to_vec();
    for (request, uri, other) in [
        (&connect, "a:443", b"\x16\x03\x01\x00\x40"),
        (&websocket, "/2", b"\x82\x7e\x00\x7e\x00"),
    ] {
        let data = [&get("/1"), request.as_slice(), other].concat();
        check(&data, &["/1", uri], None);
        let data = [&get("/1"), request.as_slice(), &get("/3")].concat();
        check(&data, &["/1", uri, "/3"], None);
    }
}

/// Only the size of a body matters, not its bytes.
#[test]
fn test_a_body_that_was_not_captured() {
    let head = post("/1", "Content-Length: 5000000000\r\n", b"");
    let body = START.wrapping_add(size(&head));
    let next = body.wrapping_add(5_000_000_000u64 as u32);
    let mut packets = vec![(START, head.as_slice())];
    // Half a window at a time: 5 GB go round the sequence numbers.
    let data = [b'a'; 1000];
    let last = next.wrapping_sub(size(&data));
    let ends: Vec<u32> = (1..=9u32)
        .map(|i| body.wrapping_add(i.wrapping_mul(500_000_000)))
        .collect();
    packets.extend(ends.iter().map(|&end| (end, data.as_slice())));
    let request = get("/2");
    packets.extend([(last, data.as_slice()), (next, &request)]);
    assert_eq!(read(&mut open(), &packets), (vec!["/1".into(), "/2".into()], vec![]));
}

/// A request that was not captured hides the ones after it only until its place is given up.
#[test]
fn test_reading_goes_on_after_a_lost_request() {
    let mut flows = open();
    let first = get("/1");
    // The second one is lost.
    let mut sequence = START.wrapping_add(size(&first)).wrapping_add(size(REQUEST));
    let (mut requests, mut errors) = read(&mut flows, &[(START, &first)]);
    let count = MAX_BUFFERED_BYTES / REQUEST.len() + 10;
    for _ in 0..count {
        let (more, error) = read(&mut flows, &[(sequence, REQUEST)]);
        requests.extend(more);
        errors.extend(error);
        sequence = sequence.wrapping_add(size(REQUEST));
    }
    assert_eq!(errors.len(), 1, "{errors:?}");
    assert!(errors[0].contains("missing"), "{errors:?}");
    assert_eq!(requests.len(), 1 + 9, "{requests:?}");
}

#[test]
fn test_a_repeated_request_is_read_once() {
    let mut flows = open();
    let (first, second) = (get("/1"), get("/2"));
    let next = START.wrapping_add(size(&first));
    let both = [first.as_slice(), &second].concat();
    let packets = [(START, first.as_slice()), (START, &first), (START, &both), (next, &second)];
    assert_eq!(read(&mut flows, &packets).0, ["/1", "/2"]);
}

/// The connection was already open when the capture started.
#[test]
fn test_connections_without_a_syn() {
    let mut flows = all_requests();
    // The end of a body, and data of the server.
    assert_eq!(read(&mut flows, &[(500, b"abc\r\n")]).0, [""; 0]);
    let response = flows.feed(Dir::ToClient, 5001, PSH_ACK, RESPONSE);
    assert!(response.http_response.is_none());
    assert_eq!(flows.tracked(), 0);

    let mut request = packet(Dir::ToServer, 505, PSH_ACK, REQUEST);
    request[28..32].copy_from_slice(&9001u32.to_be_bytes());
    assert_eq!(uris(flows.feed_packet(&request)), ["/"]);
    let next = 505u32.wrapping_add(size(REQUEST));
    assert_eq!(uris(flows.feed(Dir::ToServer, next, PSH_ACK, &get("/2"))), ["/2"]);
    // From where the client expects it.
    let copy = flows.feed(Dir::ToClient, 8000, PSH_ACK, RESPONSE);
    assert!(copy.http_response.is_none());
    let response = flows.feed(Dir::ToClient, 9001, PSH_ACK, RESPONSE);
    assert!(response.http_response.is_some());

    let mut flows = Flows::new();
    assert_eq!(read(&mut flows, &[(505, REQUEST)]).0, [""; 0], "only with every request");
}

#[test]
fn test_the_flow_ends_with_the_connection() {
    let mut flows = open();
    let first = get("/1");
    let next = START.wrapping_add(size(&first));
    flows.feed(Dir::ToServer, START, PSH_ACK, &first);
    assert!(
        flows
            .feed(Dir::ToClient, 5001, PSH_ACK, RESPONSE)
            .http_response
            .is_some()
    );
    assert_eq!(flows.tracked(), 1);
    let last = flows.feed(Dir::ToServer, next, TcpFlags::FIN | PSH_ACK, &get("/2"));
    assert_eq!(uris(last), ["/2"]);
    assert_eq!(flows.tracked(), 0);
}

fn frame(kind: u8, flags: u8, stream: u8, payload: &[u8]) -> Vec<u8> {
    let length = size(payload).to_be_bytes();
    [&length[1..], &[kind, flags, 0, 0, 0, stream], payload].concat()
}

const DATA: u8 = 0;
const HEADERS: u8 = 1;
const SETTINGS: u8 = 4;
const PRIORITY: u8 = 2;
const WINDOW_UPDATE: u8 = 8;
#[cfg(feature = "akamai")]
const PUSH_PROMISE: u8 = 5;
const CONTINUATION: u8 = 9;
const END_HEADERS: u8 = 4;

/// `:method: GET`, and `:path` and `user-agent` added to the HPACK table.
const FIRST: &[u8] = b"\x82\x44\x02/1\x7a\x03one";
/// The same path and user agent, from the table.
const REPEATED: &[u8] = b"\x82\xbf\xbe";

fn http2(frames: &[Vec<u8>]) -> Vec<u8> {
    [HTTP2_CONNECTION_PREFACE, &frame(SETTINGS, 0, 0, &[]), &frames.concat()].concat()
}

#[test]
fn test_http2_requests_share_the_header_table() {
    let data = http2(&[
        frame(HEADERS, END_HEADERS, 1, FIRST),
        frame(HEADERS, END_HEADERS, 3, REPEATED),
        frame(DATA, 0, 1, b"\x00\x00\x03\x01\x04\x00\x00\x00\x05\x82\xbf\xbe"),
        // Trailers, which also change the table: `a: b`.
        frame(HEADERS, END_HEADERS, 1, b"\x40\x01a\x01b"),
        frame(HEADERS, 0, 5, b"\x82"),
        frame(CONTINUATION, END_HEADERS, 5, b"\xc0\xbf"),
    ]);
    check(&data, &["/1", "/1", "/1"], None);
    let mut flows = open();
    let read = flows.feed(Dir::ToServer, START, PSH_ACK, &data);
    let agents: Vec<_> = read
        .http_requests
        .iter()
        .map(|r| r.user_agent.as_deref())
        .collect();
    assert_eq!(agents, [Some("one"); 3]);
}

/// Broken SETTINGS are in the request that follows, with the number of their frame, whatever the
/// segments and the way to read.
#[test]
fn test_http2_malformed_settings_are_kept() {
    let malformed = |position, content: &[u8]| Malformed { position, content: content.to_vec() };
    let data = http2(&[
        frame(SETTINGS, 0, 0, b"\x00\x01\x00"),
        frame(HEADERS, 0, 1, b"\x82"),
        frame(CONTINUATION, END_HEADERS, 1, &FIRST[1..]),
        frame(DATA, 0, 1, b"a"),
        frame(SETTINGS, 0, 0, b"1234567"),
        frame(SETTINGS, 0, 0, b"8"),
        frame(HEADERS, END_HEADERS, 3, REPEATED),
        frame(HEADERS, END_HEADERS, 5, REPEATED),
        frame(SETTINGS, 0, 0, b"9"),
    ]);
    let first = vec![malformed(1, b"\x00\x01\x00")];
    let second = vec![malformed(5, b"1234567"), malformed(6, b"8")];
    for size in [1, 7, 20, data.len()] {
        let read = |mut flows: Flows| -> Vec<Vec<Malformed>> {
            flows.handshake();
            let read = segments(&data, size)
                .into_iter()
                .flat_map(|(sequence, data)| {
                    flows
                        .feed(Dir::ToServer, sequence, PSH_ACK, data)
                        .http_requests
                })
                .map(|request| request.malformed);
            read.collect()
        };
        assert_eq!(read(Flows::new()), std::slice::from_ref(&first), "segments of {size} bytes");
        let expected = [first.clone(), second.clone(), vec![]];
        assert_eq!(read(all_requests()), expected, "segments of {size} bytes");
    }
    match Http2Processor::new().process_request(&data) {
        Ok(Parsed::Complete(request)) => assert_eq!(request.malformed, first),
        other => panic!("not read: {other:?}"),
    }
}

/// WINDOW_UPDATE and PRIORITY too, on any stream. The valid ones are not there.
#[test]
fn test_http2_malformed_window_updates_and_priorities_are_kept() {
    let data = http2(&[
        frame(WINDOW_UPDATE, 0, 0, b"\x00\x00\x00\x01"),
        frame(WINDOW_UPDATE, 0, 1, b"123"),
        frame(PRIORITY, 0, 3, b"\x00\x00\x00\x00\x0f"),
        frame(PRIORITY, 0, 3, b"123456"),
        frame(HEADERS, END_HEADERS, 1, FIRST),
        frame(WINDOW_UPDATE, 0, 0, b""),
        frame(HEADERS, END_HEADERS, 3, REPEATED),
    ]);
    let malformed = |position, content: &[u8]| Malformed { position, content: content.to_vec() };
    let first = vec![malformed(2, b"123"), malformed(4, b"123456")];
    for size in [1, 7, 20, data.len()] {
        let mut flows = open();
        let read: Vec<_> = segments(&data, size)
            .into_iter()
            .flat_map(|(sequence, data)| {
                flows
                    .feed(Dir::ToServer, sequence, PSH_ACK, data)
                    .http_requests
            })
            .map(|request| request.malformed)
            .collect();
        assert_eq!(read, [first.clone(), vec![malformed(6, b"")]], "segments of {size} bytes");
    }
    match Http2Processor::new().process_request(&data) {
        Ok(Parsed::Complete(request)) => assert_eq!(request.malformed, first),
        other => panic!("not read: {other:?}"),
    }
}

/// They are not kept without a limit when no request follows.
#[test]
fn test_http2_malformed_settings_are_bounded() {
    let mut data = http2(&[frame(HEADERS, END_HEADERS, 1, FIRST)]);
    for _ in 0..2000 {
        data.extend(frame(SETTINGS, 0, 0, b"1"));
    }
    let (requests, errors) = read(&mut open(), &segments(&data, 1460));
    assert_eq!(requests, ["/1"]);
    assert_eq!(errors.len(), 1, "{errors:?}");
}

/// A server can allow frames larger than 16384 bytes. Only their header is needed.
#[test]
fn test_http2_large_data_frames_are_skipped() {
    let data = http2(&[
        frame(HEADERS, END_HEADERS, 1, FIRST),
        frame(DATA, 0, 1, &[b'a'; 100_000]),
        frame(HEADERS, END_HEADERS, 3, REPEATED),
    ]);
    let (requests, errors) = read(&mut open(), &segments(&data, 1460));
    assert_eq!((requests.len(), errors.len()), (2, 0));
}

#[test]
fn test_http2_errors() {
    let first = frame(HEADERS, END_HEADERS, 1, FIRST);
    let after = frame(HEADERS, END_HEADERS, 5, REPEATED);
    // A table entry that does not exist, a block without `:path`, a table of more than 64 KB, and a
    // frame inside a header block.
    for broken in [
        frame(HEADERS, END_HEADERS, 3, b"\xfe"),
        frame(HEADERS, END_HEADERS, 3, b"\x82"),
        frame(HEADERS, END_HEADERS, 3, b"\x3f\xe2\xff\x03\x82\xbf\xbe"),
        [frame(HEADERS, 0, 3, b"\x82"), frame(DATA, 0, 3, b"")].concat(),
    ] {
        check(&http2(&[first.clone(), broken, after.clone()]), &["/1"], Some("Failed"));
    }
    // A header block that never ends.
    let mut endless = vec![first, frame(HEADERS, 0, 3, b"\x82")];
    endless.extend(vec![frame(CONTINUATION, 0, 3, &[0x82; 10_000]); 4]);
    let (requests, errors) = read(&mut open(), &segments(&http2(&endless), 1460));
    assert_eq!(requests, ["/1"]);
    assert_eq!(errors.len(), 1, "{errors:?}");
}

/// The connection goes on as HTTP/2 (RFC 7540, 3.2).
#[test]
fn test_upgrade_to_http2() {
    let upgrade = b"GET /0 HTTP/1.1\r\nConnection: Upgrade\r\nUpgrade: h2c\r\n\r\n".to_vec();
    let data = [upgrade, http2(&[frame(HEADERS, END_HEADERS, 3, FIRST)])].concat();
    check(&data, &["/0", "/1"], None);
}

/// The Akamai fingerprint in the requests.
#[cfg(feature = "akamai")]
mod akamai {
    use super::*;
    use huginn_net_http::extract_akamai_fingerprint_from_bytes;

    /// The URI and the fingerprint of each request.
    fn read(mut flows: Flows, segments: &[(u32, &[u8])]) -> Vec<(String, Option<String>)> {
        flows.handshake();
        let read = segments.iter().flat_map(|(sequence, data)| {
            flows
                .feed(Dir::ToServer, *sequence, PSH_ACK, data)
                .http_requests
        });
        read.map(|request| {
            let akamai = request.akamai.map(|akamai| akamai.to_string());
            (request.uri.unwrap_or_default(), akamai)
        })
        .collect()
    }

    fn requests(akamai: &[Option<&str>]) -> Vec<(String, Option<String>)> {
        akamai
            .iter()
            .map(|akamai| ("/1".to_string(), akamai.map(str::to_string)))
            .collect()
    }

    /// `data` has two requests, the first one with `akamai`, whatever the segments, their order and the
    /// way to read.
    fn check(data: &[u8], akamai: Option<&str>) {
        for size in (1..60).chain([1460, 60_000]) {
            let mut segments = segments(data, size);
            for _ in ["in order", "each two swapped"] {
                assert_eq!(read(Flows::new(), &segments), requests(&[akamai]), "{size} bytes");
                assert_eq!(read(all_requests(), &segments), requests(&[akamai, None]), "{size}");
                segments
                    .chunks_exact_mut(2)
                    .for_each(|pair| pair.swap(0, 1));
            }
        }
        match Http2Processor::new().process_request(data) {
            Ok(Parsed::Complete(request)) => {
                assert_eq!(request.akamai.map(|akamai| akamai.to_string()).as_deref(), akamai);
            }
            other => panic!("not read: {other:?}"),
        }
        let alone = match extract_akamai_fingerprint_from_bytes(data) {
            Ok(Parsed::Complete(alone)) => Some(alone.akamai.to_string()),
            Ok(Parsed::Incomplete) => panic!("incomplete"),
            Err(_) => None,
        };
        assert_eq!(alone.as_deref(), akamai, "the same as on its own");
    }

    fn connection(frames: &[Vec<u8>]) -> Vec<u8> {
        [HTTP2_CONNECTION_PREFACE, &frames.concat()].concat()
    }

    fn settings() -> Vec<u8> {
        frame(SETTINGS, 0, 0, b"\x00\x03\x00\x00\x00\x64\x00\x02\x00\x00\x00\x00")
    }

    fn window_update() -> Vec<u8> {
        frame(WINDOW_UPDATE, 0, 0, b"\x00\x00\x00\x09")
    }

    fn priority() -> Vec<u8> {
        frame(PRIORITY, 0, 3, b"\x00\x00\x00\x00\xc8")
    }

    #[test]
    fn test_only_the_first_request_has_it() {
        let data = connection(&[
            settings(),
            window_update(),
            priority(),
            frame(HEADERS, 0, 1, b"\x82"),
            frame(CONTINUATION, END_HEADERS, 1, &FIRST[1..]),
            // Not in the fingerprint: it is after the first request.
            settings(),
            priority(),
            frame(HEADERS, END_HEADERS, 3, REPEATED),
        ]);
        check(&data, Some("3:100;2:0|9|3:0:0:201|m,p"));
    }

    /// The request is read too, without a fingerprint that would be wrong.
    #[test]
    fn test_no_fingerprint_if_a_frame_is_missing_or_broken() {
        let requests =
            [frame(HEADERS, END_HEADERS, 1, FIRST), frame(HEADERS, END_HEADERS, 3, REPEATED)]
                .concat();
        let with = |frames: &[Vec<u8>]| [connection(frames), requests.clone()].concat();
        check(&with(&[settings()]), Some("3:100;2:0|00|0|m,p"));
        check(&with(&[]), None);
        check(&with(&[window_update()]), None);
        check(&with(&[frame(SETTINGS, 0, 0, b"1"), window_update()]), None);
        check(&with(&[settings(), frame(WINDOW_UPDATE, 0, 0, b"1")]), None);
        check(&with(&[settings(), frame(PRIORITY, 0, 3, b"1")]), None);
    }

    /// Its header block is decoded once, with the HPACK table of the connection: here the name of
    /// `:path` comes from a block before it.
    #[test]
    fn test_the_header_block_is_decoded_once() {
        let promise = b"\x00\x00\x00\x02\x44\x02/1";
        let data = connection(&[
            settings(),
            frame(PUSH_PROMISE, END_HEADERS, 1, promise),
            frame(HEADERS, END_HEADERS, 1, b"\x82\xbe"),
        ]);
        let expected = requests(&[Some("3:100;2:0|00|0|m,p")]);
        assert_eq!(read(Flows::new(), &segments(&data, 1460)), expected);
    }

    /// A name that is not UTF-8 has no place in the order.
    #[test]
    fn test_no_fingerprint_if_a_pseudo_header_is_not_utf8() {
        let broken = [FIRST, b"\x00\x02:\xff\x01a"].concat();
        let data = connection(&[
            settings(),
            frame(HEADERS, END_HEADERS, 1, &broken),
            frame(HEADERS, END_HEADERS, 3, REPEATED),
        ]);
        check(&data, None);
    }

    #[test]
    fn test_http1_has_none() {
        assert_eq!(read(all_requests(), &segments(&get("/1"), 1460)), requests(&[None]));
    }

    /// The frames before a request that never comes are not kept without a limit.
    #[test]
    fn test_the_frames_kept_are_bounded() {
        let few = vec![priority(); 100].concat();
        let data = |priorities: &[u8]| {
            [
                &connection(&[settings()])[..],
                priorities,
                &frame(HEADERS, END_HEADERS, 1, FIRST),
            ]
            .concat()
        };
        let read = |data: &[u8]| super::read(&mut open(), &segments(data, 1460));
        assert_eq!(read(&data(&few)), (vec!["/1".to_string()], vec![]));
        let (requests, errors) = read(&data(&few.repeat(50)));
        assert_eq!((requests.len(), errors.len()), (0, 1), "{errors:?}");
    }
}
