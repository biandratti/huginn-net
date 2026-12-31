//! Requests of real browsers and curl (`pcap/http2-*.pcap`).

use crate::captures::{client_stream, connection_with_headers, request_pseudo_headers};
use huginn_net_http::Parsed;
use huginn_net_http::http2_parser::{Http2ParseError, Http2Parser};

struct Client {
    pcap: &'static str,
    user_agent: &'static str,
    headers: usize,
}

const CLIENTS: &[Client] = &[
    Client { pcap: "http2-curl-8.5.pcap", user_agent: "curl/8.5.0", headers: 2 },
    Client {
        pcap: "http2-chrome-157.pcap",
        user_agent: "HeadlessChrome/157.0.0.0",
        headers: 13,
    },
    Client {
        pcap: "http2-chromium-156.pcap",
        user_agent: "HeadlessChrome/156.0.0.0",
        headers: 13,
    },
    Client { pcap: "http2-firefox-159.pcap", user_agent: "Firefox/159.0", headers: 10 },
];

#[test]
fn p0f_parser_reads_real_browser_requests() {
    for client in CLIENTS {
        let request = match Http2Parser::new().parse_request(&client_stream(client.pcap)) {
            Ok(Parsed::Complete(request)) => request,
            other => panic!("{}: {other:?}", client.pcap),
        };
        assert_eq!(request.method, "GET", "{}", client.pcap);
        assert_eq!(request.path.as_deref(), Some("/"), "{}", client.pcap);
        assert_eq!(request.authority.as_deref(), Some("localhost:8443"), "{}", client.pcap);
        let ua = request
            .headers
            .iter()
            .find(|h| h.name == "user-agent")
            .and_then(|h| h.value.as_deref())
            .unwrap_or_default();
        assert!(ua.contains(client.user_agent), "{}: {ua}", client.pcap);
        assert_eq!(request.headers.len(), client.headers, "{}", client.pcap);
    }
}

#[test]
fn p0f_parser_does_not_share_hpack_state_between_connections() {
    let parser = Http2Parser::new();

    // Connection A inserts `x-secret: aaa` at dynamic index 62.
    let mut block_a = request_pseudo_headers();
    block_a.extend_from_slice(&[0x40, 0x08]);
    block_a.extend_from_slice(b"x-secret");
    block_a.push(0x03);
    block_a.extend_from_slice(b"aaa");
    match parser.parse_request(&connection_with_headers(&block_a)) {
        Ok(Parsed::Complete(request)) => {
            assert!(request.headers.iter().any(|h| h.name == "x-secret"));
        }
        other => panic!("connection A: {other:?}"),
    }

    // Connection B references index 62 with an empty table: it must fail, not see A's entry.
    let mut block_b = request_pseudo_headers();
    block_b.push(0xbe);
    match parser.parse_request(&connection_with_headers(&block_b)) {
        Err(Http2ParseError::HpackDecodingFailed) => {}
        other => panic!("connection B must fail to decode, got {other:?}"),
    }
}

/// One client of `tests/snapshots/akamai_real_clients.json`: the complete Akamai fingerprint of
/// a capture, hand-maintained.
#[cfg(feature = "akamai")]
#[derive(serde::Deserialize)]
struct AkamaiClient {
    name: String,
    pcap: String,
    expected_fingerprint: AkamaiExpected,
}

#[cfg(feature = "akamai")]
#[derive(serde::Deserialize)]
struct AkamaiExpected {
    signature: String,
    settings: Vec<String>,
    window_update: Option<u32>,
    priority_frames_count: usize,
    pseudo_header_order: Vec<String>,
}

#[cfg(feature = "akamai")]
fn akamai_clients() -> Vec<AkamaiClient> {
    let path = "tests/snapshots/akamai_real_clients.json";
    let data = std::fs::read_to_string(path).unwrap_or_else(|e| panic!("read {path}: {e}"));
    serde_json::from_str(&data).unwrap_or_else(|e| panic!("parse {path}: {e}"))
}

/// `(pcap, fingerprint)` of every real client.
#[cfg(feature = "akamai")]
fn akamai_signatures() -> Vec<(String, String)> {
    akamai_clients()
        .into_iter()
        .map(|client| (client.pcap, client.expected_fingerprint.signature))
        .collect()
}

#[cfg(feature = "akamai")]
#[test]
fn akamai_golden_snapshots_of_real_clients() {
    use huginn_net_http::akamai_extractor::extract_akamai_fingerprint_from_bytes;

    let clients = akamai_clients();
    assert_eq!(clients.len(), CLIENTS.len(), "one snapshot per capture");
    for AkamaiClient { name, pcap, expected_fingerprint: expected } in clients {
        let actual = match extract_akamai_fingerprint_from_bytes(&client_stream(&pcap)) {
            Ok(Parsed::Complete(parsed)) => parsed.akamai,
            other => panic!("{name}: {other:?}"),
        };
        let settings: Vec<String> = actual.settings.iter().map(ToString::to_string).collect();
        let pseudo_headers: Vec<String> = actual
            .pseudo_header_order
            .iter()
            .map(ToString::to_string)
            .collect();
        assert_eq!(actual.to_string(), expected.signature, "{name}: signature");
        assert_eq!(settings, expected.settings, "{name}: settings");
        assert_eq!(actual.window_update, expected.window_update, "{name}: window update");
        assert_eq!(
            actual.priority_frames.len(),
            expected.priority_frames_count,
            "{name}: priority frames"
        );
        assert_eq!(pseudo_headers, expected.pseudo_header_order, "{name}: pseudo-header order");
    }
}

#[cfg(feature = "akamai")]
#[test]
fn akamai_fingerprint_is_the_same_when_headers_continue() {
    use crate::captures::split_first_headers;
    use huginn_net_http::akamai_extractor::extract_akamai_fingerprint_from_bytes;

    // A client may send the header block as HEADERS + CONTINUATION (RFC 9113 section 4.3),
    // split anywhere, even inside a pseudo-header. Pseudo-headers come first, so the first 48
    // bytes of the block cover them in every client.
    for (pcap, expected) in &akamai_signatures() {
        let stream = client_stream(pcap);
        let splits: Vec<Vec<u8>> = (1..=48)
            .map_while(|cut| split_first_headers(&stream, cut))
            .collect();
        assert!(!splits.is_empty(), "{pcap}");
        for split in splits {
            match extract_akamai_fingerprint_from_bytes(&split) {
                Ok(Parsed::Complete(parsed)) => {
                    assert_eq!(parsed.akamai.to_string(), *expected, "{pcap}")
                }
                other => panic!("{pcap}: {other:?}"),
            }
        }
    }
}

/// Offsets where each frame of a client stream ends.
#[cfg(feature = "akamai")]
fn frame_ends(bytes: &[u8]) -> Vec<usize> {
    let mut ends = Vec::new();
    let mut pos = huginn_net_http::http2_parser::HTTP2_CONNECTION_PREFACE.len();
    while let Some(&[l0, l1, l2]) = bytes.get(pos..).and_then(|rest| rest.first_chunk::<3>()) {
        let length = usize::from(l0) << 16 | usize::from(l1) << 8 | usize::from(l2);
        pos = pos.saturating_add(9).saturating_add(length);
        ends.push(pos.min(bytes.len()));
    }
    ends
}

/// Feeds `bytes` to the reader in pieces that end at `cuts`.
#[cfg(feature = "akamai")]
fn incremental(bytes: &[u8], cuts: &[usize]) -> Option<String> {
    use huginn_net_http::akamai_reader::AkamaiReader;

    let mut reader = AkamaiReader::new();
    let mut start = 0usize;
    for &end in cuts.iter().chain(std::iter::once(&bytes.len())) {
        if end <= start {
            continue;
        }
        if let Err(e) = reader.add_bytes(&bytes[start..end]) {
            panic!("add_bytes failed after {end} bytes: {e}");
        }
        start = end;
    }
    reader.parsed().map(|parsed| parsed.akamai.to_string())
}

#[cfg(feature = "akamai")]
#[test]
fn incremental_extractor_gives_the_same_result_when_frames_arrive_separately() {
    for (pcap, expected) in &akamai_signatures() {
        let bytes = client_stream(pcap);
        let ends = frame_ends(&bytes);
        // SETTINGS and WINDOW_UPDATE in one read, the request in the next: browsers write them
        // as two TLS records.
        let Some(&before_headers) = ends.get(1) else {
            panic!("{pcap}: fewer than two frames");
        };
        let cases: [(&str, Vec<usize>); 3] = [
            ("settings and window update, then the request", vec![before_headers]),
            ("byte by byte", (1..bytes.len()).collect()),
            ("one read per frame", ends),
        ];
        for (how, cuts) in cases {
            assert_eq!(
                incremental(&bytes, &cuts).as_deref(),
                Some(expected.as_str()),
                "{pcap}: {how}"
            );
        }
    }
}

#[cfg(feature = "akamai")]
#[test]
fn incremental_extractor_waits_for_the_end_of_a_continued_header_block() {
    use crate::captures::split_first_headers;

    for (pcap, expected) in &akamai_signatures() {
        let stream = client_stream(pcap);
        let Some(split) = split_first_headers(&stream, 10) else {
            panic!("{pcap}: header block shorter than 10 bytes");
        };
        // Every frame in its own read: HEADERS without END_HEADERS arrives alone.
        let ends = frame_ends(&split);
        assert_eq!(incremental(&split, &ends).as_deref(), Some(expected.as_str()), "{pcap}");
    }
}
