//! Fingerprints published in the paper that defines the format:
//! "Passive Fingerprinting of HTTP/2 Clients", Shuster and Segal, Akamai, Blackhat EU 2017.
//!
//! Paper: https://blackhat.com/docs/eu-17/materials/eu-17-Shuster-Passive-Fingerprinting-Of-HTTP2-Clients-wp.pdf
//!
//! `tests/snapshots/akamai_paper_cases.json` holds the values as the paper prints them, with the
//! place of each one in `source`. The paper gives no captures, so each test builds the frames a
//! client with those values sends, and the extractor must give the paper's fingerprint.
//!
//! The paper does not give every part for every client, and nothing is invented to fill them:
//! - no pseudo-header order (Edge, OkHttp, Firefox for Android, nghttp2): `pseudo_header_order`
//!   is null. The test still sends a request, because there is no fingerprint without one, and
//!   compares the three parts the paper prints.
//! - only the pseudo-header order (Safari, Jetty): `settings` is null. The test sends a SETTINGS
//!   frame, because there is no fingerprint without one, and compares the order.

use huginn_net_http::{Http2Frame, HuginnNetHttpError, extract_akamai_fingerprint};
use serde::Deserialize;

#[derive(Deserialize)]
struct PaperCase {
    name: String,
    source: String,
    /// `None` when the paper names the client without a User-Agent.
    user_agent: Option<String>,
    /// SETTINGS parameters as `[id, value]`, in the order sent. `None` when the paper does not
    /// give them.
    settings: Option<Vec<(u16, u32)>>,
    /// `None` when the client sends no WINDOW_UPDATE frame.
    window_update: Option<u32>,
    priorities: Vec<Priority>,
    /// `m`, `a`, `s`, `p` separated by commas, as in the fingerprint. `None` when the paper does
    /// not give it.
    pseudo_header_order: Option<String>,
    /// The parts the paper prints: the whole fingerprint, its first three parts, or the
    /// pseudo-header order alone.
    expected_fingerprint: String,
}

/// A PRIORITY frame as the paper's fingerprint writes it: the weight is 1 to 256.
#[derive(Deserialize)]
struct Priority {
    stream_id: u32,
    exclusive: u8,
    depends_on: u32,
    weight: u16,
}

const SETTINGS: u8 = 0x4;
const WINDOW_UPDATE: u8 = 0x8;
const PRIORITY: u8 = 0x2;
const HEADERS: u8 = 0x1;
const END_STREAM_AND_HEADERS: u8 = 0x5;

fn load_paper_cases() -> Vec<PaperCase> {
    let path = "tests/snapshots/akamai_paper_cases.json";
    let data = std::fs::read_to_string(path).unwrap_or_else(|e| panic!("read {path}: {e}"));
    serde_json::from_str(&data).unwrap_or_else(|e| panic!("parse {path}: {e}"))
}

/// Order of the request's pseudo-headers when the paper gives none. It is not compared.
const ANY_ORDER: &str = "m,p,s,a";

/// SETTINGS parameters when the paper gives none. They are not compared.
const ANY_SETTINGS: &[(u16, u32)] = &[(3, 100)];

/// HPACK block of a GET request with its pseudo-headers in the order of the case (RFC 7541).
fn request_block(case: &PaperCase) -> Vec<u8> {
    let mut block = Vec::new();
    let order = case.pseudo_header_order.as_deref().unwrap_or(ANY_ORDER);
    for pseudo_header in order.split(',') {
        match pseudo_header {
            "m" => block.push(0x82), // :method GET, static table index 2
            "p" => block.push(0x84), // :path /, index 4
            "s" => block.push(0x87), // :scheme https, index 7
            "a" => {
                // :authority (name index 1) with a literal value, not indexed
                let authority = b"http2.some.site";
                block.push(0x01);
                block.push(u8::try_from(authority.len()).unwrap_or_else(|e| panic!("{e}")));
                block.extend_from_slice(authority);
            }
            other => panic!("{}: unknown pseudo-header {other:?}", case.name),
        }
    }
    block
}

/// The frames a client with the values of `case` sends, up to its first request.
fn connection_start(case: &PaperCase) -> Vec<Http2Frame> {
    let settings: Vec<u8> = case
        .settings
        .as_deref()
        .unwrap_or(ANY_SETTINGS)
        .iter()
        .flat_map(|(id, value)| [id.to_be_bytes().to_vec(), value.to_be_bytes().to_vec()].concat())
        .collect();
    let mut frames = vec![Http2Frame::new(SETTINGS, 0, 0, settings)];
    if let Some(increment) = case.window_update {
        frames.push(Http2Frame::new(WINDOW_UPDATE, 0, 0, increment.to_be_bytes().to_vec()));
    }
    let mut last_stream = 0;
    for priority in &case.priorities {
        // On the wire: E (1 bit) + stream dependency (31 bits), then the weight minus one.
        let Some(weight) = priority
            .weight
            .checked_sub(1)
            .and_then(|w| u8::try_from(w).ok())
        else {
            panic!("{}: weight {} is not 1 to 256", case.name, priority.weight);
        };
        let dependency = priority.depends_on | (u32::from(priority.exclusive) << 31);
        let mut payload = dependency.to_be_bytes().to_vec();
        payload.push(weight);
        frames.push(Http2Frame::new(PRIORITY, 0, priority.stream_id, payload));
        last_stream = last_stream.max(priority.stream_id);
    }
    // The request goes on the next client stream after the ones PRIORITY reserved.
    let request_stream = last_stream.saturating_add(1) | 1;
    frames.push(Http2Frame::new(
        HEADERS,
        END_STREAM_AND_HEADERS,
        request_stream,
        request_block(case),
    ));
    frames
}

#[test]
fn test_paper_fingerprints() {
    let cases = load_paper_cases();
    assert!(!cases.is_empty());
    for case in cases {
        let user_agent = case
            .user_agent
            .as_deref()
            .unwrap_or("no User-Agent in the paper");
        let context = format!("{} ({user_agent}; {})", case.name, case.source);
        let frames = connection_start(&case);
        let fingerprint = match extract_akamai_fingerprint(&frames) {
            Ok(fingerprint) => fingerprint.fingerprint,
            Err(e) => panic!("{context}: {e}"),
        };
        let Some((three_parts, order)) = fingerprint.rsplit_once('|') else {
            panic!("{context}: {fingerprint}");
        };
        // Only what the paper prints is compared.
        let compared = match (&case.settings, &case.pseudo_header_order) {
            (Some(_), Some(_)) => fingerprint.as_str(),
            (Some(_), None) => three_parts,
            (None, Some(_)) => order,
            (None, None) => panic!("{context}: the case has nothing to compare"),
        };
        assert_eq!(compared, case.expected_fingerprint, "{context}");
    }
}

#[test]
fn test_paper_fingerprints_need_the_request() {
    // The paper's last part is the pseudo-header order: without the request there is no
    // fingerprint, not one that ends early.
    for case in load_paper_cases() {
        let mut frames = connection_start(&case);
        frames.pop();
        let result = extract_akamai_fingerprint(&frames);
        assert!(matches!(result, Err(HuginnNetHttpError::NoRequestHeaders)), "{}", case.name);
    }
}
