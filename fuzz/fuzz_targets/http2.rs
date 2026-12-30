//! The start of an HTTP/2 connection.
#![no_main]

mod connection;
mod http;

use http::check_http;
use huginn_net_http::akamai_extractor::extract_akamai_fingerprint;
use huginn_net_http::{
    Http2FingerprintExtractor, Http2Frame, Http2FrameType, Http2Parser, Http2Processor, Parsed,
};
use libfuzzer_sys::fuzz_target;

/// Frame types and flags (RFC 9113, sections 6.2 and 6.10).
const HEADERS: u8 = 0x01;
const CONTINUATION: u8 = 0x09;
const END_HEADERS: u8 = 0x04;
const PADDED: u8 = 0x08;
const PRIORITY: u8 = 0x20;

/// The Akamai fingerprint of `data`, received in pieces of `size` bytes.
fn received(data: &[u8], size: usize) -> Option<String> {
    let mut extractor = Http2FingerprintExtractor::new();
    let mut akamai = None;
    for piece in data.chunks(size) {
        if let Parsed::Complete(fingerprint) = extractor.add_bytes(piece).ok()? {
            akamai = Some(fingerprint.to_string());
        }
    }
    akamai
}

fn fingerprint(frames: &[Http2Frame]) -> Option<String> {
    match extract_akamai_fingerprint(frames) {
        Ok(Parsed::Complete(akamai)) => Some(akamai.to_string()),
        Ok(Parsed::Incomplete) | Err(_) => None,
    }
}

/// The same frames, with half of each HEADERS in a CONTINUATION.
fn with_continuations(frames: &[Http2Frame]) -> Vec<Http2Frame> {
    let split = |frame: &Http2Frame| {
        if frame.frame_type != Http2FrameType::Headers || frame.flags & (PADDED | PRIORITY) != 0 {
            return vec![frame.clone()];
        }
        let (start, end) = frame.payload.split_at(frame.payload.len() / 2);
        let part = |kind, flags, payload: &[u8]| {
            Http2Frame::new(kind, flags, frame.stream_id, payload.to_vec())
        };
        vec![
            part(HEADERS, frame.flags & !END_HEADERS, start),
            part(CONTINUATION, frame.flags & END_HEADERS, end),
        ]
    };
    frames.iter().flat_map(split).collect()
}

fuzz_target!(|data: &[u8]| {
    // Also what an analyzer does not send to this parser.
    let http2 = Http2Processor::new();
    let request = http2.process_request(data);
    let _ = http2.process_response(data);

    let (frames, _) = Http2Parser::new().parse_frames(data);
    let akamai = fingerprint(&frames);
    assert_eq!(received(data, data.len().max(1)), akamai);
    if let Ok(Parsed::Complete(request)) = request {
        assert_eq!(request.akamai.map(|akamai| akamai.to_string()), akamai);
    }
    assert_eq!(fingerprint(&with_continuations(&frames)), akamai);
    assert_eq!(received(data, 7), akamai);
    check_http(data);
});
