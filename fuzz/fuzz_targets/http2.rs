//! The start of an HTTP/2 connection.
#![no_main]

mod connection;
mod http;

use http::check_http;
use huginn_net_http::akamai_extractor::extract_akamai_fingerprint;
use huginn_net_http::{
    HTTP2_CONNECTION_PREFACE, Http2FingerprintExtractor, Http2Frame, Http2FrameType, Http2Parser,
    Http2Processor,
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
    data.chunks(size)
        .find_map(|piece| extractor.add_bytes(piece).transpose())?
        .ok()
        .map(|akamai| akamai.fingerprint)
}

fn fingerprint(frames: &[Http2Frame]) -> Option<String> {
    let akamai = extract_akamai_fingerprint(frames).ok()?;
    Some(akamai.fingerprint)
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
    let _ = http2.process_request(data);
    let _ = http2.process_response(data);

    let (frames, _) = Http2Parser::new().parse_frames(data);
    let akamai = fingerprint(&frames);
    assert_eq!(received(data, data.len().max(1)), akamai);
    assert_eq!(fingerprint(&with_continuations(&frames)), akamai);
    // Known error: a second preface is skipped if it arrives in another read.
    let preface = HTTP2_CONNECTION_PREFACE;
    let prefaces = data
        .windows(preface.len())
        .filter(|bytes| bytes == &preface);
    if prefaces.count() <= usize::from(data.starts_with(preface)) {
        assert_eq!(received(data, 7), akamai);
    }

    // Known error: a second header block, such as trailers, counts if it is in the same segment.
    let is_headers = |frame: &&Http2Frame| frame.frame_type == Http2FrameType::Headers;
    if frames.iter().filter(is_headers).count() <= 1 {
        check_http(data);
    }
});
