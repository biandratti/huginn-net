//! The start of an HTTP/2 connection.
#![no_main]

mod connection;
mod http;

use http::check_http;
use huginn_net_http::akamai_extractor::extract_akamai_fingerprint;
use huginn_net_http::{
    AkamaiReader, Http2Frame, Http2FrameType, Http2Parser, Http2Processor, Parsed, ParsedAkamai,
};
use libfuzzer_sys::fuzz_target;

/// Frame types and flags (RFC 9113, sections 6.2 and 6.10).
const HEADERS: u8 = 0x01;
const CONTINUATION: u8 = 0x09;
const END_HEADERS: u8 = 0x04;
const PADDED: u8 = 0x08;
const PRIORITY: u8 = 0x20;

/// What the reader gives for `data`, received in pieces of `size` bytes.
fn received(data: &[u8], size: usize) -> Option<ParsedAkamai> {
    let mut reader = AkamaiReader::new();
    let mut found = None;
    for piece in data.chunks(size) {
        if let Parsed::Complete(parsed) = reader.add_bytes(piece).ok()? {
            found = Some(parsed);
        }
    }
    found
}

fn fingerprint(frames: &[Http2Frame]) -> Option<ParsedAkamai> {
    match extract_akamai_fingerprint(frames) {
        Ok(Parsed::Complete(parsed)) => Some(parsed),
        Ok(Parsed::Incomplete) | Err(_) => None,
    }
}

/// The same frames, with half of each HEADERS in a CONTINUATION. Not on stream 0: it is not a
/// request, and one more frame before the request changes the positions in `malformed`.
fn with_continuations(frames: &[Http2Frame]) -> Vec<Http2Frame> {
    let split = |frame: &Http2Frame| {
        if frame.frame_type != Http2FrameType::Headers
            || frame.stream_id == 0
            || frame.flags & (PADDED | PRIORITY) != 0
        {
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
    let parsed = fingerprint(&frames);
    assert_eq!(received(data, data.len().max(1)), parsed);
    if let Ok(Parsed::Complete(request)) = request {
        assert_eq!(request.akamai.as_ref(), parsed.as_ref().map(|parsed| &parsed.akamai));
        if let Some(parsed) = &parsed {
            assert_eq!(request.malformed, parsed.malformed);
        }
    }
    assert_eq!(fingerprint(&with_continuations(&frames)), parsed);
    assert_eq!(received(data, 7), parsed);
    check_http(data);
});
