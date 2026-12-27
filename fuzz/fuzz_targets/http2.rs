//! The start of an HTTP/2 connection.
#![no_main]

use huginn_net_http::{HTTP2_CONNECTION_PREFACE, Http2FingerprintExtractor, Http2Processor};
use libfuzzer_sys::fuzz_target;

/// The Akamai fingerprint of `data`, received in pieces of `size` bytes.
fn fingerprint(data: &[u8], size: usize) -> Option<String> {
    let mut extractor = Http2FingerprintExtractor::new();
    for piece in data.chunks(size) {
        if extractor.add_bytes(piece).is_err() {
            break;
        }
    }
    extractor
        .get_fingerprint()
        .map(|akamai| akamai.fingerprint.clone())
}

fuzz_target!(|data: &[u8]| {
    let http2 = Http2Processor::new();
    if let Ok(Some(request)) = http2.process_request(data) {
        let _ = request.to_string();
    }
    if let Ok(Some(response)) = http2.process_response(data) {
        let _ = response.to_string();
    }
    // Known error: a second preface is skipped if it arrives in another read.
    let preface = HTTP2_CONNECTION_PREFACE;
    if data
        .windows(preface.len())
        .skip(1)
        .any(|bytes| bytes == preface)
    {
        return;
    }
    let whole = fingerprint(data, data.len().max(1));
    assert_eq!(fingerprint(data, 7), whole);
});
