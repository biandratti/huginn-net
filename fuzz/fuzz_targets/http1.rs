//! The head of an HTTP/1 request or response.
#![no_main]

use huginn_net_http::Http1Processor;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let http1 = Http1Processor::new();
    if let Ok(Some(request)) = http1.process_request(data) {
        let _ = request.to_string();
    }
    if let Ok(Some(response)) = http1.process_response(data) {
        let _ = response.to_string();
    }
});
