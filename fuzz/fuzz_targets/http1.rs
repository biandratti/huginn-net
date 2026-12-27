//! The head of an HTTP/1 request or response.
#![no_main]

mod connection;
mod http;

use http::check_http;
use huginn_net_http::Http1Processor;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // Also what an analyzer does not send to this parser.
    let http1 = Http1Processor::new();
    let _ = http1.process_request(data);
    let _ = http1.process_response(data);

    check_http(data);
});
