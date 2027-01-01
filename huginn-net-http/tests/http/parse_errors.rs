//! What the errors of the parsers say.

use huginn_net_http::{
    HTTP2_CONNECTION_PREFACE, Http1Processor, Http2Processor, HuginnNetHttpError, Parsed,
};

/// HEADERS whose header block is the index 0, which HPACK does not allow (RFC 7541, 6.1).
const BROKEN_HEADERS: [u8; 10] = [0, 0, 1, 1, 4, 0, 0, 0, 1, 0x80];

fn error<T>(result: Result<Parsed<T>, HuginnNetHttpError>) -> String {
    match result {
        Err(error) => error.to_string(),
        Ok(_) => panic!("broken data was parsed"),
    }
}

#[test]
fn test_an_error_says_what_was_being_read() {
    let (http1, http2) = (Http1Processor::new(), Http2Processor::new());
    let http2_request = [HTTP2_CONNECTION_PREFACE, &BROKEN_HEADERS].concat();
    for (message, error) in [
        ("HTTP/1.x request", error(http1.process_request(b"GET\r\n\r\n"))),
        ("HTTP/1.x response", error(http1.process_response(b"HTTP/1.1 abc\r\n\r\n"))),
        ("HTTP/2 request", error(http2.process_request(&http2_request))),
        ("HTTP/2 response", error(http2.process_response(&BROKEN_HEADERS))),
    ] {
        assert!(error.contains(&format!("Failed to parse {message}: ")), "{error}");
    }
}
