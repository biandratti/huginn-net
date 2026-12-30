use huginn_net_http::Parsed;
use huginn_net_http::http;
use huginn_net_http::http2_parser::HTTP2_CONNECTION_PREFACE;
use huginn_net_http::http2_process::{
    Http2Processor, convert_http2_request_to_observable, convert_http2_response_to_observable,
    extract_traffic_classification, looks_like_http2_response,
};
use huginn_net_http::{http_common, http2_parser};

#[test]
fn test_http2_request_conversion() {
    // Create a mock HTTP/2 request
    let req = http2_parser::Http2Request {
        method: "GET".to_string(),
        path: "/test".to_string(),
        authority: Some("example.com".to_string()),
        scheme: Some("https".to_string()),
        version: http::Version::V20,
        headers: vec![],
        cookies: vec![],
        referer: None,
        stream_id: 1,
        frame_sequence: vec![],
        settings: http2_parser::Http2Settings::default(),
        malformed: Vec::new(),
        #[cfg(feature = "akamai")]
        akamai: None,
    };

    let observable = convert_http2_request_to_observable(req);

    assert_eq!(observable.p0f.version, http::Version::V20);
    assert_eq!(observable.method, Some("GET".to_string()));
    assert_eq!(observable.uri, Some("/test".to_string()));
    assert_eq!(observable.authority.as_deref(), Some("example.com"));
}

#[test]
fn test_http2_response_conversion() {
    let res = http2_parser::Http2Response {
        status: 200,
        version: http::Version::V20,
        headers: vec![],
        stream_id: 1,
        frame_sequence: vec![],
        server: Some("nginx/1.20".to_string()),
        content_type: Some("text/html".to_string()),
    };

    let observable = convert_http2_response_to_observable(res);

    assert_eq!(observable.p0f.version, http::Version::V20);
    assert_eq!(observable.status_code, Some(200));
    assert_eq!(observable.p0f.expsw, "nginx/1.20");
}

#[test]
fn test_params_for_http2_without_software() {
    let params = http_common::build_params(http::UNKNOWN_SOFTWARE, None);
    assert!(params.anonymous);
}

#[test]
fn test_params_for_http2_with_user_agent() {
    let notes = http_common::MatchedSignatureNotes { dishonest: false, generic: false };
    let params = http_common::build_params("Mozilla/5.0 HTTP/2.0", Some(notes));

    assert!(params.is_empty());
}

#[test]
fn test_params_for_http2_generic() {
    let notes = http_common::MatchedSignatureNotes { dishonest: false, generic: true };
    let params = http_common::build_params("Mozilla/5.0 HTTP/2.0", Some(notes));

    assert!(params.generic);
    assert!(!params.dishonest);
    assert!(!params.anonymous);
}

#[test]
fn test_params_for_http2_dishonest() {
    let notes = http_common::MatchedSignatureNotes { dishonest: true, generic: false };
    let params = http_common::build_params("Mozilla/5.0 HTTP/2.0", Some(notes));

    assert!(params.dishonest);
    assert!(!params.generic);
    assert!(!params.anonymous);
}

#[test]
fn test_can_process_request_detection() {
    let processor = Http2Processor::new();

    // Valid HTTP/2 request with preface
    let mut valid_data = HTTP2_CONNECTION_PREFACE.to_vec();
    valid_data.extend_from_slice(&[0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x01]);
    assert!(processor.can_process_request(&valid_data));

    // HTTP/1.1 request
    let http1_data = b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";
    assert!(!processor.can_process_request(http1_data));

    // Too short data
    let short_data = b"PRI * HTTP/2.0";
    assert!(!processor.can_process_request(short_data));

    // Invalid preface
    let invalid_preface = b"GET * HTTP/2.0\r\n\r\nSM\r\n\r\n";
    assert!(!processor.can_process_request(invalid_preface));
}

#[test]
fn test_can_process_response_detection() {
    let processor = Http2Processor::new();

    // Valid HTTP/2 response frame
    let valid_response = [
        0x00, 0x00, 0x04, // Length: 4
        0x01, // Type: HEADERS
        0x00, // Flags: 0
        0x00, 0x00, 0x00, 0x01, // Stream ID: 1
        0x00, 0x00, 0x00, 0x00, // Payload
    ];
    assert!(processor.can_process_response(&valid_response));

    // HTTP/1.1 response
    let http1_response = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
    assert!(!processor.can_process_response(http1_response));

    // Too short data
    let short_data = b"HTTP/2";
    assert!(!processor.can_process_response(short_data));

    // Invalid frame type
    let invalid_frame = [
        0x00, 0x00, 0x04, // Length: 4
        0xFF, // Type: Unknown (255)
        0x00, // Flags: 0
        0x00, 0x00, 0x00, 0x01, // Stream ID: 1
        0x00, 0x00, 0x00, 0x00, // Payload
    ];
    assert!(!processor.can_process_response(&invalid_frame));
}

#[test]
fn test_looks_like_http2_response_edge_cases() {
    // Valid frame types (0-10)
    for frame_type in 0..=10 {
        let frame = [
            0x00, 0x00, 0x04,       // Length: 4
            frame_type, // Type: variable
            0x00,       // Flags: 0
            0x00, 0x00, 0x00, 0x01, // Stream ID: 1
            0x00, 0x00, 0x00, 0x00, // Payload
        ];
        assert!(looks_like_http2_response(&frame), "Frame type {frame_type} should be valid");
    }

    // Invalid frame type (11+)
    let invalid_frame = [
        0x00, 0x00, 0x04, // Length: 4
        11,   // Type: Invalid
        0x00, // Flags: 0
        0x00, 0x00, 0x00, 0x01, // Stream ID: 1
        0x00, 0x00, 0x00, 0x00, // Payload
    ];
    assert!(!looks_like_http2_response(&invalid_frame));

    // Frame too large (exceeds default max frame size)
    let large_frame = [
        0x00, 0x40, 0x01, // Length: 16385 (> 16384)
        0x01, // Type: HEADERS
        0x00, // Flags: 0
        0x00, 0x00, 0x00, 0x01, // Stream ID: 1
    ];
    assert!(!looks_like_http2_response(&large_frame));

    // Maximum valid frame size
    let max_frame = [
        0x00, 0x40, 0x00, // Length: 16384 (exactly max)
        0x01, // Type: HEADERS
        0x00, // Flags: 0
        0x00, 0x00, 0x00, 0x01, // Stream ID: 1
    ];
    assert!(looks_like_http2_response(&max_frame));
}

#[test]
fn test_parse_http2_request_error_handling() {
    let processor = Http2Processor::new();

    // Invalid preface should return error
    let invalid_data = b"GET / HTTP/1.1\r\n\r\n";
    let result = processor.process_request(invalid_data);
    assert!(result.is_err());

    // Valid preface but no frames should return Ok(Parsed::Incomplete)
    let result = processor.process_request(HTTP2_CONNECTION_PREFACE);
    match result {
        Ok(Parsed::Incomplete) => {} // Expected
        Ok(Parsed::Complete(_)) => panic!("Should return None for preface without frames"),
        Err(e) => panic!("Should not error for valid preface: {e:?}"),
    }
}

#[test]
fn test_parse_http2_response_error_handling() {
    let processor = Http2Processor::new();

    // Empty data should return Ok(Parsed::Incomplete)
    let result = processor.process_response(&[]);
    match result {
        Ok(Parsed::Incomplete) => {} // Expected
        Ok(Parsed::Complete(_)) => panic!("Should return None for empty data"),
        Err(e) => panic!("Should not error for empty data: {e:?}"),
    }

    // Invalid frame should return error or None
    let invalid_frame = [0x00, 0x00, 0x01, 0xFF, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00];
    let result = processor.process_response(&invalid_frame);
    // Should handle gracefully (either error or None)
    match result {
        Ok(Parsed::Incomplete) => {} // Acceptable
        Err(_) => {}                 // Also acceptable
        Ok(Parsed::Complete(_)) => panic!("Should not return valid response for invalid frame"),
    }
}

#[test]
fn test_extract_traffic_classification() {
    // Test with Some value
    assert_eq!(extract_traffic_classification(Some("test")), "test");

    // Test with None
    assert_eq!(extract_traffic_classification(None), "???");
}

#[test]
fn test_conversion_functions_with_complex_data() {
    // Test request conversion with all fields
    let req = http2_parser::Http2Request {
        method: "POST".to_string(),
        path: "/api/test".to_string(),
        authority: Some("api.example.com:443".to_string()),
        scheme: Some("https".to_string()),
        version: http::Version::V20,
        headers: vec![http_common::HttpHeader {
            name: "content-type".to_string(),
            value: Some("application/json".to_string()),
            position: 0,
            source: http_common::HeaderSource::Http2Header,
        }],
        cookies: vec![http_common::HttpCookie {
            name: "session".to_string(),
            value: Some("abc123".to_string()),
            position: 1,
        }],
        referer: Some("https://example.com".to_string()),
        stream_id: 3,
        frame_sequence: vec![
            http2_parser::Http2FrameType::Settings,
            http2_parser::Http2FrameType::Headers,
            http2_parser::Http2FrameType::Data,
        ],
        settings: http2_parser::Http2Settings {
            header_table_size: Some(4096),
            enable_push: Some(false),
            max_concurrent_streams: Some(100),
            initial_window_size: Some(65535),
            max_frame_size: Some(16384),
            max_header_list_size: Some(8192),
        },
        malformed: Vec::new(),
        #[cfg(feature = "akamai")]
        akamai: None,
    };

    let observable = convert_http2_request_to_observable(req);

    assert_eq!(observable.method, Some("POST".to_string()));
    assert_eq!(observable.uri, Some("/api/test".to_string()));
    assert_eq!(observable.p0f.version, http::Version::V20);
    assert!(!observable.headers.is_empty());

    // Test response conversion with all fields
    let res = http2_parser::Http2Response {
        status: 201,
        version: http::Version::V20,
        headers: vec![
            http_common::HttpHeader {
                name: "server".to_string(),
                value: Some("nginx/1.20".to_string()),
                position: 0,
                source: http_common::HeaderSource::Http2Header,
            },
            http_common::HttpHeader {
                name: "content-type".to_string(),
                value: Some("text/html".to_string()),
                position: 1,
                source: http_common::HeaderSource::Http2Header,
            },
        ],
        stream_id: 5,
        frame_sequence: vec![
            http2_parser::Http2FrameType::Headers,
            http2_parser::Http2FrameType::Data,
        ],
        server: Some("nginx/1.20".to_string()),
        content_type: Some("text/html".to_string()),
    };

    let observable = convert_http2_response_to_observable(res);

    assert_eq!(observable.status_code, Some(201));
    assert_eq!(observable.p0f.version, http::Version::V20);
    assert!(!observable.headers.is_empty());
}

#[test]
fn signature_drops_user_agent_value_and_marks_optional_headers() {
    use crate::captures::{client_stream, connection_with_headers, request_pseudo_headers};
    use huginn_net_http::http2_parser::Http2Parser;
    use huginn_net_http::http2_process::parse_http2_request;

    // user-agent is in the signature without its value.
    let curl = match parse_http2_request(&client_stream("http2-curl-8.5.pcap"), &Http2Parser::new())
    {
        Ok(Parsed::Complete(req)) => req.p0f,
        other => panic!("{other:?}"),
    };
    let Some(ua) = curl.horder.iter().find(|h| h.name == "user-agent") else {
        panic!("user-agent missing from the signature");
    };
    assert_eq!(ua.value, None);

    // cache-control is optional, as in HTTP/1.
    let mut block = request_pseudo_headers();
    block.extend_from_slice(&[0x0f, 0x09, 0x08]); // cache-control (static index 24)
    block.extend_from_slice(b"no-cache");
    block.extend_from_slice(&[0x0f, 0x2b, 0x04]); // user-agent (static index 58)
    block.extend_from_slice(b"test");
    let observation =
        match parse_http2_request(&connection_with_headers(&block), &Http2Parser::new()) {
            Ok(Parsed::Complete(req)) => req.p0f,
            other => panic!("{other:?}"),
        };
    let Some(cache_control) = observation
        .horder
        .iter()
        .find(|h| h.name == "cache-control")
    else {
        panic!("cache-control missing from the signature");
    };
    assert!(cache_control.optional, "cache-control must be optional");
    assert_eq!(cache_control.value, None);
}

/// The signature of a request with the given `:authority` and headers.
fn request_signature(authority: Option<&str>, headers: &[(&str, &str)]) -> String {
    let headers = headers
        .iter()
        .enumerate()
        .map(|(position, (name, value))| {
            http_common::HttpHeader::new(
                name,
                Some(value),
                position,
                http_common::HeaderSource::Http2Header,
            )
        })
        .collect();
    convert_http2_request_to_observable(http2_parser::Http2Request {
        method: "GET".to_string(),
        path: "/".to_string(),
        authority: authority.map(str::to_string),
        scheme: Some("https".to_string()),
        version: http::Version::V20,
        headers,
        cookies: vec![],
        referer: None,
        stream_id: 1,
        frame_sequence: vec![],
        settings: http2_parser::Http2Settings::default(),
        malformed: Vec::new(),
        #[cfg(feature = "akamai")]
        akamai: None,
    })
    .p0f
    .to_string()
}

/// `:authority` carries the host in HTTP/2 (RFC 9113, 8.3.1).
#[test]
fn host_is_absent_only_without_authority_and_host() {
    let absent = "User-Agent,Connection,Accept,Accept-Encoding,Accept-Language,Accept-Charset,\
                  Keep-Alive";
    let host = [("host", "example.com")];
    assert_eq!(request_signature(Some("example.com"), &[]), format!("2::{absent}:???"));
    assert_eq!(request_signature(None, &host), format!("2:host:{absent}:???"));
    assert_eq!(request_signature(Some("example.com"), &host), format!("2:host:{absent}:???"));
    assert_eq!(request_signature(None, &[]), format!("2::Host,{absent}:???"));
}
