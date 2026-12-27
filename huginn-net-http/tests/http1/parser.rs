#[cfg(feature = "p0f-request")]
use huginn_net_http::HTTP2_CONNECTION_PREFACE;
#[cfg(any(feature = "p0f-request", feature = "p0f-response"))]
use huginn_net_http::HuginnNetHttpError;
use huginn_net_http::Parsed;
use huginn_net_http::http;
#[cfg(any(feature = "p0f-request", feature = "p0f-response"))]
use huginn_net_http::http_process::HttpProcessors;
use huginn_net_http::http1_parser::{Http1Config, Http1ParseError, Http1Parser};

fn unwrap_parser_result<T>(result: Result<Parsed<T>, Http1ParseError>) -> T {
    match result {
        Ok(Parsed::Complete(value)) => value,
        Ok(Parsed::Incomplete) => {
            panic!("The data is incomplete")
        }
        Err(e) => {
            panic!("Parser failed with error: {e}")
        }
    }
}

fn assert_incomplete<T>(result: Result<Parsed<T>, Http1ParseError>) {
    match result {
        Ok(Parsed::Incomplete) => {}
        Ok(Parsed::Complete(_)) => panic!("Expected incomplete data"),
        Err(e) => panic!("Expected incomplete data but got error: {e}"),
    }
}

#[test]
fn test_parse_simple_request() {
    let parser = Http1Parser::new();
    let data = b"GET /path HTTP/1.1\r\nHost: example.com\r\nUser-Agent: test\r\n\r\n";

    let request = unwrap_parser_result(parser.parse_request(data));
    assert_eq!(request.method, "GET");
    assert_eq!(request.uri, "/path");
    assert_eq!(request.version, http::Version::V11);
    assert_eq!(request.headers.len(), 2);
    assert_eq!(request.host, Some("example.com".to_string()));
    assert_eq!(request.user_agent, Some("test".to_string()));
}

#[test]
fn test_parse_request_with_cookies() {
    let parser = Http1Parser::new();
    let data = b"GET / HTTP/1.1\r\nHost: example.com\r\nCookie: name1=value1; name2=value2\r\n\r\n";

    let request = unwrap_parser_result(parser.parse_request(data));
    assert_eq!(request.cookies.len(), 2);
    assert_eq!(request.cookies[0].name, "name1");
    assert_eq!(request.cookies[0].value, Some("value1".to_string()));
    assert_eq!(request.cookies[1].name, "name2");
    assert_eq!(request.cookies[1].value, Some("value2".to_string()));
}

#[test]
fn test_parse_request_with_referer() {
    let parser = Http1Parser::new();
    let data = b"GET /page HTTP/1.1\r\nHost: example.com\r\nReferer: https://google.com/search\r\nUser-Agent: test-browser\r\n\r\n";

    let request = unwrap_parser_result(parser.parse_request(data));
    assert_eq!(request.method, "GET");
    assert_eq!(request.uri, "/page");
    assert_eq!(request.host, Some("example.com".to_string()));
    assert_eq!(request.referer, Some("https://google.com/search".to_string()));
    assert_eq!(request.user_agent, Some("test-browser".to_string()));
}

#[test]
fn test_parse_request_without_referer() {
    let parser = Http1Parser::new();
    let data = b"GET /page HTTP/1.1\r\nHost: example.com\r\nUser-Agent: test-browser\r\n\r\n";

    let request = unwrap_parser_result(parser.parse_request(data));
    assert_eq!(request.method, "GET");
    assert_eq!(request.uri, "/page");
    assert_eq!(request.host, Some("example.com".to_string()));
    assert_eq!(request.referer, None);
    assert_eq!(request.user_agent, Some("test-browser".to_string()));
}

#[test]
fn test_cookie_and_referer_stay_in_headers_at_their_place() {
    let parser = Http1Parser::new();
    let data = b"GET /page HTTP/1.1\r\nHost: example.com\r\nCookie: session=abc123\r\nReferer: https://google.com\r\nUser-Agent: test-browser\r\nAccept: text/html\r\n\r\n";

    let request = unwrap_parser_result(parser.parse_request(data));

    // The parsed copies.
    assert_eq!(request.cookies.len(), 1);
    assert_eq!(request.cookies[0].name, "session");
    assert_eq!(request.cookies[0].value, Some("abc123".to_string()));
    assert_eq!(request.referer, Some("https://google.com".to_string()));

    let headers: Vec<(&str, Option<&str>, usize)> = request
        .headers
        .iter()
        .map(|h| (h.name.as_str(), h.value.as_deref(), h.position))
        .collect();
    assert_eq!(
        headers,
        [
            ("Host", Some("example.com"), 0),
            ("Cookie", Some("session=abc123"), 1),
            ("Referer", Some("https://google.com"), 2),
            ("User-Agent", Some("test-browser"), 3),
            ("Accept", Some("text/html"), 4),
        ]
    );
}

#[test]
fn test_parse_response() {
    let parser = Http1Parser::new();
    let data = b"HTTP/1.1 200 OK\r\nServer: nginx\r\nContent-Type: text/html\r\n\r\n";

    let response = unwrap_parser_result(parser.parse_response(data));
    assert_eq!(response.version, http::Version::V11);
    assert_eq!(response.status_code, 200);
    assert_eq!(response.reason_phrase, "OK");
    assert_eq!(response.server, Some("nginx".to_string()));
    assert_eq!(response.content_type, Some("text/html".to_string()));
}

#[test]
fn test_incomplete_request() {
    let parser = Http1Parser::new();
    let data = b"GET /path HTTP/1.1\r\nHost: example.com";

    assert_incomplete(parser.parse_request(data));
}

#[test]
fn test_malformed_request_line() {
    let parser = Http1Parser::new();
    let data = b"INVALID REQUEST LINE\r\n\r\n";

    let result = parser.parse_request(data);
    assert!(result.is_err());
}

#[test]
fn test_header_order_preservation() {
    let parser = Http1Parser::new();
    let data = b"GET / HTTP/1.1\r\nZ-Header: first\r\nA-Header: second\r\nM-Header: third\r\n\r\n";

    let result = unwrap_parser_result(parser.parse_request(data));

    assert_eq!(result.headers[0].name, "Z-Header");
    assert_eq!(result.headers[0].position, 0);
    assert_eq!(result.headers[1].name, "A-Header");
    assert_eq!(result.headers[1].position, 1);
    assert_eq!(result.headers[2].name, "M-Header");
    assert_eq!(result.headers[2].position, 2);
}

#[test]
fn test_duplicate_headers_keep_their_spelling() {
    let parser = Http1Parser::new();
    let data = b"GET / HTTP/1.1\r\nHost: example.com\r\nHOST: example2.com\r\n\r\n";

    let result = unwrap_parser_result(parser.parse_request(data));

    let names: Vec<&str> = result.headers.iter().map(|h| h.name.as_str()).collect();
    assert_eq!(names, vec!["Host", "HOST"]);
    assert_eq!(result.host.as_deref(), Some("example.com"));
}

// ========== SECURITY TESTS ==========

/// HTTP has no limit for these (RFC 9110, 5.4, and RFC 9112, 3): all are fingerprints.
#[test]
fn test_long_heads_are_read() {
    let parser = Http1Parser::new();
    let long = "a".repeat(20_000);
    let many: String = (0..1000).map(|i| format!("X-{i}: {i}\r\n")).collect();
    for (uri, lines, headers) in [
        (format!("/{long}"), "Host: a\r\n".to_string(), 1),
        ("/".to_string(), format!("Host: a\r\nCookie: a={long}\r\n"), 2),
        ("/".to_string(), many.clone(), 1000),
    ] {
        let data = format!("GET {uri} HTTP/1.1\r\n{lines}\r\n");
        let request = unwrap_parser_result(parser.parse_request(data.as_bytes()));
        assert_eq!(request.uri, uri);
        assert_eq!(request.headers.len(), headers);
    }
    let data = format!("HTTP/1.1 200 OK\r\nSet-Cookie: a={long}\r\n{many}\r\n");
    let response = unwrap_parser_result(parser.parse_response(data.as_bytes()));
    assert_eq!(response.headers.len(), 1001);
}

#[test]
fn test_header_value_outside_utf8_is_kept() {
    let parser = Http1Parser::new();

    // Latin-1 `e` with acute accent: legal obs-text (RFC 9110 section 5.5), not UTF-8.
    let data = b"GET / HTTP/1.1\r\nHost: example.com\r\nUser-Agent: caf\xe9/1.0\r\n\r\n";

    let request = unwrap_parser_result(parser.parse_request(data));
    assert_eq!(request.user_agent.as_deref(), Some("caf\u{fffd}/1.0"));
    let names: Vec<&str> = request.headers.iter().map(|h| h.name.as_str()).collect();
    assert_eq!(names, ["Host", "User-Agent"]);
}

#[test]
fn test_empty_data() {
    let parser = Http1Parser::new();

    assert_incomplete(parser.parse_request(b""));
    assert_incomplete(parser.parse_response(b""));
}

#[test]
fn test_only_request_line() {
    let parser = Http1Parser::new();

    // No headers, no empty line
    let data = b"GET / HTTP/1.1";
    assert_incomplete(parser.parse_request(data));

    // With CRLF but no empty line
    let data = b"GET / HTTP/1.1\r\n";
    assert_incomplete(parser.parse_request(data));
}

#[test]
fn test_different_line_endings() {
    let parser = Http1Parser::new();

    // Test with LF only (Unix style)
    let data_lf = b"GET / HTTP/1.1\nHost: example.com\n\n";
    let result_lf = unwrap_parser_result(parser.parse_request(data_lf));
    assert_eq!(result_lf.method, "GET");

    // Test with CRLF (Windows/HTTP standard)
    let data_crlf = b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";
    let result_crlf = unwrap_parser_result(parser.parse_request(data_crlf));
    assert_eq!(result_crlf.method, "GET");
}

#[test]
fn test_malformed_headers() {
    let parser = Http1Parser::new();

    // Header without colon (non-strict mode)
    let data = b"GET / HTTP/1.1\r\nMalformed Header Without Colon\r\nHost: example.com\r\n\r\n";
    let result = unwrap_parser_result(parser.parse_request(data));
    let names: Vec<&str> = result.headers.iter().map(|h| h.name.as_str()).collect();
    assert_eq!(names, vec!["Host"]);

    // Header with empty name
    let data = b"GET / HTTP/1.1\r\n: empty-name\r\nHost: example.com\r\n\r\n";
    let result = unwrap_parser_result(parser.parse_request(data));
    let names: Vec<&str> = result.headers.iter().map(|h| h.name.as_str()).collect();
    assert_eq!(names, vec!["Host"]);
}

#[test]
fn test_strict_parsing_mode() {
    let config = Http1Config { strict_parsing: true, ..Default::default() };
    let parser = Http1Parser::with_config(config);

    // Malformed header should fail in strict mode
    let data = b"GET / HTTP/1.1\r\nMalformed Header Without Colon\r\n\r\n";
    let result = parser.parse_request(data);
    assert!(result.is_err());

    if let Err(Http1ParseError::MalformedHeader(header)) = result {
        assert_eq!(header, "Malformed Header Without Colon");
    } else {
        panic!("Expected MalformedHeader error");
    }
}

#[test]
fn test_invalid_methods() {
    let parser = Http1Parser::new();

    // Not an RFC 9110 token: empty, or split by spaces.
    let invalid_methods = ["", "G E T", "GE\"T"];

    for method in invalid_methods {
        let data = format!("{method} / HTTP/1.1\r\nHost: example.com\r\n\r\n");
        let result = parser.parse_request(data.as_bytes());
        assert!(result.is_err(), "Method '{method}' should be invalid");
    }
}

#[test]
fn test_any_token_is_a_method() {
    let parser = Http1Parser::new();

    // Unregistered, custom and lowercase methods are client signals, not errors.
    for method in ["PURGE", "SEARCH", "QUERY", "get", "X-SCAN"] {
        let data = format!("{method} / HTTP/1.1\r\nHost: example.com\r\n\r\n");
        let result = unwrap_parser_result(parser.parse_request(data.as_bytes()));
        assert_eq!(result.method, method);
    }
}

#[test]
fn test_valid_extended_methods() {
    let parser = Http1Parser::new();

    let valid_methods = ["PROPFIND", "PROPPATCH", "MKCOL", "COPY", "MOVE", "LOCK", "UNLOCK"];

    for method in valid_methods {
        let data = format!("{method} / HTTP/1.1\r\nHost: example.com\r\n\r\n");
        let result = unwrap_parser_result(parser.parse_request(data.as_bytes()));
        assert_eq!(result.method, method);
    }
}

#[test]
fn test_invalid_http_versions() {
    let parser = Http1Parser::new();

    let invalid_versions = ["HTTP/2.0", "HTTP/0.9", "HTTP/1.2", "HTTP/1", "HTTP", "1.1"];

    for version in invalid_versions {
        let data = format!("GET / {version}\r\nHost: example.com\r\n\r\n");
        let result = parser.parse_request(data.as_bytes());
        assert!(result.is_err(), "Version '{version}' should be invalid");
    }
}

#[test]
fn test_invalid_status_codes() {
    let parser = Http1Parser::new();

    let invalid_codes = ["abc", "999999", "", "-1", "1.5"];

    for code in invalid_codes {
        let data = format!("HTTP/1.1 {code} OK\r\nServer: test\r\n\r\n");
        let result = parser.parse_response(data.as_bytes());
        assert!(result.is_err(), "Status code '{code}' should be invalid");
    }
}

#[test]
fn test_edge_case_status_lines() {
    let parser = Http1Parser::new();

    // Status line without reason phrase
    let data = b"HTTP/1.1 404\r\nServer: test\r\n\r\n";
    let result = unwrap_parser_result(parser.parse_response(data));
    assert_eq!(result.status_code, 404);
    assert_eq!(result.reason_phrase, "");

    // Status line with spaces in reason phrase
    let data = b"HTTP/1.1 404 Not Found Here\r\nServer: test\r\n\r\n";
    let result = unwrap_parser_result(parser.parse_response(data));
    assert_eq!(result.status_code, 404);
    assert_eq!(result.reason_phrase, "Not Found Here");
}

#[test]
fn test_cookie_parsing_edge_cases() {
    let parser = Http1Parser::new();

    let cookie_test_cases = vec![
        ("", 0),                               // Empty cookie header
        ("name=value", 1),                     // Simple cookie
        ("name=", 1),                          // Empty value
        ("name", 1),                           // No value
        ("name=value; other=test", 2),         // Multiple cookies
        ("  name  =  value  ; other=test", 2), // Whitespace handling
        ("name=value;", 1),                    // Trailing semicolon
        (";name=value", 1),                    // Leading semicolon
        ("name=value;;other=test", 2),         // Double semicolon
        ("name=value; ; other=test", 2),       // Empty cookie between
    ];

    for (cookie_str, expected_count) in cookie_test_cases {
        let data = format!("GET / HTTP/1.1\r\nHost: example.com\r\nCookie: {cookie_str}\r\n\r\n");
        let result = unwrap_parser_result(parser.parse_request(data.as_bytes()));
        assert_eq!(result.cookies.len(), expected_count, "Failed for cookie: '{cookie_str}'");
    }
}

#[test]
fn test_parse_cookies_direct() {
    let parser = Http1Parser::new();

    let test_cases = vec![
        ("", 0),
        ("name=value", 1),
        ("name=", 1),
        ("name", 1),
        ("name=value; other=test", 2),
        ("  name  =  value  ", 1),
        ("name=value;", 1),
        (";name=value", 1),
        ("name=value;;other=test", 2),
    ];

    for (cookie_str, expected_count) in test_cases {
        let cookies = parser.parse_cookies(cookie_str);
        assert_eq!(cookies.len(), expected_count, "Failed for case: '{cookie_str}'");

        match cookie_str {
            "" => {
                assert!(cookies.is_empty());
            }
            "name=value" => {
                assert_eq!(cookies[0].name, "name");
                assert_eq!(cookies[0].value, Some("value".to_string()));
                assert_eq!(cookies[0].position, 0);
            }
            "name=" => {
                assert_eq!(cookies[0].name, "name");
                assert_eq!(cookies[0].value, Some("".to_string()));
                assert_eq!(cookies[0].position, 0);
            }
            "name" => {
                assert_eq!(cookies[0].name, "name");
                assert_eq!(cookies[0].value, None);
                assert_eq!(cookies[0].position, 0);
            }
            "name=value; other=test" => {
                assert_eq!(cookies[0].name, "name");
                assert_eq!(cookies[0].value, Some("value".to_string()));
                assert_eq!(cookies[0].position, 0);
                assert_eq!(cookies[1].name, "other");
                assert_eq!(cookies[1].value, Some("test".to_string()));
                assert_eq!(cookies[1].position, 1);
            }
            "  name  =  value  " => {
                assert_eq!(cookies[0].name, "name");
                assert_eq!(cookies[0].value, Some("value".to_string()));
                assert_eq!(cookies[0].position, 0);
            }
            "name=value;" => {
                assert_eq!(cookies[0].name, "name");
                assert_eq!(cookies[0].value, Some("value".to_string()));
                assert_eq!(cookies[0].position, 0);
            }
            ";name=value" => {
                assert_eq!(cookies[0].name, "name");
                assert_eq!(cookies[0].value, Some("value".to_string()));
                assert_eq!(cookies[0].position, 0);
            }
            "name=value;;other=test" => {
                assert_eq!(cookies[0].name, "name");
                assert_eq!(cookies[0].value, Some("value".to_string()));
                assert_eq!(cookies[0].position, 0);
                assert_eq!(cookies[1].name, "other");
                assert_eq!(cookies[1].value, Some("test".to_string()));
                assert_eq!(cookies[1].position, 1);
            }
            _ => {}
        }
    }
}

#[test]
fn test_parse_cookies_rfc6265_compliance() {
    let parser = Http1Parser::new();

    // RFC 6265 examples - HTTP/1.x single cookie header format
    let rfc_cases = vec![
        (
            "session_id=abc123; user_id=456; theme=dark; lang=en",
            vec![
                ("session_id", Some("abc123")),
                ("user_id", Some("456")),
                ("theme", Some("dark")),
                ("lang", Some("en")),
            ],
        ),
        (
            "token=xyz; secure; httponly",
            vec![("token", Some("xyz")), ("secure", None), ("httponly", None)],
        ),
    ];

    for (cookie_str, expected_cookies) in rfc_cases {
        let cookies = parser.parse_cookies(cookie_str);
        assert_eq!(cookies.len(), expected_cookies.len(), "Failed for RFC case: '{cookie_str}'");

        for (i, (expected_name, expected_value)) in expected_cookies.iter().enumerate() {
            assert_eq!(cookies[i].name, *expected_name);
            assert_eq!(cookies[i].value, expected_value.map(|v| v.to_string()));
            assert_eq!(cookies[i].position, i);
        }
    }
}

#[test]
fn test_header_value_edge_cases() {
    let parser = Http1Parser::new();

    // Header with no value
    let data = b"GET / HTTP/1.1\r\nEmpty-Header:\r\nHost: example.com\r\n\r\n";
    let result = unwrap_parser_result(parser.parse_request(data));
    let empty_header = result.headers.iter().find(|h| h.name == "Empty-Header");
    assert!(empty_header.is_some(), "Empty-Header should be present");
    assert_eq!(empty_header.as_ref().and_then(|h| h.value.as_deref()), Some(""));

    // Header with only spaces as value
    let data = b"GET / HTTP/1.1\r\nSpaces-Header:   \r\nHost: example.com\r\n\r\n";
    let result = unwrap_parser_result(parser.parse_request(data));
    let spaces_header = result.headers.iter().find(|h| h.name == "Spaces-Header");
    assert!(spaces_header.is_some(), "Spaces-Header should be present");
    assert_eq!(spaces_header.as_ref().and_then(|h| h.value.as_deref()), Some(""));

    // Header with leading/trailing spaces
    let data = b"GET / HTTP/1.1\r\nTrim-Header:  value with spaces  \r\nHost: example.com\r\n\r\n";
    let result = unwrap_parser_result(parser.parse_request(data));
    let trim_header = result.headers.iter().find(|h| h.name == "Trim-Header");
    assert!(trim_header.is_some(), "Trim-Header should be present");
    assert_eq!(trim_header.as_ref().and_then(|h| h.value.as_deref()), Some("value with spaces"));
}

#[test]
fn test_request_line_edge_cases() {
    let parser = Http1Parser::new();

    // Too few parts
    let data = b"GET HTTP/1.1\r\nHost: example.com\r\n\r\n";
    let result = parser.parse_request(data);
    assert!(result.is_err());

    // Too many parts (extra spaces)
    let data = b"GET / HTTP/1.1 extra\r\nHost: example.com\r\n\r\n";
    let result = parser.parse_request(data);
    assert!(result.is_err());

    // Empty method
    let data = b" / HTTP/1.1\r\nHost: example.com\r\n\r\n";
    let result = parser.parse_request(data);
    assert!(result.is_err());
}

#[test]
fn test_content_length_parsing() {
    let parser = Http1Parser::new();

    // Valid content length
    let data = b"GET / HTTP/1.1\r\nHost: example.com\r\nContent-Length: 42\r\n\r\n";
    let result = unwrap_parser_result(parser.parse_request(data));
    assert_eq!(result.content_length.as_deref(), Some("42"));

    // Not a number: as sent
    let data = b"GET / HTTP/1.1\r\nHost: example.com\r\nContent-Length: abc\r\n\r\n";
    let result = unwrap_parser_result(parser.parse_request(data));
    assert_eq!(result.content_length.as_deref(), Some("abc"));

    // Multiple content length headers (the first one)
    let data =
        b"GET / HTTP/1.1\r\nHost: example.com\r\nContent-Length: 42\r\nContent-Length: 24\r\n\r\n";
    let result = unwrap_parser_result(parser.parse_request(data));
    assert_eq!(result.content_length.as_deref(), Some("42"));
}

#[cfg(feature = "p0f-request")]
#[test]
fn test_which_data_is_a_request() {
    let processors = HttpProcessors::new();
    // Methods outside the registered ones too.
    for data in ["GET / HTTP/1.1", "POST /api HTTP/1.0", "PURGE /cache HTTP/1.1"] {
        let result = processors.parse_request(format!("{data}\r\n\r\n").as_bytes());
        assert!(matches!(result, Ok(Parsed::Complete(_))), "{data}: {result:?}");
    }
    let incomplete =
        [&b""[..], b"G", b"GET / HT", b"GET / HTTP/1.1\r\nHost", b"PRI * HTTP/2.0\r\n"];
    for data in incomplete.into_iter().chain([HTTP2_CONNECTION_PREFACE]) {
        let result = processors.parse_request(data);
        assert!(matches!(result, Ok(Parsed::Incomplete)), "{data:?}: {result:?}");
    }
    // A TLS record, even its first byte, and text that is not HTTP.
    for data in [&b"\x16"[..], b"\x16\x03\x01\x02\x00", b"EHLO example.com\r\n"] {
        let result = processors.parse_request(data);
        assert!(matches!(result, Err(HuginnNetHttpError::NotHttp)), "{data:?}: {result:?}");
    }
}

#[cfg(feature = "p0f-response")]
#[test]
fn test_which_data_is_a_response() {
    let processors = HttpProcessors::new();
    for data in [&b"HTTP/1.1 200 OK\r\n\r\n"[..], b"HTTP/1.0 404 Not Found\r\n\r\n"] {
        let result = processors.parse_response(data);
        assert!(matches!(result, Ok(Parsed::Complete(_))), "{data:?}: {result:?}");
    }
    // Also a whole HTTP/2 SETTINGS frame. Less than a frame header may be anything.
    for data in [
        &b""[..],
        b"HTTP/1.1 2",
        b"HTTP/1.1 200 OK\r\nServer",
        b"\x16\x03",
        b"\x00\x00\x00\x04\x00\x00\x00\x00\x00",
    ] {
        let result = processors.parse_response(data);
        assert!(matches!(result, Ok(Parsed::Incomplete)), "{data:?}: {result:?}");
    }
    for data in [&b"220 example.com ready\r\n"[..], b"HTTP/1.1 OK\r\n\r\n"] {
        let result = processors.parse_response(data);
        assert!(matches!(result, Err(HuginnNetHttpError::NotHttp)), "{data:?}: {result:?}");
    }
}

#[test]
fn test_error_display_formatting() {
    // Test that all error types format correctly
    let errors = vec![
        Http1ParseError::InvalidRequestLine("test".to_string()),
        Http1ParseError::InvalidStatusLine("test".to_string()),
        Http1ParseError::InvalidVersion("test".to_string()),
        Http1ParseError::InvalidStatusCode("test".to_string()),
        Http1ParseError::MalformedHeader("test".to_string()),
        Http1ParseError::InvalidUtf8,
    ];

    for error in errors {
        let formatted = format!("{error}");
        assert!(!formatted.is_empty());
        assert!(!formatted.contains("Debug")); // Should be Display, not Debug
    }
}

#[test]
fn test_cookies_can_be_left_out() {
    let config = Http1Config { parse_cookies: false, ..Default::default() };
    let data = b"GET / HTTP/1.1\r\nCookie: a=b\r\n\r\n";
    let request = unwrap_parser_result(Http1Parser::with_config(config).parse_request(data));
    assert!(request.cookies.is_empty());
    assert_eq!(request.headers.len(), 1);
}

#[test]
fn test_binary_body_does_not_fail_the_head() {
    let parser = Http1Parser::new();
    let mut data =
        Vec::from("POST /upload HTTP/1.1\r\nHost: example.com\r\nContent-Length: 4\r\n\r\n");
    data.extend_from_slice(&[0xFF, 0xFE, 0x00, 0x80]);

    let result = unwrap_parser_result(parser.parse_request(&data));
    assert_eq!(result.method, "POST");
    assert_eq!(result.content_length.as_deref(), Some("4"));
}

#[test]
fn test_mixed_line_endings_split_per_line() {
    let parser = Http1Parser::new();
    let data =
        b"HTTP/1.1 200 OK\nServer: nginx\r\nContent-Type: text/html\nContent-Length: 12\r\n\r\n";

    let result = unwrap_parser_result(parser.parse_response(data));
    assert_eq!(result.reason_phrase, "OK");
    assert_eq!(result.server.as_deref(), Some("nginx"));
    assert_eq!(result.content_type.as_deref(), Some("text/html"));
    assert_eq!(result.content_length.as_deref(), Some("12"));
    assert_eq!(result.headers.len(), 3);
}

#[test]
fn test_invalid_header_line_is_skipped_and_positions_stay_contiguous() {
    let parser = Http1Parser::new();
    let data = b"GET / HTTP/1.1\r\nHost: example.com\r\nBad Name: x\r\nAccept: */*\r\n\r\n";

    let result = unwrap_parser_result(parser.parse_request(data));
    let names: Vec<(&str, usize)> = result
        .headers
        .iter()
        .map(|h| (h.name.as_str(), h.position))
        .collect();
    assert_eq!(names, vec![("Host", 0), ("Accept", 1)]);
}

#[test]
fn test_control_bytes_in_header_reject_the_request() {
    let parser = Http1Parser::new();

    // RFC 9110 section 5.5: CR, LF and NUL are never valid inside a field value.
    for data in [
        &b"GET / HTTP/1.1\r\nUser-Agent: a\rb\r\n\r\n"[..],
        &b"GET / HTTP/1.1\r\nUser-Agent: a\0b\r\n\r\n"[..],
    ] {
        assert!(
            matches!(parser.parse_request(data), Err(Http1ParseError::MalformedHeader(_))),
            "{data:?} should be rejected"
        );
    }
}

#[test]
fn test_every_cookie_header_is_parsed() {
    let parser = Http1Parser::new();
    let data = b"GET / HTTP/1.1\r\nHost: example.com\r\nCookie: a=1\r\nCookie: b=2; c\r\n\r\n";

    let result = unwrap_parser_result(parser.parse_request(data));
    let cookies: Vec<(&str, Option<&str>, usize)> = result
        .cookies
        .iter()
        .map(|c| (c.name.as_str(), c.value.as_deref(), c.position))
        .collect();
    assert_eq!(cookies, vec![("a", Some("1"), 0), ("b", Some("2"), 1), ("c", None, 2)]);
}

#[test]
fn test_invalid_start_is_rejected_before_the_head_is_complete() {
    let parser = Http1Parser::new();

    assert!(
        parser
            .parse_request(b"GET / HTTP/2.0\r\nHost: exa")
            .is_err()
    );
    assert_incomplete(parser.parse_request(b"GET / HTTP/1.1\r\nHost: exa"));
}

#[test]
fn test_malformed_header_lines_are_reported_with_their_place() {
    let parser = Http1Parser::new();
    let data = b"GET / HTTP/1.1\r\nHost : example.com\r\nAccept: */*\r\nX-A: b\x01c\r\n\
        no colon here\r\nUser-Agent: test\r\n folded\r\n\r\n";

    let request = unwrap_parser_result(parser.parse_request(data));
    let headers: Vec<(&str, usize)> = request
        .headers
        .iter()
        .map(|h| (h.name.as_str(), h.position))
        .collect();
    assert_eq!(headers, [("Accept", 0), ("User-Agent", 1)]);

    let malformed: Vec<(&str, usize)> = request
        .malformed_lines
        .iter()
        .map(|l| (l.line.as_str(), l.position))
        .collect();
    assert_eq!(
        malformed,
        [
            ("Host : example.com", 0),
            ("X-A: b\u{1}c", 1),
            ("no colon here", 1),
            (" folded", 2),
        ]
    );
}

#[test]
fn test_malformed_line_is_told_apart_from_a_valid_header_of_the_same_name() {
    let parser = Http1Parser::new();
    let data = b"GET / HTTP/1.1\r\nX-A: b\x01c\r\nX-A: ok\r\n\r\n";

    let request = unwrap_parser_result(parser.parse_request(data));
    assert_eq!(request.headers.len(), 1);
    assert_eq!(request.headers[0].value.as_deref(), Some("ok"));
    assert_eq!(request.malformed_lines.len(), 1);
    assert_eq!(request.malformed_lines[0].line, "X-A: b\u{1}c");
    assert_eq!(request.malformed_lines[0].position, 0);
}

#[test]
fn test_well_formed_messages_have_no_malformed_lines() {
    let parser = Http1Parser::new();

    let request = unwrap_parser_result(
        parser.parse_request(b"GET / HTTP/1.1\r\nHost: example.com\r\nAccept: */*\r\n\r\n"),
    );
    assert!(request.malformed_lines.is_empty());

    let response = unwrap_parser_result(
        parser.parse_response(b"HTTP/1.1 200 OK\r\nServer: nginx\r\nBad Name: x\r\n\r\n"),
    );
    assert_eq!(response.headers.len(), 1);
    assert_eq!(response.malformed_lines.len(), 1);
    assert_eq!(response.malformed_lines[0].line, "Bad Name: x");
    assert_eq!(response.malformed_lines[0].position, 1);
}

#[cfg(all(feature = "p0f-request", feature = "p0f-response"))]
#[test]
fn test_a_message_cut_anywhere_is_incomplete() {
    let processors = HttpProcessors::new();
    let http2 = [
        HTTP2_CONNECTION_PREFACE,
        b"\x00\x00\x00\x04\x00\x00\x00\x00\x00",
        b"\x00\x00\x03\x01\x05\x00\x00\x00\x01\x82\x86\x84",
    ]
    .concat();
    for request in [&b"GET / HTTP/1.1\r\nHost: a\r\n\r\n"[..], &http2] {
        assert!(matches!(processors.parse_request(request), Ok(Parsed::Complete(_))));
        for cut in 0..request.len() {
            let result = processors.parse_request(&request[..cut]);
            assert!(matches!(result, Ok(Parsed::Incomplete)), "cut at {cut}: {result:?}");
        }
    }
    // SETTINGS, then HEADERS with `:status 200`.
    let http2 = [
        &b"\x00\x00\x00\x04\x00\x00\x00\x00\x00"[..],
        b"\x00\x00\x01\x01\x05\x00\x00\x00\x01\x88",
    ]
    .concat();
    for response in [&b"HTTP/1.1 200 OK\r\nServer: a\r\n\r\n"[..], &http2] {
        assert!(matches!(processors.parse_response(response), Ok(Parsed::Complete(_))));
        for cut in 0..response.len() {
            let result = processors.parse_response(&response[..cut]);
            assert!(matches!(result, Ok(Parsed::Incomplete)), "cut at {cut}: {result:?}");
        }
    }
}
