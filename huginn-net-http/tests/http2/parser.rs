use huginn_net_http::http2_parser::{
    HTTP2_CONNECTION_PREFACE, Http2Config, Http2FrameType, Http2ParseError, Http2Parser,
    is_http2_traffic,
};
use huginn_net_http::{Malformed, Parsed};

fn assert_parser_error<T>(
    result: Result<Parsed<T>, Http2ParseError>,
    expected_discriminant: Http2ParseError,
) {
    match result {
        Err(actual) => assert_eq!(
            std::mem::discriminant(&actual),
            std::mem::discriminant(&expected_discriminant),
            "Expected error type {expected_discriminant:?} but got {actual:?}"
        ),
        Ok(_) => panic!("Expected error {expected_discriminant:?} but got Ok"),
    }
}

fn create_http2_frame(frame_type: u8, stream_id: u32, payload: &[u8]) -> Vec<u8> {
    let mut frame = Vec::new();

    // Length (24 bits)
    let length = payload.len() as u32;
    frame.push(((length >> 16) & 0xFF) as u8);
    frame.push(((length >> 8) & 0xFF) as u8);
    frame.push((length & 0xFF) as u8);

    // Type (8 bits)
    frame.push(frame_type);

    // Flags (8 bits)
    frame.push(0x00);

    // Stream ID (32 bits, with R bit cleared)
    frame.extend_from_slice(&(stream_id & 0x7FFFFFFF).to_be_bytes());

    // Payload
    frame.extend_from_slice(payload);

    frame
}

fn create_http2_request_with_preface(frames: &[Vec<u8>]) -> Vec<u8> {
    let mut data = Vec::from(HTTP2_CONNECTION_PREFACE);
    for frame in frames {
        data.extend_from_slice(frame);
    }
    data
}

/// A request whose HEADERS frame carries the pseudo-headers of `GET /` and then `fields`,
/// HPACK-encoded.
fn request_with_fields(fields: &[(&str, &str)]) -> Vec<u8> {
    let pseudo = [(":method", "GET"), (":path", "/"), (":scheme", "https"), (":authority", "a")];
    let block = loona_hpack::Encoder::new().encode(
        pseudo
            .iter()
            .chain(fields)
            .map(|(name, value)| (name.as_bytes(), value.as_bytes())),
    );
    let mut frame = create_http2_frame(0x01, 1, &block);
    frame[4] = 0x05; // END_STREAM | END_HEADERS
    create_http2_request_with_preface(&[frame])
}

fn request_cookies(fields: &[(&str, &str)]) -> Vec<(String, Option<String>)> {
    match Http2Parser::new().parse_request(&request_with_fields(fields)) {
        Ok(Parsed::Complete(request)) => request
            .cookies
            .into_iter()
            .map(|c| (c.name, c.value))
            .collect(),
        other => panic!("{fields:?}: {other:?}"),
    }
}

/// Expected cookies as `(name, value)`.
type Cookies<'a> = &'a [(&'a str, Option<&'a str>)];

fn pairs(expected: Cookies<'_>) -> Vec<(String, Option<String>)> {
    expected
        .iter()
        .map(|(name, value)| (name.to_string(), value.map(String::from)))
        .collect()
}

#[test]
fn test_http2_preface_detection() {
    let http2_data = HTTP2_CONNECTION_PREFACE;
    assert!(is_http2_traffic(http2_data));

    let http1_data = b"GET / HTTP/1.1\r\n";
    assert!(!is_http2_traffic(http1_data));

    // Edge case: partial preface
    let partial_preface = &HTTP2_CONNECTION_PREFACE[..10];
    assert!(!is_http2_traffic(partial_preface));

    // Edge case: empty data
    assert!(!is_http2_traffic(&[]));
}

#[test]
fn test_frame_type_conversion() {
    assert_eq!(Http2FrameType::from(0x0), Http2FrameType::Data);
    assert_eq!(Http2FrameType::from(0x1), Http2FrameType::Headers);
    assert_eq!(Http2FrameType::from(0x2), Http2FrameType::Priority);
    assert_eq!(Http2FrameType::from(0x3), Http2FrameType::RstStream);
    assert_eq!(Http2FrameType::from(0x4), Http2FrameType::Settings);
    assert_eq!(Http2FrameType::from(0x5), Http2FrameType::PushPromise);
    assert_eq!(Http2FrameType::from(0x6), Http2FrameType::Ping);
    assert_eq!(Http2FrameType::from(0x7), Http2FrameType::GoAway);
    assert_eq!(Http2FrameType::from(0x8), Http2FrameType::WindowUpdate);
    assert_eq!(Http2FrameType::from(0x9), Http2FrameType::Continuation);
    assert_eq!(Http2FrameType::from(0xFF), Http2FrameType::Unknown(0xFF));
}

#[test]
fn test_invalid_preface() {
    let parser = Http2Parser::new();
    let invalid_data = b"GET / HTTP/1.1\r\n\r\n";

    assert_parser_error(parser.parse_request(invalid_data), Http2ParseError::InvalidPreface);
}

#[test]
fn test_empty_data() {
    let parser = Http2Parser::new();

    // Empty data should fail preface check
    assert_parser_error(parser.parse_request(&[]), Http2ParseError::InvalidPreface);

    // Only preface, no frames
    let result = parser.parse_request(HTTP2_CONNECTION_PREFACE);
    match result {
        Ok(Parsed::Incomplete) => {} // Expected: no request without frames
        Ok(Parsed::Complete(_)) => panic!("Should not return a request without frames"),
        Err(e) => panic!("Should not error: {e:?}"),
    }
}

#[test]
fn test_incomplete_frame_header() {
    let parser = Http2Parser::new();

    // Preface + incomplete frame header (less than 9 bytes)
    let mut data = Vec::from(HTTP2_CONNECTION_PREFACE);
    data.extend_from_slice(&[0x00, 0x00, 0x00, 0x01]); // Only 4 bytes of frame header

    let result = parser.parse_request(&data);
    match result {
        Ok(Parsed::Incomplete) => {} // Expected: incomplete data
        Ok(Parsed::Complete(_)) => panic!("Should not return a request with incomplete data"),
        Err(e) => panic!("Should not error: {e:?}"),
    }
}

#[test]
fn test_frame_too_large() {
    let parser = Http2Parser::new();

    // Create frame with length exceeding max_frame_size (16384)
    let large_length = 20000u32;
    let mut frame = Vec::new();

    // Length (24 bits) - exceeds max_frame_size
    frame.push(((large_length >> 16) & 0xFF) as u8);
    frame.push(((large_length >> 8) & 0xFF) as u8);
    frame.push((large_length & 0xFF) as u8);

    // Complete frame header
    frame.extend_from_slice(&[0x01, 0x00, 0x00, 0x00, 0x00, 0x01]); // Headers frame, stream 1

    let data = create_http2_request_with_preface(&[frame]);
    assert_parser_error(parser.parse_request(&data), Http2ParseError::FrameTooLarge(20000));
}

#[test]
fn test_incomplete_frame_payload() {
    let parser = Http2Parser::new();

    // Frame header says 100 bytes payload, but we only provide 50
    let mut frame = Vec::new();
    frame.extend_from_slice(&[0x00, 0x00, 0x64]); // Length: 100
    frame.extend_from_slice(&[0x01, 0x00, 0x00, 0x00, 0x00, 0x01]); // Headers frame, stream 1
    frame.extend_from_slice(&[0x00; 50]); // Only 50 bytes instead of 100

    let data = create_http2_request_with_preface(&[frame]);
    let result = parser.parse_request(&data);
    match result {
        Ok(Parsed::Incomplete) => {} // Expected: incomplete payload
        Ok(Parsed::Complete(_)) => panic!("Should not return a request with incomplete payload"),
        Err(e) => panic!("Should not error: {e:?}"),
    }
}

#[test]
fn test_zero_length_frame() {
    let parser = Http2Parser::new();

    // Valid zero-length frame
    let frame = create_http2_frame(0x04, 0, &[]); // Settings frame with no payload
    let data = create_http2_request_with_preface(&[frame]);

    let result = parser.parse_request(&data);
    match result {
        Ok(Parsed::Incomplete) => {} // Expected: no headers frame
        Ok(Parsed::Complete(_)) => panic!("Should not return a request without headers frame"),
        Err(e) => panic!("Should not error: {e:?}"),
    }
}

#[test]
fn test_maximum_valid_frame_size() {
    let parser = Http2Parser::new();

    // Frame with exactly max_frame_size (16384 bytes)
    let max_payload = vec![0x00; 16384];
    let frame = create_http2_frame(0x00, 1, &max_payload); // Data frame
    let data = create_http2_request_with_preface(&[frame]);

    let result = parser.parse_request(&data);
    match result {
        Ok(Parsed::Incomplete) => {} // Expected: no headers frame, only data frame
        Ok(Parsed::Complete(_)) => panic!("Should not return a request without headers frame"),
        Err(e) => panic!("Should not error: {e:?}"),
    }
}

#[test]
fn test_invalid_stream_id_zero_for_headers() {
    let parser = Http2Parser::new();

    // Headers frame with stream ID 0 (invalid)
    let frame = create_http2_frame(0x01, 0, &[0x00]); // Headers frame, stream 0
    let data = create_http2_request_with_preface(&[frame]);

    let result = parser.parse_request(&data);
    match result {
        Ok(Parsed::Incomplete) => {} // Expected: invalid stream ID 0
        Ok(Parsed::Complete(_)) => panic!("Should not return a request with invalid stream ID"),
        Err(e) => panic!("Should not error: {e:?}"),
    }
}

#[test]
fn test_multiple_frames_parsing() {
    let parser = Http2Parser::new();

    // Multiple frames: Settings + Headers
    let settings_frame = create_http2_frame(0x04, 0, &[]); // Settings frame
    let headers_frame = create_http2_frame(0x01, 1, &[0x00]); // Headers frame

    let data = create_http2_request_with_preface(&[settings_frame, headers_frame]);
    let result = parser.parse_request(&data);

    // Should handle gracefully - either Ok(Parsed::Incomplete) or Err due to invalid HPACK
    match result {
        Ok(Parsed::Incomplete) => {
            // Expected: no valid request parsed due to invalid HPACK
        }
        Err(Http2ParseError::HpackDecodingFailed) => {
            // Also expected: HPACK decoding failed
        }
        other => {
            panic!("Unexpected result: {other:?}");
        }
    }
}

#[test]
fn test_arithmetic_overflow_protection() {
    let parser = Http2Parser::new();

    // Test frame length that would cause overflow when added to 9
    let mut frame = Vec::new();
    frame.extend_from_slice(&[0xFF, 0xFF, 0xFF]); // Maximum 24-bit length
    frame.extend_from_slice(&[0x01, 0x00, 0x00, 0x00, 0x00, 0x01]); // Headers frame

    let data = create_http2_request_with_preface(&[frame]);
    let result = parser.parse_request(&data);

    // Should handle overflow gracefully without panicking
    assert_parser_error(result, Http2ParseError::FrameTooLarge(0xFF_FFFF));
}

#[test]
fn test_hpack_decoding_failure() {
    let parser = Http2Parser::new();

    // Headers frame with invalid HPACK data
    let invalid_hpack = vec![0xFF; 10]; // Invalid HPACK data
    let frame = create_http2_frame(0x01, 1, &invalid_hpack);
    let data = create_http2_request_with_preface(&[frame]);

    let result = parser.parse_request(&data);
    // Should handle HPACK decoding failure gracefully
    match result {
        Ok(Parsed::Incomplete) => {} // Expected: HPACK decoding failed or no valid request
        Ok(Parsed::Complete(_)) => {
            panic!("Should not return a request with HPACK decoding failure")
        }
        Err(_) => {} // Also expected: HPACK decoding error
    }
}

#[test]
fn test_missing_required_headers() {
    let parser = Http2Parser::new();

    // This test would require valid HPACK encoding without required pseudo-headers
    // For now, we test the error path exists
    let frame = create_http2_frame(0x01, 1, &[0x00]);
    let data = create_http2_request_with_preface(&[frame]);

    let result = parser.parse_request(&data);
    // Should either fail HPACK decoding or missing headers check
    match result {
        Ok(Parsed::Incomplete) => {} // Expected: missing required headers or HPACK failure
        Ok(Parsed::Complete(_)) => {
            panic!("Should not return a request with missing required headers")
        }
        Err(_) => {} // Also expected: HPACK decoding error
    }
}

#[test]
fn test_response_parsing_without_preface() {
    let parser = Http2Parser::new();

    // Response parsing doesn't require preface
    let frame = create_http2_frame(0x01, 1, &[0x00]); // Headers frame

    let result = parser.parse_response(&frame);
    // Should handle gracefully (likely HPACK failure)
    match result {
        Ok(Parsed::Incomplete) => {} // Expected: HPACK failure or no valid response
        Ok(Parsed::Complete(_)) => panic!("Should not return a response with HPACK failure"),
        Err(_) => {} // Also expected: HPACK decoding error
    }
}

#[test]
fn test_frame_parsing_edge_cases() {
    let parser = Http2Parser::new();

    // Test various edge cases in frame parsing
    let test_cases = [
        // Case 1: Frame with reserved bit set in stream ID
        {
            let mut frame = create_http2_frame(0x01, 1, &[0x00]);
            // Set reserved bit in stream ID
            frame[5] |= 0x80;
            frame
        },
        // Case 2: Continuation frame (should be handled)
        create_http2_frame(0x09, 1, &[0x00]),
        // Case 3: Unknown frame type
        create_http2_frame(0xFF, 1, &[0x00]),
    ];

    for (i, frame) in test_cases.iter().enumerate() {
        let data = create_http2_request_with_preface(std::slice::from_ref(frame));
        let result = parser.parse_request(&data);

        // All should handle gracefully without panicking
        assert!(result.is_ok() || result.is_err(), "Test case {i} failed");
    }
}

#[test]
fn test_settings_frame_parsing() {
    let parser = Http2Parser::new();

    // Valid settings frame with some settings
    let mut settings_payload = Vec::new();

    // SETTINGS_HEADER_TABLE_SIZE = 4096
    settings_payload.extend_from_slice(&[0x00, 0x01]); // ID
    settings_payload.extend_from_slice(&[0x00, 0x00, 0x10, 0x00]); // Value: 4096

    // SETTINGS_ENABLE_PUSH = 0
    settings_payload.extend_from_slice(&[0x00, 0x02]); // ID
    settings_payload.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]); // Value: 0

    let settings_frame = create_http2_frame(0x04, 0, &settings_payload);
    let headers_frame = create_http2_frame(0x01, 1, &[0x00]);

    let data = create_http2_request_with_preface(&[settings_frame, headers_frame]);
    let result = parser.parse_request(&data);

    // Should parse settings and attempt headers (likely fail on HPACK)
    assert!(result.is_ok() || result.is_err());
}

#[test]
fn test_cookie_parsing_edge_cases() {
    let cases: &[(&str, Cookies<'_>)] = &[
        ("", &[]),
        ("name=value", &[("name", Some("value"))]),
        ("name=", &[("name", Some(""))]),
        ("name", &[("name", None)]),
        ("name=value; other=test", &[("name", Some("value")), ("other", Some("test"))]),
        ("  name  =  value  ", &[("name", Some("value"))]),
        ("name=value;", &[("name", Some("value"))]),
        (";name=value", &[("name", Some("value"))]),
        ("name=value;;other=test", &[("name", Some("value")), ("other", Some("test"))]),
    ];
    for (cookie, expected) in cases {
        assert_eq!(request_cookies(&[("cookie", cookie)]), pairs(expected), "{cookie:?}");
    }
}

#[test]
fn test_multiple_cookie_headers_http2() {
    // HTTP/2 can split cookies over several cookie headers (RFC 9113 section 8.2.3)
    let cookies = request_cookies(&[
        ("cookie", "session_id=abc123"),
        ("cookie", "user_id=456"),
        ("cookie", "theme=dark; lang=en"),
    ]);
    let expected = [
        ("session_id", Some("abc123")),
        ("user_id", Some("456")),
        ("theme", Some("dark")),
        ("lang", Some("en")),
    ];
    assert_eq!(cookies, pairs(&expected));
}

#[test]
fn test_security_malformed_frames() {
    let parser = Http2Parser::new();

    // Test cases that could potentially cause security issues
    let malicious_cases = [
        // Case 1: Frame with malformed length field
        vec![0xFF, 0xFF, 0xFF, 0x01, 0x00, 0x00, 0x00, 0x00, 0x01],
        // Case 2: Frame with zero stream ID for non-connection frames
        vec![0x00, 0x00, 0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0xFF],
        // Case 3: Extremely large payload declaration
        vec![0x7F, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01],
        // Case 4: Invalid frame type with large payload
        vec![0x00, 0x10, 0x00, 0xFE, 0xFF, 0x80, 0x00, 0x00, 0x01],
    ];

    for malicious_frame in malicious_cases.iter() {
        let data = create_http2_request_with_preface(std::slice::from_ref(malicious_frame));
        let result = parser.parse_request(&data);

        // Should handle all malicious cases without panicking
        match result {
            Ok(_) | Err(_) => {
                // Both outcomes are acceptable as long as no panic occurs
            }
        }

        // Also test response parsing
        let response_result = parser.parse_response(malicious_frame);
        match response_result {
            Ok(_) | Err(_) => {
                // Both outcomes are acceptable as long as no panic occurs
            }
        }
    }
}

#[test]
fn test_memory_exhaustion_protection() {
    let parser = Http2Parser::new();

    // Test with many small frames to ensure no memory exhaustion
    let mut frames = Vec::new();
    for i in 0..1000 {
        let frame = create_http2_frame(0x00, (i % 100) + 1, &[0x00]); // Data frames
        frames.push(frame);
    }

    let data = create_http2_request_with_preface(&frames);
    let result = parser.parse_request(&data);

    // Should handle large number of frames gracefully
    assert!(result.is_ok());
}

#[test]
fn test_stream_id_edge_cases() {
    let parser = Http2Parser::new();

    let test_cases = vec![
        (0x00000001, true),  // Valid client stream ID
        (0x00000003, true),  // Valid client stream ID
        (0x00000002, true),  // Valid server stream ID (should still parse)
        (0x7FFFFFFF, true),  // Maximum valid stream ID
        (0x80000001, true),  // Stream ID with reserved bit (should be masked)
        (0x00000000, false), // Invalid for headers frame
    ];

    for (stream_id, should_find_stream) in test_cases {
        let frame = create_http2_frame(0x01, stream_id, &[0x00]); // Headers frame
        let data = create_http2_request_with_preface(&[frame]);
        let result = parser.parse_request(&data);

        if should_find_stream {
            // Should attempt to parse (likely fail on HPACK but find the stream)
            match result {
                Ok(Parsed::Incomplete) => {} // Expected: HPACK failure but stream found
                Ok(Parsed::Complete(_)) => panic!("Should not return a request with HPACK failure"),
                Err(_) => {} // Also expected: HPACK decoding error
            }
        } else {
            // Should return None (no valid stream found)
            match result {
                Ok(Parsed::Incomplete) => {} // Expected: no valid stream
                Ok(Parsed::Complete(_)) => {
                    panic!("Should not return a request with invalid stream")
                }
                Err(e) => panic!("Should not error for invalid stream: {e:?}"),
            }
        }
    }
}

#[test]
fn test_frame_flag_handling() {
    let parser = Http2Parser::new();

    // Test different flag combinations
    let flag_cases = vec![
        0x00, // No flags
        0x01, // END_STREAM
        0x04, // END_HEADERS
        0x05, // END_STREAM | END_HEADERS
        0x08, // PADDED
        0x20, // PRIORITY
        0xFF, // All flags set
    ];

    for flags in flag_cases {
        let mut frame = create_http2_frame(0x01, 1, &[0x00]); // Headers frame
        frame[4] = flags; // Set flags byte

        let data = create_http2_request_with_preface(&[frame]);
        let result = parser.parse_request(&data);

        // Should handle all flag combinations without panicking
        assert!(result.is_ok() || result.is_err());
    }
}

#[test]
fn test_utf8_validation() {
    let parser = Http2Parser::new();

    // Test cases with invalid UTF-8 sequences
    let invalid_utf8_cases = vec![
        vec![0xFF, 0xFE, 0xFD], // Invalid UTF-8 start bytes
        vec![0x80, 0x80, 0x80], // Invalid continuation bytes
        vec![0xC0, 0x80],       // Overlong encoding
        vec![0xED, 0xA0, 0x80], // Surrogate pair
    ];

    for invalid_utf8 in invalid_utf8_cases {
        let frame = create_http2_frame(0x01, 1, &invalid_utf8);
        let data = create_http2_request_with_preface(&[frame]);
        let result = parser.parse_request(&data);

        // Should handle invalid UTF-8 gracefully
        match result {
            Ok(_) => {
                // If it succeeds, the UTF-8 handling converted it safely
            }
            Err(Http2ParseError::HpackDecodingFailed) => {
                // Expected: HPACK decoder rejected invalid data
            }
            Err(_) => {
                // Other errors are also acceptable
            }
        }
    }
}

#[test]
fn test_error_display_formatting() {
    // Test that all error types format correctly
    let errors = vec![
        Http2ParseError::InvalidPreface,
        Http2ParseError::FrameTooLarge(999999),
        Http2ParseError::MissingRequiredHeaders,
        Http2ParseError::InvalidStatusCode("abc".to_string()),
        Http2ParseError::MalformedHeaderBlock("no end".to_string()),
        Http2ParseError::HpackDecodingFailed,
    ];

    for error in errors {
        let formatted = format!("{error}");
        assert!(!formatted.is_empty());
        assert!(!formatted.contains("Debug")); // Should be Display, not Debug
    }
}

#[test]
fn test_config_edge_cases() {
    // Test parser with different configurations
    // Very small max frame size
    let config = Http2Config { max_frame_size: 1, ..Http2Config::default() };

    let parser = Http2Parser::with_config(config);

    // Even small valid frames should be rejected
    let frame = create_http2_frame(0x01, 1, &[0x00, 0x00]); // 2 bytes > max_frame_size(1)
    let data = create_http2_request_with_preface(&[frame]);
    let result = parser.parse_request(&data);

    assert_parser_error(result, Http2ParseError::FrameTooLarge(2));
}

#[test]
fn test_multiple_streams_handling() {
    let parser = Http2Parser::new();

    // Create frames for multiple streams
    let frame1 = create_http2_frame(0x01, 1, &[0x00]); // Headers for stream 1
    let frame2 = create_http2_frame(0x01, 3, &[0x00]); // Headers for stream 3
    let frame3 = create_http2_frame(0x00, 1, &[0x48, 0x65, 0x6c, 0x6c, 0x6f]); // Data for stream 1

    let data = create_http2_request_with_preface(&[frame1, frame2, frame3]);
    let result = parser.parse_request(&data);

    // Should handle multiple streams and pick the first valid one
    match result {
        Ok(Parsed::Complete(req)) => {
            assert_eq!(req.stream_id, 1); // Should pick stream 1 (first HEADERS frame)
        }
        Ok(Parsed::Incomplete) => {}
        Err(_) => {}
    }
}

#[test]
fn test_continuation_frames() {
    let parser = Http2Parser::new();

    // Create HEADERS frame followed by CONTINUATION frame
    let headers_frame = create_http2_frame(0x01, 1, &[0x00, 0x01]); // Headers (incomplete)
    let continuation_frame = create_http2_frame(0x09, 1, &[0x02, 0x03]); // Continuation

    let data = create_http2_request_with_preface(&[headers_frame, continuation_frame]);
    let result = parser.parse_request(&data);

    // Should handle CONTINUATION frames properly
    match result {
        Ok(_) | Err(_) => {} // Both outcomes acceptable as long as no panic
    }
}

/// Each parameter has 6 bytes (RFC 9113, 6.5.1). A broken one is not the same as one that was not sent.
#[test]
fn test_settings_frame_with_invalid_payload() {
    let table_size = [0, 1, 0, 0, 0x10, 0];
    let with_rest = [&table_size[..], &[0, 4, 0]].concat();
    for (payload, expected) in [
        (&[][..], Some(None)),
        (&table_size, Some(Some(4096))),
        (&table_size[..5], None),
        (&with_rest, None),
    ] {
        let mut request = request_with_fields(&[]);
        let settings = create_http2_frame(0x04, 0, payload);
        request.splice(HTTP2_CONNECTION_PREFACE.len()..HTTP2_CONNECTION_PREFACE.len(), settings);
        let request = match Http2Parser::new().parse_request(&request) {
            Ok(Parsed::Complete(request)) => request,
            other => panic!("no request with {payload:?}: {other:?}"),
        };
        let malformed = match expected {
            Some(_) => vec![],
            None => vec![Malformed { position: 0, content: payload.to_vec() }],
        };
        assert_eq!(request.malformed, malformed);
        assert_eq!(request.settings.header_table_size, expected.flatten(), "{payload:?}");
    }
}

#[test]
fn test_priority_frame_handling() {
    let parser = Http2Parser::new();

    // Create PRIORITY frame followed by HEADERS
    let priority_frame = create_http2_frame(0x02, 1, &[0x00, 0x00, 0x00, 0x02, 0x10]); // Priority frame
    let headers_frame = create_http2_frame(0x01, 1, &[0x00]);

    let data = create_http2_request_with_preface(&[priority_frame, headers_frame]);
    let result = parser.parse_request(&data);

    // Should handle PRIORITY frames without issues
    match result {
        Ok(_) | Err(_) => {} // Both outcomes acceptable
    }
}

#[test]
fn test_window_update_frame() {
    let parser = Http2Parser::new();

    // Create WINDOW_UPDATE frame
    let window_update = create_http2_frame(0x08, 0, &[0x00, 0x00, 0x10, 0x00]); // Window update
    let headers_frame = create_http2_frame(0x01, 1, &[0x00]);

    let data = create_http2_request_with_preface(&[window_update, headers_frame]);
    let result = parser.parse_request(&data);

    // Should handle WINDOW_UPDATE frames
    match result {
        Ok(_) | Err(_) => {} // Both outcomes acceptable
    }
}

#[test]
fn test_data_frame_without_headers() {
    let parser = Http2Parser::new();

    // Create DATA frame without preceding HEADERS
    let data_frame = create_http2_frame(0x00, 1, &[0x48, 0x65, 0x6c, 0x6c, 0x6f]); // "Hello"

    let data = create_http2_request_with_preface(&[data_frame]);
    let result = parser.parse_request(&data);

    // Should return None (no valid request without HEADERS)
    match result {
        Ok(Parsed::Incomplete) => {} // Expected
        Ok(Parsed::Complete(_)) => panic!("Should not return request without HEADERS frame"),
        Err(_) => {} // Also acceptable
    }
}

#[test]
fn test_stream_id_zero_for_headers() {
    let parser = Http2Parser::new();

    // Create HEADERS frame with stream ID 0 (invalid for HEADERS)
    let invalid_headers = create_http2_frame(0x01, 0, &[0x00]); // Stream ID 0 is invalid for HEADERS

    let data = create_http2_request_with_preface(&[invalid_headers]);
    let result = parser.parse_request(&data);

    // Should return None (no valid stream found)
    match result {
        Ok(Parsed::Incomplete) => {} // Expected
        Ok(Parsed::Complete(_)) => panic!("Should not return request with invalid stream ID"),
        Err(_) => {} // Also acceptable
    }
}

#[test]
fn test_mixed_frame_types_sequence() {
    let parser = Http2Parser::new();

    // Create a realistic sequence of frames
    let settings_frame = create_http2_frame(0x04, 0, &[0x00, 0x02, 0x00, 0x00, 0x00, 0x01]); // SETTINGS
    let window_update = create_http2_frame(0x08, 0, &[0x00, 0x00, 0x10, 0x00]); // WINDOW_UPDATE
    let headers_frame = create_http2_frame(0x01, 1, &[0x00]); // HEADERS
    let data_frame = create_http2_frame(0x00, 1, &[0x48, 0x65, 0x6c, 0x6c, 0x6f]); // DATA

    let data = create_http2_request_with_preface(&[
        settings_frame,
        window_update,
        headers_frame,
        data_frame,
    ]);
    let result = parser.parse_request(&data);

    // Should handle mixed frame sequence properly
    match result {
        Ok(Parsed::Complete(req)) => {
            assert_eq!(req.stream_id, 1);
            assert!(req.frame_sequence.len() >= 2); // Should have at least SETTINGS and HEADERS
        }
        Ok(Parsed::Incomplete) => {} // Acceptable if HPACK fails
        Err(_) => {}                 // Also acceptable for HPACK errors
    }
}

/// A broken status is not a missing one.
#[test]
fn test_response_with_invalid_status() {
    let parse = |fields: &[(&str, &str)]| {
        Http2Parser::new().parse_response(&headers(1, &literals(NOT_INDEXED, fields)))
    };
    for status in ["", "abc", "20", "2000", "+20", "2 0", "99999"] {
        match parse(&[(":status", status), ("server", "nginx")]) {
            Err(Http2ParseError::InvalidStatusCode(sent)) => assert_eq!(sent, status),
            other => panic!("{status:?}: {other:?}"),
        }
    }
    let missing = parse(&[("server", "nginx")]);
    assert!(matches!(missing, Err(Http2ParseError::MissingRequiredHeaders)), "{missing:?}");
}

/// A request has no status: one does not change how it is read.
#[test]
fn test_status_of_a_request_is_not_read() {
    for status in ["100", "abc"] {
        let request =
            Http2Parser::new().parse_request(&request_with_fields(&[(":status", status)]));
        assert!(matches!(request, Ok(Parsed::Complete(_))), "{status}: {request:?}");
    }
}

#[test]
fn test_frame_flags_handling() {
    let parser = Http2Parser::new();

    // Create frame with various flags set
    let mut frame = create_http2_frame(0x01, 1, &[0x00]);
    frame[4] = 0x05; // Set END_HEADERS (0x04) and END_STREAM (0x01) flags

    let data = create_http2_request_with_preface(&[frame]);
    let result = parser.parse_request(&data);

    // Should handle frame flags properly
    match result {
        Ok(_) | Err(_) => {} // Both outcomes acceptable
    }
}

#[test]
fn test_large_stream_id() {
    let parser = Http2Parser::new();

    // Create frame with maximum valid stream ID (2^31 - 1)
    let max_stream_id = 0x7FFFFFFF;
    let headers_frame = create_http2_frame(0x01, max_stream_id, &[0x00]);

    let data = create_http2_request_with_preface(&[headers_frame]);
    let result = parser.parse_request(&data);

    // Should handle large stream IDs
    match result {
        Ok(Parsed::Complete(req)) => {
            assert_eq!(req.stream_id, max_stream_id);
        }
        Ok(Parsed::Incomplete) => {} // Acceptable if HPACK fails
        Err(_) => {}                 // Also acceptable
    }
}

#[test]
fn test_empty_payload_frames() {
    let parser = Http2Parser::new();

    // Create frames with empty payloads
    let empty_headers = create_http2_frame(0x01, 1, &[]); // Empty HEADERS
    let empty_data = create_http2_frame(0x00, 1, &[]); // Empty DATA

    let data = create_http2_request_with_preface(&[empty_headers, empty_data]);
    let result = parser.parse_request(&data);

    // Should handle empty payloads gracefully
    match result {
        Ok(_) | Err(_) => {} // Both outcomes acceptable
    }
}

#[test]
fn test_cookie_and_referer_stay_in_headers_at_their_place_http2() {
    let data = request_with_fields(&[
        ("cookie", "session=abc123"),
        ("referer", "https://google.com"),
        ("user-agent", "test-browser"),
        ("accept", "text/html"),
    ]);
    let request = match Http2Parser::new().parse_request(&data) {
        Ok(Parsed::Complete(request)) => request,
        other => panic!("{other:?}"),
    };
    let cookies: Vec<_> = request
        .cookies
        .into_iter()
        .map(|c| (c.name, c.value))
        .collect();
    assert_eq!(cookies, pairs(&[("session", Some("abc123"))]));
    assert_eq!(request.referer.as_deref(), Some("https://google.com"));
    let names: Vec<&str> = request.headers.iter().map(|h| h.name.as_str()).collect();
    assert_eq!(names, ["cookie", "referer", "user-agent", "accept"]);
}

// HEADERS flags (RFC 9113 section 6.2).
const FLAG_END_STREAM: u8 = 0x01;
const FLAG_END_HEADERS: u8 = 0x04;
const FLAG_PADDED: u8 = 0x08;
const FLAG_PRIORITY: u8 = 0x20;
const PRIORITY_FIELDS: [u8; 5] = [0x80, 0x00, 0x00, 0x00, 0xff]; // exclusive, depends on 0, weight 256

fn frame_with_flags(frame_type: u8, flags: u8, stream_id: u32, payload: &[u8]) -> Vec<u8> {
    let mut frame = create_http2_frame(frame_type, stream_id, payload);
    frame[4] = flags;
    frame
}

/// `GET /` to `localhost` with `user-agent: test`.
fn request_header_block() -> Vec<u8> {
    let mut block = vec![0x82, 0x84, 0x87, 0x01, 0x09];
    block.extend_from_slice(b"localhost");
    block.extend_from_slice(&[0x0f, 0x2b, 0x04]); // user-agent (static index 58)
    block.extend_from_slice(b"test");
    block
}

fn assert_request_decoded(data: &[u8]) {
    let request = match Http2Parser::new().parse_request(data) {
        Ok(Parsed::Complete(request)) => request,
        other => panic!("request must decode, got {other:?}"),
    };
    assert_eq!(request.method, "GET");
    assert_eq!(request.path.as_deref(), Some("/"));
    assert_eq!(request.authority.as_deref(), Some("localhost"));
    let ua = request.headers.iter().find(|h| h.name == "user-agent");
    assert_eq!(ua.and_then(|h| h.value.as_deref()), Some("test"));
}

#[test]
fn test_headers_with_priority_flag_are_decoded() {
    let mut payload = PRIORITY_FIELDS.to_vec();
    payload.extend_from_slice(&request_header_block());
    let headers =
        frame_with_flags(0x01, FLAG_END_STREAM | FLAG_END_HEADERS | FLAG_PRIORITY, 1, &payload);
    assert_request_decoded(&create_http2_request_with_preface(&[headers]));
}

#[test]
fn test_headers_with_padded_flag_are_decoded() {
    let mut payload = vec![3];
    payload.extend_from_slice(&request_header_block());
    payload.extend_from_slice(&[0, 0, 0]);
    let headers =
        frame_with_flags(0x01, FLAG_END_STREAM | FLAG_END_HEADERS | FLAG_PADDED, 1, &payload);
    assert_request_decoded(&create_http2_request_with_preface(&[headers]));
}

#[test]
fn test_headers_with_padded_and_priority_flags_are_decoded() {
    // Pad Length, priority fields, block, padding.
    let mut payload = vec![2];
    payload.extend_from_slice(&PRIORITY_FIELDS);
    payload.extend_from_slice(&request_header_block());
    payload.extend_from_slice(&[0, 0]);
    let flags = FLAG_END_STREAM | FLAG_END_HEADERS | FLAG_PADDED | FLAG_PRIORITY;
    let headers = frame_with_flags(0x01, flags, 1, &payload);
    assert_request_decoded(&create_http2_request_with_preface(&[headers]));
}

#[test]
fn test_header_block_split_over_continuation_is_decoded_as_one_block() {
    // Split inside `localhost`: neither fragment decodes alone.
    let block = request_header_block();
    let (first, rest) = block.split_at(8);
    let headers = frame_with_flags(0x01, FLAG_END_STREAM, 1, first);
    let continuation = frame_with_flags(0x09, FLAG_END_HEADERS, 1, rest);
    assert_request_decoded(&create_http2_request_with_preface(&[headers, continuation]));
}

/// The error says what is broken in the frames, and not that HPACK failed.
fn assert_broken_block<T: std::fmt::Debug>(result: Result<T, Http2ParseError>, reason: &str) {
    match result {
        Err(Http2ParseError::MalformedHeaderBlock(why)) if why.contains(reason) => {}
        other => panic!("expected a broken block with {reason:?}, got {other:?}"),
    }
}

#[test]
fn test_headers_with_pad_length_beyond_payload_fail() {
    let mut payload = vec![200];
    payload.extend_from_slice(&request_header_block());
    let headers =
        frame_with_flags(0x01, FLAG_END_STREAM | FLAG_END_HEADERS | FLAG_PADDED, 1, &payload);
    let data = create_http2_request_with_preface(&[headers]);
    assert_broken_block(Http2Parser::new().parse_request(&data), "pad length 200");
}

#[test]
fn test_headers_with_priority_flag_and_short_payload_fail() {
    let headers =
        frame_with_flags(0x01, FLAG_END_STREAM | FLAG_END_HEADERS | FLAG_PRIORITY, 1, &[0x80, 0]);
    let data = create_http2_request_with_preface(&[headers]);
    assert_broken_block(Http2Parser::new().parse_request(&data), "PRIORITY flag set");
}

#[test]
fn test_open_header_block_cut_on_a_header_boundary_is_incomplete() {
    // The HEADERS fragment ends after `user-agent`, a whole header: it decodes alone, but
    // the block is not finished until the CONTINUATION with END_HEADERS arrives.
    let first = request_header_block();
    let mut rest = vec![0x0f, 0x04, 0x03]; // accept (static index 19)
    rest.extend_from_slice(b"*/*");
    let headers = frame_with_flags(0x01, FLAG_END_STREAM, 1, &first);
    let continuation = frame_with_flags(0x09, FLAG_END_HEADERS, 1, &rest);

    let partial = create_http2_request_with_preface(std::slice::from_ref(&headers));
    match Http2Parser::new().parse_request(&partial) {
        Ok(Parsed::Incomplete) => {}
        other => panic!("open header block must be incomplete, got {other:?}"),
    }

    let complete = create_http2_request_with_preface(&[headers, continuation]);
    let request = match Http2Parser::new().parse_request(&complete) {
        Ok(Parsed::Complete(request)) => request,
        other => panic!("request must decode, got {other:?}"),
    };
    let names: Vec<&str> = request.headers.iter().map(|h| h.name.as_str()).collect();
    assert_eq!(names, ["user-agent", "accept"]);
}

/// `GET /` plus one 4000-byte header added to the dynamic table and referenced `references`
/// times by index 62 (one byte each).
fn repeated_large_header_block(references: usize) -> Vec<u8> {
    let mut block = vec![0x82, 0x84, 0x87, 0x40, 0x01, b'a'];
    block.extend_from_slice(&[0x7f, 0xa1, 0x1e]); // value length 4000, not Huffman-coded
    block.extend(std::iter::repeat_n(b'b', 4000));
    block.extend(std::iter::repeat_n(0xbe, references));
    block
}

#[test]
fn test_header_list_larger_than_the_limit_is_rejected() {
    // 12,000 one-byte references to a 4000-byte header: 16 KB on the wire, 48 MB decoded.
    let block = repeated_large_header_block(12_000);
    let headers = frame_with_flags(0x01, FLAG_END_STREAM | FLAG_END_HEADERS, 1, &block);
    let data = create_http2_request_with_preface(&[headers]);

    assert_parser_error(
        Http2Parser::new().parse_request(&data),
        Http2ParseError::HeaderListTooLarge(0),
    );
}

#[test]
fn test_header_list_limit_is_configurable_and_exact() {
    // Each header counts name + value + 32. The header and its two references are
    // 3 x (1 + 4000 + 32) = 12,099; `:method GET`, `:path /` and `:scheme https` add 124.
    let block = repeated_large_header_block(2);
    let headers = frame_with_flags(0x01, FLAG_END_STREAM | FLAG_END_HEADERS, 1, &block);
    let data = create_http2_request_with_preface(&[headers]);

    let request = match Http2Parser::new().parse_request(&data) {
        Ok(Parsed::Complete(request)) => request,
        other => panic!("request under the default limit must decode, got {other:?}"),
    };
    assert_eq!(request.headers.len(), 3);

    let exact = Http2Config { max_header_list_size: 12_223, ..Http2Config::default() };
    assert!(matches!(
        Http2Parser::with_config(exact).parse_request(&data),
        Ok(Parsed::Complete(_))
    ));

    let one_short = Http2Config { max_header_list_size: 12_222, ..Http2Config::default() };
    match Http2Parser::with_config(one_short).parse_request(&data) {
        Err(Http2ParseError::HeaderListTooLarge(12_222)) => {}
        other => panic!("expected HeaderListTooLarge(12222), got {other:?}"),
    }
}

/// HPACK literals: indexed ones enter the table that every stream shares (RFC 7541, 6.2).
fn literals(first_byte: u8, fields: &[(&str, &str)]) -> Vec<u8> {
    let mut block = Vec::new();
    for (name, value) in fields {
        block.extend([first_byte, name.len() as u8]);
        block.extend(name.bytes());
        block.push(value.len() as u8);
        block.extend(value.bytes());
    }
    block
}

const NOT_INDEXED: u8 = 0;
const INDEXED: u8 = 0x40;
/// The last literal that entered the table.
const LAST_INDEXED: u8 = 0x80 | 62;

fn headers(stream_id: u32, block: &[u8]) -> Vec<u8> {
    frame_with_flags(0x01, FLAG_END_HEADERS, stream_id, block)
}

/// Stream, status and headers of the response at the start of `frames`.
fn response_of(frames: &[Vec<u8>]) -> Option<(u32, u16, Vec<String>)> {
    let response = match Http2Parser::new().parse_response(&frames.concat()) {
        Ok(Parsed::Complete(response)) => response,
        Ok(Parsed::Incomplete) => return None,
        Err(e) => panic!("not read: {e}"),
    };
    let headers = response
        .headers
        .iter()
        .map(|h| format!("{}={}", h.name, h.value.as_deref().unwrap_or("-")));
    Some((response.stream_id, response.status, headers.collect()))
}

#[test]
fn test_trailers_are_not_headers_of_the_response() {
    let response = headers(1, &literals(NOT_INDEXED, &[(":status", "200"), ("server", "nginx")]));
    let expected = Some((1, 200, vec!["server=nginx".to_string()]));
    assert_eq!(response_of(std::slice::from_ref(&response)), expected);

    let trailers = headers(1, &literals(NOT_INDEXED, &[("grpc-status", "0")]));
    let broken = headers(1, &[0xff]);
    let open = frame_with_flags(0x01, 0, 1, &[]);
    for next in [trailers, broken, open] {
        assert_eq!(response_of(&[response.clone(), next]), expected);
    }
}

#[test]
fn test_trailers_are_not_headers_of_the_request() {
    let trailers = headers(1, &literals(NOT_INDEXED, &[("x-checksum", "1")]));
    let data = [request_with_fields(&[("accept", "*/*")]), trailers].concat();
    let request = Http2Parser::new().parse_request(&data);
    let Ok(Parsed::Complete(request)) = request else {
        panic!("not read: {request:?}");
    };
    let names: Vec<&str> = request.headers.iter().map(|h| h.name.as_str()).collect();
    assert_eq!(names, ["accept"]);
}

/// RFC 9113, 8.1: any number of interim responses come before the final one.
#[test]
fn test_interim_responses_are_skipped() {
    let interim =
        |status| headers(1, &literals(NOT_INDEXED, &[(":status", status), ("link", "a")]));
    let last = headers(1, &literals(NOT_INDEXED, &[(":status", "200"), ("server", "nginx")]));
    assert_eq!(response_of(&[interim("103")]), None);
    assert_eq!(
        response_of(&[interim("100"), interim("103"), last]),
        Some((1, 200, vec!["server=nginx".to_string()]))
    );
}

/// The header blocks before the final response, of any stream, change the HPACK table it uses
/// (RFC 9113, 4.3).
#[test]
fn test_header_blocks_are_decoded_in_the_order_they_were_sent() {
    let last = headers(1, &[0x88, LAST_INDEXED]); // `:status: 200` and `server: nginx`
    let expected = Some((1, 200, vec!["server=nginx".to_string()]));
    let interim = [
        literals(NOT_INDEXED, &[(":status", "103")]),
        literals(INDEXED, &[("server", "nginx")]),
    ];
    assert_eq!(response_of(&[headers(1, &interim.concat()), last.clone()]), expected);

    // PUSH_PROMISE: padding length, promised stream, header block and padding (RFC 9113, 6.6).
    let block = literals(INDEXED, &[("server", "nginx")]);
    let promise = [&[2, 0, 0, 0, 2][..], &block, &[0, 0]].concat();
    let promise = frame_with_flags(0x05, FLAG_END_HEADERS | FLAG_PADDED, 1, &promise);
    assert_eq!(response_of(&[promise, last]), expected);
}

/// No other frame comes inside a header block (RFC 9113, 4.3).
#[test]
fn test_frame_inside_a_header_block_is_an_error() {
    let (first, rest) = (&[0x88][..], &[0x0f, 39, 1, b'a'][..]);
    let start = frame_with_flags(0x01, 0, 1, first);
    let end = frame_with_flags(0x09, FLAG_END_HEADERS, 1, rest);
    assert!(response_of(&[start.clone(), end.clone()]).is_some());
    for other in [
        create_http2_frame(0x06, 0, &[0; 8]),
        frame_with_flags(0x09, FLAG_END_HEADERS, 3, rest),
        headers(1, first),
    ] {
        let data = [start.clone(), other, end.clone()].concat();
        let response = Http2Parser::new().parse_response(&data);
        assert_broken_block(response, "frame inside it");
    }
}

/// A frame of any size, without its payload: enough to know that it will not be read.
const FRAME_TOO_LARGE: [u8; 9] = [0x00, 0x40, 0x01, 0x01, 0x04, 0x00, 0x00, 0x00, 0x01];

#[test]
fn test_a_frame_too_large_is_an_error_at_once() {
    let parser = Http2Parser::new();
    let request = [HTTP2_CONNECTION_PREFACE, &FRAME_TOO_LARGE].concat();
    assert_parser_error(parser.parse_request(&request), Http2ParseError::FrameTooLarge(0));
    assert_parser_error(parser.parse_response(&FRAME_TOO_LARGE), Http2ParseError::FrameTooLarge(0));
}
