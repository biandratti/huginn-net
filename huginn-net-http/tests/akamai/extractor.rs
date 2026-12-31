use crate::complete;
use huginn_net_http::akamai_extractor::{
    extract_akamai_fingerprint, parse_priority_payload, parse_settings_payload,
    parse_window_update_payload,
};
use huginn_net_http::{
    Http2Frame, HuginnNetHttpError, Malformed, Parsed, SettingId, SettingParameter,
};

#[test]
fn test_parse_settings_payload() {
    let payload = vec![
        0x00, 0x01, // ID: HEADER_TABLE_SIZE (1)
        0x00, 0x00, 0x10, 0x00, // Value: 4096
        0x00, 0x02, // ID: ENABLE_PUSH (2)
        0x00, 0x00, 0x00, 0x00, // Value: 0
    ];

    let Some(settings) = parse_settings_payload(&payload) else {
        panic!("a whole number of parameters must parse");
    };

    assert_eq!(settings.len(), 2);
    assert_eq!(settings[0].id, SettingId::HeaderTableSize);
    assert_eq!(settings[0].value, 4096);
    assert_eq!(settings[1].id, SettingId::EnablePush);
    assert_eq!(settings[1].value, 0);
}

#[test]
fn test_parse_settings_payload_chrome() {
    let payload = vec![
        0x00, 0x01, 0x00, 0x01, 0x00, 0x00, // HEADER_TABLE_SIZE: 65536
        0x00, 0x02, 0x00, 0x00, 0x00, 0x00, // ENABLE_PUSH: 0
        0x00, 0x03, 0x00, 0x00, 0x03, 0xE8, // MAX_CONCURRENT_STREAMS: 1000
        0x00, 0x04, 0x00, 0x60, 0x00, 0x00, // INITIAL_WINDOW_SIZE: 6291456 (0x600000)
        0x00, 0x05, 0x00, 0x00, 0x40, 0x00, // MAX_FRAME_SIZE: 16384
        0x00, 0x06, 0x00, 0x04, 0x00, 0x00, // MAX_HEADER_LIST_SIZE: 262144
    ];

    let Some(settings) = parse_settings_payload(&payload) else {
        panic!("a whole number of parameters must parse");
    };

    assert_eq!(settings.len(), 6);
    assert_eq!(settings[0], SettingParameter { id: SettingId::HeaderTableSize, value: 65536 });
    assert_eq!(settings[1], SettingParameter { id: SettingId::EnablePush, value: 0 });
    assert_eq!(
        settings[2],
        SettingParameter { id: SettingId::MaxConcurrentStreams, value: 1000 }
    );
    assert_eq!(
        settings[3],
        SettingParameter { id: SettingId::InitialWindowSize, value: 6291456 }
    );
    assert_eq!(settings[4], SettingParameter { id: SettingId::MaxFrameSize, value: 16384 });
    assert_eq!(
        settings[5],
        SettingParameter { id: SettingId::MaxHeaderListSize, value: 262144 }
    );
}

#[test]
fn test_parse_window_update_payload() {
    let payload = vec![0x00, 0xEF, 0x00, 0x01]; // 15663105 = 0xEF0001
    let result = parse_window_update_payload(&payload);
    assert!(result.is_some(), "Failed to parse valid WINDOW_UPDATE payload");
    if let Some(increment) = result {
        assert_eq!(increment, 15663105);
    }
}

#[test]
fn test_parse_window_update_payload_firefox() {
    let payload = vec![0x00, 0xBF, 0x00, 0x01]; // 12517377 = 0xBF0001
    let result = parse_window_update_payload(&payload);
    assert!(result.is_some(), "Failed to parse valid Firefox WINDOW_UPDATE payload");
    if let Some(increment) = result {
        assert_eq!(increment, 12517377);
    }
}

/// The first bit is reserved and is not part of the increment (RFC 9113, 6.9).
#[test]
fn test_parse_window_update_payload_reserved_bit() {
    assert_eq!(parse_window_update_payload(&[0x80, 0xBF, 0x00, 0x01]), Some(12517377));
}

#[test]
fn test_parse_window_update_payload_too_short() {
    let payload = vec![0x00, 0xEE, 0xFC];
    let result = parse_window_update_payload(&payload);
    assert!(result.is_none());
}

#[test]
fn test_parse_priority_payload() {
    let payload = vec![
        0x00, 0x00, 0x00, 0x00, // depends_on: 0 (no exclusive bit)
        220,  // weight: 220
    ];

    let result = parse_priority_payload(1, &payload);
    assert!(result.is_some(), "Failed to parse valid PRIORITY payload");
    if let Some(priority) = result {
        assert_eq!(priority.stream_id, 1);
        assert!(!priority.exclusive);
        assert_eq!(priority.depends_on, 0);
        assert_eq!(priority.weight, 220);
    }
}

#[test]
fn test_parse_priority_payload_exclusive() {
    let payload = vec![
        0x80, 0x00, 0x00, 0x03, // depends_on: 3 with exclusive bit set
        200,  // weight: 200
    ];

    let result = parse_priority_payload(5, &payload);
    assert!(result.is_some(), "Failed to parse valid PRIORITY payload with exclusive bit");
    if let Some(priority) = result {
        assert_eq!(priority.stream_id, 5);
        assert!(priority.exclusive);
        assert_eq!(priority.depends_on, 3);
        assert_eq!(priority.weight, 200);
    }
}

#[test]
fn test_parse_priority_payload_too_short() {
    let payload = vec![0x00, 0x00, 0x00];
    let result = parse_priority_payload(1, &payload);
    assert!(result.is_none());
}

#[test]
fn test_headers_priority_flag_pseudo_headers_not_empty_regression() {
    // SETTINGS frame (type=0x4, flags=0, stream_id=0)
    // Encodes MAX_CONCURRENT_STREAMS=100
    let settings_frame = Http2Frame::new(0x4, 0x00, 0, vec![0x00, 0x03, 0x00, 0x00, 0x00, 0x64]);

    // HEADERS frame with FLAG_PRIORITY (0x20) | FLAG_END_HEADERS (0x04) on stream 1.
    // RFC 9113 section 6.2 payload layout when PRIORITY flag is set:
    //   [E(1b) + StreamDep(31b) = 4 bytes] [Weight(1 byte)] [HPACK block...]
    //
    // HPACK static table:
    //   index 2 → :method GET   (0x82)
    //   index 4 → :path  /      (0x84)
    //   index 6 → :scheme https (0x86)
    //   index 1 → :authority "" (0x41 + literal)

    let headers_payload = vec![
        // priority data (5 bytes, RFC 9113 section 6.3)
        0x00, 0x00, 0x00, 0x00, // E=0, StreamDep=0
        0xFF, // Weight=255
        // HPACK indexed header fields
        0x82, // :method  = GET   (static index 2)
        0x84, // :path    = /     (static index 4)
        0x86, // :scheme  = https (static index 6)
    ];
    let headers_frame = Http2Frame::new(0x1, 0x24, 1, headers_payload);

    let fp = complete(&[settings_frame, headers_frame]);

    assert!(
        !fp.pseudo_header_order.is_empty(),
        "pseudo-header segment must not be empty (bug: priority bytes consumed as HPACK); \
         fingerprint='{}'",
        fp
    );
    assert!(
        !fp.to_string().ends_with('|'),
        "fingerprint must not end with '|' (empty pseudo-headers); \
         fingerprint='{}'",
        fp
    );

    // :method must be the first pseudo-header decoded
    use huginn_net_http::PseudoHeader;
    assert_eq!(
        fp.pseudo_header_order[0],
        PseudoHeader::Method,
        "first pseudo-header must be :method; fingerprint='{}'",
        fp
    );
}

#[test]
fn test_headers_no_priority_flag_pseudo_headers_decoded() {
    let settings_frame = Http2Frame::new(0x4, 0x00, 0, vec![0x00, 0x03, 0x00, 0x00, 0x00, 0x64]);

    // Pure HPACK, no priority prefix
    let headers_frame = Http2Frame::new(
        0x1,
        0x04, // FLAG_END_HEADERS only
        1,
        vec![0x82, 0x84, 0x86], // :method GET, :path /, :scheme https
    );

    let fp = complete(&[settings_frame, headers_frame]);

    assert!(!fp.pseudo_header_order.is_empty(), "fingerprint='{fp}'");
    assert!(!fp.to_string().ends_with('|'), "fingerprint='{fp}'");

    use huginn_net_http::PseudoHeader;
    assert_eq!(fp.pseudo_header_order[0], PseudoHeader::Method);
}

#[test]
fn test_headers_priority_flag_truncated_payload_returns_error() {
    use huginn_net_http::HuginnNetHttpError;
    let settings_frame = Http2Frame::new(0x4, 0x00, 0, vec![0x00, 0x03, 0x00, 0x00, 0x00, 0x64]);

    // FLAG_PRIORITY (0x20) set but only 2 bytes, needs 5 for the priority block
    let headers_frame = Http2Frame::new(0x1, 0x24, 1, vec![0x00, 0x00]);

    let result = extract_akamai_fingerprint(&[settings_frame, headers_frame]);
    assert!(
        matches!(result, Err(HuginnNetHttpError::MalformedPseudoHeaders(_))),
        "truncated PRIORITY block must return MalformedPseudoHeaders, got: {result:?}"
    );
}

#[test]
fn test_parse_settings_empty_payload() {
    assert_eq!(parse_settings_payload(&[]), Some(Vec::new()));
}

#[test]
fn test_parse_settings_incomplete_setting() {
    let payload = vec![
        0x00, 0x01, 0x00, 0x00, 0x10, 0x00, // Complete setting
        0x00, 0x02, 0x00, // Incomplete setting (missing 3 bytes)
    ];
    assert_eq!(parse_settings_payload(&payload), None);
}

#[test]
fn test_parse_payloads_longer_than_the_frame_type_allows() {
    assert_eq!(parse_window_update_payload(&[0x00, 0x00, 0x03, 0xE8, 0x00]), None);
    assert_eq!(parse_priority_payload(1, &[0x00, 0x00, 0x00, 0x00, 220, 0x00]), None);
}

const SETTINGS_ONE: [u8; 6] = [0x00, 0x03, 0x00, 0x00, 0x00, 0x64];

fn request() -> Http2Frame {
    // :method GET, :scheme http, :path /
    Http2Frame::new(0x1, 0x5, 1, vec![0x82, 0x86, 0x84])
}

fn fingerprint_of(frames: &[Http2Frame]) -> String {
    complete(frames).to_string()
}

#[test]
fn test_settings_frame_without_parameters_is_a_settings_frame() {
    // A client that keeps every default sends an empty SETTINGS frame: valid, and not the
    // same as sending none.
    let frames = [Http2Frame::new(0x4, 0, 0, Vec::new()), request()];
    assert_eq!(fingerprint_of(&frames), "|00|0|m,s,p");

    assert!(matches!(
        extract_akamai_fingerprint(&[request()]),
        Err(HuginnNetHttpError::NoSettingsFrame)
    ));
}

#[test]
fn test_settings_acknowledgement_is_not_the_client_settings() {
    let ack = Http2Frame::new(0x4, 0x1, 0, Vec::new());

    assert!(matches!(
        extract_akamai_fingerprint(&[ack.clone(), request()]),
        Err(HuginnNetHttpError::NoSettingsFrame)
    ));

    let frames = [ack, Http2Frame::new(0x4, 0, 0, SETTINGS_ONE.to_vec()), request()];
    assert_eq!(fingerprint_of(&frames), "3:100|00|0|m,s,p");
}

#[test]
fn test_frames_with_an_invalid_size_are_errors() {
    let settings = Http2Frame::new(0x4, 0, 0, SETTINGS_ONE.to_vec());
    let cases = [
        vec![
            Http2Frame::new(0x4, 0, 0, vec![0x00, 0x03, 0x00, 0x00, 0x00, 0x64, 0x00]),
            request(),
        ],
        vec![settings.clone(), Http2Frame::new(0x8, 0, 0, vec![0x00, 0x00, 0x03]), request()],
        vec![settings, Http2Frame::new(0x2, 0, 3, vec![0x00, 0x00, 0x00]), request()],
    ];
    for frames in cases {
        let result = extract_akamai_fingerprint(&frames);
        assert!(
            matches!(result, Err(HuginnNetHttpError::MalformedFrame(_))),
            "expected MalformedFrame, got: {result:?}"
        );
    }
}

/// A broken frame that the fingerprint does not use is in `malformed`, as in the request.
#[test]
fn test_frames_that_the_fingerprint_does_not_use_can_be_broken() {
    let settings = Http2Frame::new(0x4, 0, 0, SETTINGS_ONE.to_vec());
    let second_settings = Http2Frame::new(0x4, 0, 0, vec![0x00, 0x03]);
    let stream_window = Http2Frame::new(0x8, 0, 1, vec![0x00]);
    let after_the_request = Http2Frame::new(0x2, 0, 3, vec![0x00]);
    let frames = [settings, second_settings, stream_window, request(), after_the_request];

    let expected = vec![
        Malformed { position: 1, content: vec![0x00, 0x03] },
        Malformed { position: 2, content: vec![0x00] },
    ];
    match extract_akamai_fingerprint(&frames) {
        Ok(Parsed::Complete(parsed)) => {
            assert_eq!(parsed.akamai.to_string(), "3:100|00|0|m,s,p");
            assert_eq!(parsed.malformed, expected);
        }
        other => panic!("expected a fingerprint, got: {other:?}"),
    }
}

#[test]
fn test_window_update_of_zero_is_kept_as_sent() {
    let settings = Http2Frame::new(0x4, 0, 0, SETTINGS_ONE.to_vec());
    let zero = Http2Frame::new(0x8, 0, 0, vec![0x00, 0x00, 0x00, 0x00]);

    let fingerprint = complete(&[settings, zero, request()]);
    assert_eq!(fingerprint.window_update, Some(0));
    assert_eq!(fingerprint.to_string(), "3:100|0|0|m,s,p");
}

#[test]
fn test_pseudo_header_with_a_value_that_is_not_utf8_keeps_its_place() {
    // :method GET, :authority with the value 0xFF 0xFE (literal, name index 1), :path /
    let block = vec![0x82, 0x01, 0x02, 0xFF, 0xFE, 0x84];
    let frames = [
        Http2Frame::new(0x4, 0, 0, SETTINGS_ONE.to_vec()),
        Http2Frame::new(0x1, 0x5, 1, block),
    ];
    assert_eq!(fingerprint_of(&frames), "3:100|00|0|m,a,p");
}

#[test]
fn test_request_without_pseudo_headers_is_malformed() {
    // One regular header: literal without indexing, name "a", value "b".
    let block = vec![0x00, 0x01, b'a', 0x01, b'b'];
    let frames = [
        Http2Frame::new(0x4, 0, 0, SETTINGS_ONE.to_vec()),
        Http2Frame::new(0x1, 0x5, 1, block),
    ];
    let result = extract_akamai_fingerprint(&frames);
    assert!(
        matches!(result, Err(HuginnNetHttpError::MalformedPseudoHeaders(_))),
        "expected MalformedPseudoHeaders, got: {result:?}"
    );
}

#[test]
fn test_frames_after_the_first_request_are_not_part_of_the_fingerprint() {
    let settings = Http2Frame::new(0x4, 0, 0, vec![0x00, 0x01, 0x00, 0x01, 0x00, 0x00]);
    let window_update = Http2Frame::new(0x8, 0, 0, vec![0x00, 0x00, 0x03, 0xE8]);
    // :method GET, :scheme http, :path / with END_HEADERS
    let request = Http2Frame::new(0x1, 0x4, 1, vec![0x82, 0x86, 0x84]);
    let priority = Http2Frame::new(0x2, 0, 3, vec![0x00, 0x00, 0x00, 0x00, 200]);

    let through_request = [settings.clone(), window_update.clone(), request.clone()];
    let expected = "1:65536|1000|0|m,s,p";
    assert_eq!(fingerprint_of(&through_request), expected);

    // Frames a caller happened to read after the request change nothing.
    let later_window_update = Http2Frame::new(0x8, 0, 0, vec![0x00, 0x00, 0x00, 0x07]);
    let with_later = [settings.clone(), request.clone(), priority.clone(), later_window_update];
    assert_eq!(fingerprint_of(&with_later), "1:65536|00|0|m,s,p");

    // Before the request, the same PRIORITY frame is part of it.
    let with_earlier = [settings, window_update, priority, request];
    assert_eq!(fingerprint_of(&with_earlier), "1:65536|1000|3:0:0:201|m,s,p");
}
