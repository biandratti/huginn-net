use huginn_net_http::http2_fingerprint_extractor::Http2FingerprintExtractor;
use huginn_net_http::http2_parser::HTTP2_CONNECTION_PREFACE;
use huginn_net_http::{HuginnNetHttpError, Parsed};

const SETTINGS: u8 = 0x04;
const HEADERS: u8 = 0x01;
const PRIORITY: u8 = 0x02;
const PING: u8 = 0x06;
const WINDOW_UPDATE: u8 = 0x08;
const CONTINUATION: u8 = 0x09;
const END_HEADERS: u8 = 0x04;

/// An HTTP/2 frame: [length:24][type:8][flags:8][stream_id:32][payload]
fn frame(frame_type: u8, flags: u8, stream_id: u32, payload: &[u8]) -> Vec<u8> {
    let length = u32::try_from(payload.len()).unwrap_or_else(|e| panic!("payload length: {e}"));
    let mut frame = length.to_be_bytes()[1..].to_vec();
    frame.push(frame_type);
    frame.push(flags);
    frame.extend_from_slice(&(stream_id & 0x7FFF_FFFF).to_be_bytes());
    frame.extend_from_slice(payload);
    frame
}

/// A SETTINGS frame: each setting is [id:16][value:32]
fn settings_frame(settings: &[(u16, u32)]) -> Vec<u8> {
    let mut payload = Vec::new();
    for (id, value) in settings {
        payload.extend_from_slice(&id.to_be_bytes());
        payload.extend_from_slice(&value.to_be_bytes());
    }
    frame(SETTINGS, 0, 0, &payload)
}

fn window_update_frame(increment: u32) -> Vec<u8> {
    frame(WINDOW_UPDATE, 0, 0, &(increment & 0x7FFF_FFFF).to_be_bytes())
}

/// A PRIORITY frame: [E:1][stream dependency:31][weight:8]
fn priority_frame(stream_id: u32, depends_on: u32, weight: u8) -> Vec<u8> {
    let mut payload = depends_on.to_be_bytes().to_vec();
    payload.push(weight);
    frame(PRIORITY, 0, stream_id, &payload)
}

/// HPACK block of `:method GET`, `:scheme http`, `:path /` (static table indexes 2, 6, 4).
const REQUEST_BLOCK: &[u8] = &[0x82, 0x86, 0x84];

/// The first request of stream 1, as one HEADERS frame.
fn headers_frame() -> Vec<u8> {
    frame(HEADERS, END_HEADERS, 1, REQUEST_BLOCK)
}

/// Preface, SETTINGS, WINDOW_UPDATE and the first request.
fn connection_start() -> Vec<u8> {
    [
        HTTP2_CONNECTION_PREFACE,
        &settings_frame(&[(1, 65536), (2, 0), (4, 6_291_456)]),
        &window_update_frame(15_663_105),
        &headers_frame(),
    ]
    .concat()
}

const CONNECTION_START_FINGERPRINT: &str = "1:65536;2:0;4:6291456|15663105|0|m,s,p";

/// Feeds the pieces in order and returns the fingerprint string, if one came out.
fn feed(extractor: &mut Http2FingerprintExtractor, pieces: &[&[u8]]) -> Option<String> {
    let mut found = None;
    for piece in pieces {
        match extractor.add_bytes(piece) {
            Ok(Parsed::Complete(fingerprint)) => found = Some(fingerprint.to_string()),
            Ok(Parsed::Incomplete) => assert_eq!(found, None, "it was complete"),
            Err(e) => panic!("add_bytes failed: {e}"),
        }
    }
    found
}

#[test]
fn test_new_and_default_have_no_fingerprint() {
    for extractor in [Http2FingerprintExtractor::new(), Http2FingerprintExtractor::default()] {
        assert!(!extractor.fingerprint_extracted());
        assert!(extractor.get_fingerprint().is_none());
    }
}

#[test]
fn test_no_fingerprint_without_enough_data() {
    let cases: [(&str, Vec<u8>); 5] = [
        ("nothing", Vec::new()),
        ("part of a frame header", vec![0x00, 0x00, 0x00, 0x04, 0x00]),
        ("preface only", HTTP2_CONNECTION_PREFACE.to_vec()),
        (
            "frame without its payload",
            vec![0x00, 0x03, 0xE8, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00],
        ),
        ("a frame that is not part of the fingerprint", frame(PING, 0, 0, &[0; 8])),
    ];
    for (what, data) in cases {
        let mut extractor = Http2FingerprintExtractor::new();
        assert_eq!(feed(&mut extractor, &[&data]), None, "{what}");
        assert!(!extractor.fingerprint_extracted(), "{what}");
    }
}

#[test]
fn test_settings_alone_are_not_a_fingerprint() {
    // The pseudo-header order is part of the fingerprint: it waits for the first request.
    let mut extractor = Http2FingerprintExtractor::new();
    let start = [HTTP2_CONNECTION_PREFACE, &settings_frame(&[(1, 65536)])].concat();
    assert_eq!(feed(&mut extractor, &[&start, &window_update_frame(1000)]), None);
    assert!(!extractor.fingerprint_extracted());

    assert_eq!(
        feed(&mut extractor, &[&headers_frame()]).as_deref(),
        Some("1:65536|1000|0|m,s,p")
    );
    assert!(extractor.fingerprint_extracted());
}

#[test]
fn test_fingerprint_in_one_read() {
    let mut extractor = Http2FingerprintExtractor::new();
    assert_eq!(
        feed(&mut extractor, &[&connection_start()]).as_deref(),
        Some(CONNECTION_START_FINGERPRINT)
    );
    let Some(fingerprint) = extractor.get_fingerprint() else {
        panic!("fingerprint must be kept");
    };
    assert_eq!(fingerprint.to_string(), CONNECTION_START_FINGERPRINT);
    assert_eq!(fingerprint.settings.len(), 3);
    assert_eq!(fingerprint.window_update, Some(15_663_105));
}

#[test]
fn test_fingerprint_without_preface() {
    let mut extractor = Http2FingerprintExtractor::new();
    let data = connection_start();
    assert_eq!(
        feed(&mut extractor, &[&data[HTTP2_CONNECTION_PREFACE.len()..]]).as_deref(),
        Some(CONNECTION_START_FINGERPRINT)
    );
}

#[test]
fn test_fingerprint_is_the_same_for_every_split_of_the_bytes() {
    let data = connection_start();

    // Two reads, cut at every byte: inside the preface, inside a frame header, between frames.
    for cut in 1..data.len() {
        let mut extractor = Http2FingerprintExtractor::new();
        assert_eq!(
            feed(&mut extractor, &[&data[..cut], &data[cut..]]).as_deref(),
            Some(CONNECTION_START_FINGERPRINT),
            "cut at {cut}"
        );
    }

    // One byte per read.
    let mut extractor = Http2FingerprintExtractor::new();
    let bytes: Vec<&[u8]> = data.chunks(1).collect();
    assert_eq!(feed(&mut extractor, &bytes).as_deref(), Some(CONNECTION_START_FINGERPRINT));
}

/// The preface is only at the start (RFC 9113, 3.4). A second one is a broken frame.
#[test]
fn test_second_preface_is_never_skipped() {
    let data = [HTTP2_CONNECTION_PREFACE, &connection_start()].concat();
    for at in 0..data.len() {
        let (first, second) = data.split_at(at);
        let mut extractor = Http2FingerprintExtractor::new();
        // Read as a frame, it is too large.
        let result = match extractor.add_bytes(first) {
            Ok(Parsed::Incomplete) => extractor.add_bytes(second),
            result => result,
        };
        assert!(matches!(result, Err(HuginnNetHttpError::MalformedFrame(_))), "{at}: {result:?}");
    }
}

#[test]
fn test_priority_frames_before_the_request_are_kept_across_reads() {
    let mut extractor = Http2FingerprintExtractor::new();
    let fingerprint = feed(
        &mut extractor,
        &[
            HTTP2_CONNECTION_PREFACE,
            &settings_frame(&[(1, 65536)]),
            &window_update_frame(1000),
            &priority_frame(3, 0, 200),
            &priority_frame(5, 0, 100),
            &headers_frame(),
        ],
    );
    assert_eq!(fingerprint.as_deref(), Some("1:65536|1000|3:0:0:201,5:0:0:101|m,s,p"));
}

#[test]
fn test_frames_after_the_first_request_do_not_change_the_fingerprint() {
    // A PRIORITY frame after the request, in the same read as the request or in a later one.
    let later = priority_frame(3, 0, 200);
    let same_read = [connection_start(), later.clone()].concat();

    let mut extractor = Http2FingerprintExtractor::new();
    assert_eq!(
        feed(&mut extractor, &[&same_read]).as_deref(),
        Some(CONNECTION_START_FINGERPRINT)
    );

    let mut extractor = Http2FingerprintExtractor::new();
    assert_eq!(
        feed(&mut extractor, &[&connection_start(), &later]).as_deref(),
        Some(CONNECTION_START_FINGERPRINT)
    );
}

#[test]
fn test_header_block_split_over_continuation_waits_for_its_end() {
    let mut extractor = Http2FingerprintExtractor::new();
    let start = [
        HTTP2_CONNECTION_PREFACE,
        &settings_frame(&[(1, 65536)]),
        // HEADERS without END_HEADERS: the block goes on in CONTINUATION.
        &frame(HEADERS, 0, 1, &REQUEST_BLOCK[..1]),
    ]
    .concat();
    assert_eq!(feed(&mut extractor, &[&start]), None);

    let end = frame(CONTINUATION, END_HEADERS, 1, &REQUEST_BLOCK[1..]);
    assert_eq!(feed(&mut extractor, &[&end]).as_deref(), Some("1:65536|00|0|m,s,p"));
}

#[test]
fn test_bytes_after_the_fingerprint_are_ignored() {
    let mut extractor = Http2FingerprintExtractor::new();
    assert!(feed(&mut extractor, &[&connection_start()]).is_some());

    let more = [settings_frame(&[(3, 100)]), frame(HEADERS, END_HEADERS, 3, REQUEST_BLOCK)];
    assert_eq!(
        feed(&mut extractor, &[&more[0], &more[1]]).as_deref(),
        Some(CONNECTION_START_FINGERPRINT)
    );
}

#[test]
fn test_request_without_settings_is_an_error() {
    // SETTINGS is the first frame a client sends (RFC 9113 section 3.4). A request with no
    // SETTINGS before it is not the start of a connection.
    let mut extractor = Http2FingerprintExtractor::new();
    let result = extractor.add_bytes(&headers_frame());
    assert!(matches!(result, Err(HuginnNetHttpError::NoSettingsFrame)), "{result:?}");
    assert!(!extractor.fingerprint_extracted());
}

#[test]
fn test_settings_frame_without_parameters_gives_a_fingerprint() {
    // A client that keeps every default sends an empty SETTINGS frame. It is still the start
    // of a connection: the first part of the fingerprint is empty.
    let mut extractor = Http2FingerprintExtractor::new();
    let data = [frame(SETTINGS, 0, 0, &[]), headers_frame()].concat();
    assert_eq!(feed(&mut extractor, &[&data]).as_deref(), Some("|00|0|m,s,p"));
}

#[test]
fn test_corrupt_header_block_is_an_error() {
    let mut extractor = Http2FingerprintExtractor::new();
    // Index 0 is not a valid HPACK index.
    let data = [settings_frame(&[(1, 65536)]), frame(HEADERS, END_HEADERS, 1, &[0x80])].concat();
    let result = extractor.add_bytes(&data);
    assert!(
        matches!(result, Err(HuginnNetHttpError::MalformedPseudoHeaders(_))),
        "{result:?}"
    );
    assert!(!extractor.fingerprint_extracted());
}

#[test]
fn test_capture_without_a_request_ends_at_the_limit() {
    let limit = Http2FingerprintExtractor::DEFAULT_MAX_CAPTURED_BYTES;
    let ping = frame(PING, 0, 0, &[0; 8]);
    let mut extractor = Http2FingerprintExtractor::new();
    assert_eq!(feed(&mut extractor, &[&settings_frame(&[(1, 65536)])]), None);

    let mut fed = settings_frame(&[(1, 65536)]).len();
    let error = loop {
        match extractor.add_bytes(&ping) {
            Ok(Parsed::Incomplete) => fed = fed.saturating_add(ping.len()),
            Ok(Parsed::Complete(fingerprint)) => panic!("no request was sent: {fingerprint:?}"),
            Err(error) => break error,
        }
        assert!(fed <= limit, "the capture must end at the limit");
    };
    assert!(matches!(error, HuginnNetHttpError::NoRequestHeaders), "{error:?}");

    // Over: a request that arrives now is not read.
    let result = extractor.add_bytes(&headers_frame());
    assert!(matches!(result, Err(HuginnNetHttpError::Parse(_))), "{result:?}");
}

#[test]
fn test_request_that_ends_exactly_at_the_limit_is_read() {
    let limit = Http2FingerprintExtractor::DEFAULT_MAX_CAPTURED_BYTES;
    let start = settings_frame(&[(1, 65536)]);
    let request = headers_frame();
    let ping = frame(PING, 0, 0, &[0; 8]);
    let room = limit
        .saturating_sub(start.len())
        .saturating_sub(request.len());
    // PING frames and one frame with a shorter payload fill the room to the byte.
    let pings = room / ping.len();
    let rest = room % ping.len();
    let filler = if rest == 0 {
        ping.repeat(pings)
    } else {
        let short = rest.saturating_add(ping.len()).saturating_sub(9);
        [ping.repeat(pings.saturating_sub(1)), frame(PING, 0, 0, &vec![0; short])].concat()
    };
    let data = [start, filler, request].concat();
    assert_eq!(data.len(), limit);

    let mut extractor = Http2FingerprintExtractor::new();
    assert_eq!(feed(&mut extractor, &[&data]).as_deref(), Some("1:65536|00|0|m,s,p"));

    // One byte more before the request and it does not fit.
    let mut extractor = Http2FingerprintExtractor::new();
    let late = [&[0u8, 0, 0, PING, 0, 0, 0, 0, 0][..], &data].concat();
    let result = extractor.add_bytes(&late);
    assert!(matches!(result, Err(HuginnNetHttpError::NoRequestHeaders)), "{result:?}");
}

#[test]
fn test_reset_starts_a_new_connection() {
    let mut extractor = Http2FingerprintExtractor::new();
    assert!(feed(&mut extractor, &[&connection_start()]).is_some());

    extractor.reset();
    assert!(!extractor.fingerprint_extracted());
    assert!(extractor.get_fingerprint().is_none());

    // Reset in the middle of a connection drops what was read.
    let start = [HTTP2_CONNECTION_PREFACE, &settings_frame(&[(1, 1)])].concat();
    assert_eq!(feed(&mut extractor, &[&start]), None);
    extractor.reset();
    assert_eq!(
        feed(&mut extractor, &[&connection_start()]).as_deref(),
        Some(CONNECTION_START_FINGERPRINT)
    );
}

#[test]
fn test_capture_limit_is_configurable_and_kept_by_reset() {
    let data = connection_start();
    // One byte short of the connection start: the request does not fit.
    let mut extractor = Http2FingerprintExtractor::with_max_captured_bytes(data.len() - 1);
    let result = extractor.add_bytes(&data);
    assert!(matches!(result, Err(HuginnNetHttpError::NoRequestHeaders)), "{result:?}");

    extractor.reset();
    let result = extractor.add_bytes(&data);
    assert!(matches!(result, Err(HuginnNetHttpError::NoRequestHeaders)), "{result:?}");

    let mut extractor = Http2FingerprintExtractor::with_max_captured_bytes(data.len());
    assert_eq!(feed(&mut extractor, &[&data]).as_deref(), Some(CONNECTION_START_FINGERPRINT));
}

#[test]
fn test_a_frame_too_large_is_an_error_at_once() {
    // The header of a HEADERS frame of 2^14 + 1 bytes: more than a client may send (RFC 9113, 4.2).
    let too_large = [0x00, 0x40, 0x01, HEADERS, END_HEADERS, 0x00, 0x00, 0x00, 0x01];
    let mut extractor = Http2FingerprintExtractor::new();
    assert!(matches!(
        extractor.add_bytes(&settings_frame(&[(3, 100)])),
        Ok(Parsed::Incomplete)
    ));
    let result = extractor.add_bytes(&too_large);
    assert!(matches!(result, Err(HuginnNetHttpError::MalformedFrame(_))), "{result:?}");
}

/// After an error the extractor does not ask for more data: it fails until it is reset.
#[test]
fn test_extractor_fails_until_reset() {
    let mut extractor = Http2FingerprintExtractor::new();
    let result = extractor.add_bytes(&[0xff; 9]);
    assert!(matches!(result, Err(HuginnNetHttpError::MalformedFrame(_))), "{result:?}");
    let result = extractor.add_bytes(&connection_start());
    assert!(matches!(result, Err(HuginnNetHttpError::Parse(_))), "{result:?}");

    extractor.reset();
    assert_eq!(
        feed(&mut extractor, &[&connection_start()]).as_deref(),
        Some(CONNECTION_START_FINGERPRINT)
    );
}
