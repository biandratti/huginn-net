use super::{AkamaiFingerprint, Http2Priority, PseudoHeader, SettingId, SettingParameter};
use crate::error::HuginnNetHttpError;
use crate::http2::frames::{
    Http2Frame, Http2FrameType, first_request_end, header_blocks, settings_pairs,
};
use crate::http2::parser::Http2Parser;
use loona_hpack::Decoder;

/// Extract Akamai HTTP/2 fingerprint directly from raw bytes
///
/// This is a convenience function that combines parsing HTTP/2 frames and extracting
/// the Akamai fingerprint in a single call. Automatically handles the HTTP/2 connection
/// preface if present.
///
/// # Parameters
/// - `data`: Raw HTTP/2 frame data (may include connection preface)
///
/// # Returns
/// - `Ok(AkamaiFingerprint)` if the data holds a SETTINGS frame and a complete first request
/// - `Err(NoSettingsFrame)` if no SETTINGS frame was found
/// - `Err(NoRequestHeaders)` if the first request has not fully arrived: there is no fingerprint
///   without its pseudo-header order
/// - `Err(MalformedFrame)` if a SETTINGS, WINDOW_UPDATE or PRIORITY frame has an invalid size
/// - `Err(MalformedPseudoHeaders)` if a HEADERS frame was present but its payload is corrupt, or
///   the request has no pseudo-header
///
/// # Example
/// ```no_run
/// use huginn_net_http::akamai_extractor::extract_akamai_fingerprint_from_bytes;
///
/// let data = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\x00\x00\x06\x04\x00\x00\x00\x00\x00";
/// match extract_akamai_fingerprint_from_bytes(data) {
///     Ok(akamai_http) => println!("Akamai: {}", akamai_http.fingerprint),
///     Err(e) => eprintln!("Extraction failed: {e}"),
/// }
/// ```
pub fn extract_akamai_fingerprint_from_bytes(
    data: &[u8],
) -> Result<AkamaiFingerprint, HuginnNetHttpError> {
    let (frames, _) = Http2Parser::new().parse_frames(data);
    extract_akamai_fingerprint(&frames)
}

/// Builds the Akamai fingerprint of an HTTP/2 client from the frames it sent
///
/// The fingerprint describes how a client opens an HTTP/2 connection, which differs between
/// browsers and tools (Blackhat EU 2017, "Passive Fingerprinting of HTTP/2 Clients"). It has
/// four parts, separated by `|`:
///
/// ```text
/// 1:65536;2:0;4:6291456;6:262144|15663105|0|m,a,s,p
/// ```
///
/// | Part | Taken from |
/// |------|------------|
/// | `1:65536;2:0;...` | the parameters of the SETTINGS frame, in the order sent |
/// | `15663105` | the connection WINDOW_UPDATE (`00` if the client sent none) |
/// | `0` | the PRIORITY frames (`0` if the client sent none) |
/// | `m,a,s,p` | the order of the pseudo-headers (`:method`, `:authority`, `:scheme`, `:path`) in the first request |
///
/// # Which frames are used
///
/// A client sends these frames at the start of the connection, and the first request (a
/// HEADERS frame, plus CONTINUATION frames when the headers are large) comes last. Only the
/// frames from the start up to the end of that first request are used. Anything after it is
/// ignored, so a client gets the same fingerprint whether the caller had read just the request
/// or more of the connection.
///
/// A fingerprint is complete or there is none: while `frames` holds no complete first request,
/// the result is `Err(NoRequestHeaders)`, never a fingerprint without its last part. To wait
/// for the request while the bytes arrive, use
/// [`Http2FingerprintExtractor`](crate::http2_fingerprint_extractor::Http2FingerprintExtractor).
///
/// # Parameters
/// - `frames`: the frames the client sent, from the start of the connection
///
/// # Returns
/// - `Ok(AkamaiFingerprint)` when there is a SETTINGS frame and a complete first request. A
///   SETTINGS frame without parameters counts: the first part of the fingerprint is then empty
/// - `Err(NoSettingsFrame)` when there is no SETTINGS frame: the frames are not the start of a
///   connection, or not enough of it has arrived
/// - `Err(NoRequestHeaders)` when the first request has not fully arrived: more data is needed
/// - `Err(MalformedFrame)` when a SETTINGS, WINDOW_UPDATE or PRIORITY frame has a size its type
///   does not allow: nothing is guessed from a broken frame
/// - `Err(MalformedPseudoHeaders)` when the first request is there but its header block cannot
///   be decoded or holds no pseudo-header, a strong indicator of spoofed or bot-generated
///   traffic
///
/// # Example
/// ```no_run
/// use huginn_net_http::akamai_extractor::extract_akamai_fingerprint;
/// # use huginn_net_http::http2_parser::Http2Frame;
/// # let frames: Vec<Http2Frame> = vec![];
/// match extract_akamai_fingerprint(&frames) {
///     Ok(akamai_http) => println!("Akamai: {}", akamai_http.fingerprint),
///     Err(e) => eprintln!("Extraction failed: {e}"),
/// }
/// ```
pub fn extract_akamai_fingerprint(
    frames: &[Http2Frame],
) -> Result<AkamaiFingerprint, HuginnNetHttpError> {
    let first_request = first_request_end(frames);
    let frames = match first_request {
        Some(end) => frames.split_at(end).0,
        None => frames,
    };
    let settings = extract_settings_parameters(frames)?;
    if first_request.is_none() {
        return Err(HuginnNetHttpError::NoRequestHeaders);
    }
    let window_update = extract_window_update(frames)?;
    let priority_frames = extract_priority_frames(frames)?;
    let pseudo_header_order = extract_pseudo_header_order(frames)?;
    Ok(AkamaiFingerprint::new(
        settings,
        window_update,
        priority_frames,
        pseudo_header_order,
    ))
}

/// ACK flag of a SETTINGS frame (RFC 9113 section 6.5).
const FLAG_ACK: u8 = 0x1;

fn malformed_frame(frame: &Http2Frame, name: &str) -> HuginnNetHttpError {
    HuginnNetHttpError::MalformedFrame(format!(
        "{name} frame on stream {} with a payload of {} bytes",
        frame.stream_id,
        frame.payload.len()
    ))
}

/// Parameters of the client's SETTINGS frame: the first one that is not an acknowledgement.
///
/// SETTINGS frame format (RFC 9113 section 6.5.1):
/// Each setting is 6 bytes: [id:16][value:32]
fn extract_settings_parameters(
    frames: &[Http2Frame],
) -> Result<Vec<SettingParameter>, HuginnNetHttpError> {
    let frame = frames
        .iter()
        .find(|f| {
            f.frame_type == Http2FrameType::Settings && f.stream_id == 0 && f.flags & FLAG_ACK == 0
        })
        .ok_or(HuginnNetHttpError::NoSettingsFrame)?;
    parse_settings_payload(&frame.payload).ok_or_else(|| malformed_frame(frame, "SETTINGS"))
}

/// `None` when the payload is not a whole number of 6-byte parameters.
#[doc(hidden)]
pub fn parse_settings_payload(payload: &[u8]) -> Option<Vec<SettingParameter>> {
    if payload.len() % 6 != 0 {
        return None;
    }
    Some(
        settings_pairs(payload)
            .map(|(id, value)| SettingParameter { id: SettingId::from(id), value })
            .collect(),
    )
}

/// Increment of the first connection WINDOW_UPDATE frame, `None` when the client sent none.
///
/// WINDOW_UPDATE frame format (RFC 9113 section 6.9):
/// [R:1][Window Size Increment:31]
fn extract_window_update(frames: &[Http2Frame]) -> Result<Option<u32>, HuginnNetHttpError> {
    let Some(frame) = frames
        .iter()
        .find(|f| f.frame_type == Http2FrameType::WindowUpdate && f.stream_id == 0)
    else {
        return Ok(None);
    };
    parse_window_update_payload(&frame.payload)
        .map(Some)
        .ok_or_else(|| malformed_frame(frame, "WINDOW_UPDATE"))
}

/// `None` when the payload is not 4 bytes.
#[doc(hidden)]
pub fn parse_window_update_payload(payload: &[u8]) -> Option<u32> {
    // R (1 bit) + Window Size Increment (31 bits), RFC 9113 section 6.9.
    let [b0, b1, b2, b3] = *payload else {
        return None;
    };
    Some(u32::from_be_bytes([b0 & 0x7F, b1, b2, b3]))
}

/// Extract PRIORITY frames
///
/// PRIORITY frame format (RFC 9113 section 6.3):
/// [E:1][Stream Dependency:31][Weight:8]
///
/// RFC 9113 deprecates the priority scheme, but the frame still exists and clients that
/// send it are telling: the Akamai fingerprint keeps it.
fn extract_priority_frames(
    frames: &[Http2Frame],
) -> Result<Vec<Http2Priority>, HuginnNetHttpError> {
    frames
        .iter()
        .filter(|f| f.frame_type == Http2FrameType::Priority)
        .map(|frame| {
            parse_priority_payload(frame.stream_id, &frame.payload)
                .ok_or_else(|| malformed_frame(frame, "PRIORITY"))
        })
        .collect()
}

/// `None` when the payload is not 5 bytes.
#[doc(hidden)]
pub fn parse_priority_payload(stream_id: u32, payload: &[u8]) -> Option<Http2Priority> {
    // E (1 bit) + Stream Dependency (31 bits) + Weight (8 bits), RFC 9113 section 6.3.
    let [b0, b1, b2, b3, weight] = *payload else {
        return None;
    };
    Some(Http2Priority {
        stream_id,
        exclusive: b0 & 0x80 != 0,
        depends_on: u32::from_be_bytes([b0 & 0x7F, b1, b2, b3]),
        weight,
    })
}

/// Pseudo-header order of the first request, whose header block must be complete in `frames`.
///
/// Returns:
/// - `Ok(headers)` if decoded successfully.
/// - `Err(NoRequestHeaders)` if `frames` holds no complete first request.
/// - `Err(MalformedPseudoHeaders)` if the header block is corrupt, a pseudo-header name is not
///   UTF-8, or the request has no pseudo-header.
///
/// Pseudo-headers in HTTP/2: `:method`, `:path`, `:authority`, `:scheme`, `:status` (responses).
fn extract_pseudo_header_order(
    frames: &[Http2Frame],
) -> Result<Vec<PseudoHeader>, HuginnNetHttpError> {
    // Find first HEADERS frame on a request stream (stream_id > 0)
    let headers_frame = frames
        .iter()
        .find(|f| f.frame_type == Http2FrameType::Headers && f.stream_id > 0);

    let Some(frame) = headers_frame else {
        return Err(HuginnNetHttpError::NoRequestHeaders);
    };

    // The first block of that stream: HEADERS plus any CONTINUATION (RFC 9113 section 4.3).
    let blocks = header_blocks(frames, frame.stream_id)
        .map_err(HuginnNetHttpError::MalformedPseudoHeaders)?
        .ok_or(HuginnNetHttpError::NoRequestHeaders)?;
    let block = blocks.first().ok_or(HuginnNetHttpError::NoRequestHeaders)?;

    // Only the name counts for the order: the value is not read.
    let mut order = Vec::new();
    let mut invalid_name = false;
    Decoder::new()
        .decode_with_cb(block, |name, _value| {
            if name.starts_with(b":") {
                match std::str::from_utf8(&name) {
                    Ok(name) => order.push(PseudoHeader::from(name)),
                    Err(_) => invalid_name = true,
                }
            }
        })
        .map_err(|e| {
            HuginnNetHttpError::MalformedPseudoHeaders(format!("HPACK decode error: {e:?}"))
        })?;
    if invalid_name {
        return Err(HuginnNetHttpError::MalformedPseudoHeaders(
            "pseudo-header name is not UTF-8".to_string(),
        ));
    }
    if order.is_empty() {
        return Err(HuginnNetHttpError::MalformedPseudoHeaders(
            "request without pseudo-headers".to_string(),
        ));
    }
    Ok(order)
}
