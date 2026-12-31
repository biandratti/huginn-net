use super::{Akamai, Http2Priority, ParsedAkamai, PseudoHeader, SettingId, SettingParameter};
use crate::error::HuginnNetHttpError;
use crate::http2::frames::{
    Http2Frame, Http2FrameType, first_request_end, flag, header_blocks, malformed_frames,
    settings_pairs,
};
use crate::http2::parser::Http2Parser;
use crate::shared::parsed::Parsed;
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
/// - `Ok(Parsed::Complete(ParsedAkamai))` if the data holds a SETTINGS frame and a complete first
///   request
/// - `Ok(Parsed::Incomplete)` if the first request has not fully arrived: call again with more data
/// - `Err(NoSettingsFrame)` if there is no SETTINGS frame before the first request
/// - `Err(MalformedFrame)` if a SETTINGS, WINDOW_UPDATE or PRIORITY frame that the fingerprint uses
///   has an invalid size, or a frame is too large
/// - `Err(MalformedPseudoHeaders)` if a HEADERS frame was present but its payload is corrupt, or
///   the request has no pseudo-header
///
/// # Example
/// ```no_run
/// use huginn_net_http::Parsed;
/// use huginn_net_http::akamai_extractor::extract_akamai_fingerprint_from_bytes;
///
/// let data = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\x00\x00\x06\x04\x00\x00\x00\x00\x00";
/// match extract_akamai_fingerprint_from_bytes(data) {
///     Ok(Parsed::Complete(parsed)) => println!("Akamai: {}", parsed.akamai),
///     Ok(Parsed::Incomplete) => println!("Read more and call again"),
///     Err(e) => eprintln!("Extraction failed: {e}"),
/// }
/// ```
pub fn extract_akamai_fingerprint_from_bytes(
    data: &[u8],
) -> Result<Parsed<ParsedAkamai>, HuginnNetHttpError> {
    let parser = Http2Parser::new();
    let (frames, rest) = parser.split_frames(data);
    let parsed = extract_akamai_fingerprint(&frames)?;
    if parsed == Parsed::Incomplete {
        check_next_frame(&parser, rest)?;
    }
    Ok(parsed)
}

/// Builds the [`Akamai`] fingerprint of an HTTP/2 client from the frames it sent, starting at the
/// beginning of the connection.
///
/// Only the frames up to the end of the first request count, so reading more of the connection
/// does not change the result: until then it is `Parsed::Incomplete`. To feed bytes as they arrive, use
/// [`AkamaiReader`](crate::akamai_reader::AkamaiReader).
///
/// # Errors
/// - `NoSettingsFrame`: there is no SETTINGS frame before the first request
/// - `MalformedFrame`: a SETTINGS, WINDOW_UPDATE or PRIORITY frame that the fingerprint uses has an
///   invalid size. Any other one is in `malformed`
/// - `MalformedPseudoHeaders`: the request headers cannot be decoded or have no pseudo-header
///
/// # Example
/// ```no_run
/// use huginn_net_http::Parsed;
/// use huginn_net_http::akamai_extractor::extract_akamai_fingerprint;
/// # use huginn_net_http::http2_parser::Http2Frame;
/// # let frames: Vec<Http2Frame> = vec![];
/// match extract_akamai_fingerprint(&frames) {
///     Ok(Parsed::Complete(parsed)) => println!("Akamai: {}", parsed.akamai),
///     Ok(Parsed::Incomplete) => println!("Read more and call again"),
///     Err(e) => eprintln!("Extraction failed: {e}"),
/// }
/// ```
pub fn extract_akamai_fingerprint(
    frames: &[Http2Frame],
) -> Result<Parsed<ParsedAkamai>, HuginnNetHttpError> {
    let Some(end) = first_request_end(frames) else {
        return Ok(Parsed::Incomplete);
    };
    let frames = frames.split_at(end).0;
    Ok(Parsed::Complete(ParsedAkamai {
        akamai: fingerprint(frames, || extract_pseudo_header_order(frames))?,
        malformed: malformed_frames(frames),
    }))
}

/// The fingerprint of the frames up to the end of the first request. `pseudo_header_order` gives the
/// one of that request: a caller that has decoded its header block does not decode it again.
pub(crate) fn fingerprint(
    frames: &[Http2Frame],
    pseudo_header_order: impl FnOnce() -> Result<Vec<PseudoHeader>, HuginnNetHttpError>,
) -> Result<Akamai, HuginnNetHttpError> {
    Ok(Akamai::new(
        extract_settings_parameters(frames)?,
        extract_window_update(frames)?,
        extract_priority_frames(frames)?,
        pseudo_header_order()?,
    ))
}

/// # Errors
/// If the frame that `data` starts is too large: no more data will bring the request.
pub(crate) fn check_next_frame(
    parser: &Http2Parser,
    data: &[u8],
) -> Result<(), HuginnNetHttpError> {
    parser
        .check_next(data)
        .map_err(|error| HuginnNetHttpError::MalformedFrame(error.to_string()))
}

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
/// Each setting is 6 bytes: `[id:16][value:32]`
fn extract_settings_parameters(
    frames: &[Http2Frame],
) -> Result<Vec<SettingParameter>, HuginnNetHttpError> {
    let frame = frames
        .iter()
        .find(|f| {
            f.frame_type == Http2FrameType::Settings && f.stream_id == 0 && f.flags & flag::ACK == 0
        })
        .ok_or(HuginnNetHttpError::NoSettingsFrame)?;
    parse_settings_payload(&frame.payload).ok_or_else(|| malformed_frame(frame, "SETTINGS"))
}

/// `None` when the payload is not a whole number of 6-byte parameters.
#[doc(hidden)]
pub fn parse_settings_payload(payload: &[u8]) -> Option<Vec<SettingParameter>> {
    Some(
        settings_pairs(payload)?
            .into_iter()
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
/// `[E:1][Stream Dependency:31][Weight:8]`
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
    let block = header_blocks(frames)
        .find(|block| !block.as_ref().is_ok_and(|block| block.is_promise))
        .ok_or(HuginnNetHttpError::NoRequestHeaders)?
        .map_err(|error| HuginnNetHttpError::MalformedPseudoHeaders(error.to_string()))?;

    // Only the name counts for the order: the value is not read.
    let mut order = Vec::new();
    let mut invalid_name = false;
    Decoder::new()
        .decode_with_cb(&block.fragment, |name, _value| {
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
