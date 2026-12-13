use super::{AkamaiFingerprint, Http2Priority, PseudoHeader, SettingId, SettingParameter};
use crate::error::HuginnNetHttpError;
use crate::http2::frames::{Http2Frame, Http2FrameType, frames_len, header_blocks, settings_pairs};
use crate::http2::parser::Http2Parser;
use loona_hpack::Decoder;

/// Calculate the total number of bytes consumed by parsing the given frames
///
/// This helper function calculates the total size of all frames (including headers),
/// which is useful for tracking parsing progress when processing incremental data.
///
/// # Parameters
/// - `frames`: Slice of HTTP/2 frames
///
/// # Returns
/// The total number of bytes consumed (sum of `total_size()` for all frames)
///
/// # Example
/// ```no_run
/// use huginn_net_http::akamai_extractor::calculate_frames_bytes_consumed;
/// # use huginn_net_http::http2_parser::Http2Frame;
/// # let frames: Vec<Http2Frame> = vec![];
/// let bytes_consumed = calculate_frames_bytes_consumed(&frames);
/// println!("Consumed {} bytes", bytes_consumed);
/// ```
#[must_use]
pub fn calculate_frames_bytes_consumed(frames: &[Http2Frame]) -> usize {
    frames_len(frames)
}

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
/// - `Ok(AkamaiFingerprint)` if enough frames are present and fingerprint can be extracted
/// - `Err(NoSettingsFrame)` if no SETTINGS frame was found
/// - `Err(MalformedPseudoHeaders)` if a HEADERS frame was present but its payload is corrupt
/// - `Err(Parse)` if the raw bytes could not be parsed as HTTP/2 frames
///
/// # Example
/// ```no_run
/// use huginn_net_http::akamai_extractor::extract_akamai_fingerprint_from_bytes;
///
/// let data = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\x00\x00\x06\x04\x00\x00\x00\x00\x00";
/// match extract_akamai_fingerprint_from_bytes(data) {
///     Ok(fingerprint) => println!("Akamai: {}", fingerprint.fingerprint),
///     Err(e) => eprintln!("Extraction failed: {e}"),
/// }
/// ```
pub fn extract_akamai_fingerprint_from_bytes(
    data: &[u8],
) -> Result<AkamaiFingerprint, HuginnNetHttpError> {
    let parser = Http2Parser::new();
    let (frames, _) = parser
        .parse_frames_skip_preface(data)
        .map_err(|e| HuginnNetHttpError::Parse(e.to_string()))?;
    extract_akamai_fingerprint(&frames)
}

/// Extract Akamai HTTP/2 fingerprint from HTTP/2 frames
///
/// This function analyzes HTTP/2 connection frames (SETTINGS, WINDOW_UPDATE, PRIORITY, HEADERS)
/// to generate an Akamai fingerprint following the Blackhat EU 2017 specification.
///
/// # Parameters
/// - `frames`: Slice of HTTP/2 frames captured from the connection start
///
/// # Returns
/// - `Ok(AkamaiFingerprint)` if enough frames are present and all fields are valid
/// - `Err(NoSettingsFrame)` if no SETTINGS frame was found (insufficient data)
/// - `Err(MalformedPseudoHeaders)` if a HEADERS frame was present but its payload is corrupt,
///   this is a strong indicator of spoofed or bot-generated traffic
///
/// # Example
/// ```no_run
/// use huginn_net_http::akamai_extractor::extract_akamai_fingerprint;
/// # use huginn_net_http::http2_parser::Http2Frame;
/// # let frames: Vec<Http2Frame> = vec![];
/// match extract_akamai_fingerprint(&frames) {
///     Ok(fingerprint) => println!("Akamai: {}", fingerprint.fingerprint),
///     Err(e) => eprintln!("Extraction failed: {e}"),
/// }
/// ```
pub fn extract_akamai_fingerprint(
    frames: &[Http2Frame],
) -> Result<AkamaiFingerprint, HuginnNetHttpError> {
    let settings = extract_settings_parameters(frames);
    if settings.is_empty() {
        return Err(HuginnNetHttpError::NoSettingsFrame);
    }
    let window_update = extract_window_update(frames);
    let priority_frames = extract_priority_frames(frames);
    let pseudo_header_order = extract_pseudo_header_order(frames)?;
    Ok(AkamaiFingerprint::new(
        settings,
        window_update,
        priority_frames,
        pseudo_header_order,
    ))
}

/// Extract SETTINGS frame parameters
///
/// SETTINGS frame format (RFC 9113 section 6.5.1):
/// Each setting is 6 bytes: [id:16][value:32]
fn extract_settings_parameters(frames: &[Http2Frame]) -> Vec<SettingParameter> {
    frames
        .iter()
        .find(|f| f.frame_type == Http2FrameType::Settings && f.stream_id == 0)
        .map(|frame| parse_settings_payload(&frame.payload))
        .unwrap_or_default()
}

#[doc(hidden)]
pub fn parse_settings_payload(payload: &[u8]) -> Vec<SettingParameter> {
    settings_pairs(payload)
        .map(|(id, value)| SettingParameter { id: SettingId::from(id), value })
        .collect()
}

/// Extract WINDOW_UPDATE value
///
/// WINDOW_UPDATE frame format (RFC 9113 section 6.9):
/// [R:1][Window Size Increment:31]
fn extract_window_update(frames: &[Http2Frame]) -> u32 {
    frames
        .iter()
        .find(|f| f.frame_type == Http2FrameType::WindowUpdate && f.stream_id == 0)
        .and_then(|frame| parse_window_update_payload(&frame.payload))
        .unwrap_or(0)
}

#[doc(hidden)]
pub fn parse_window_update_payload(payload: &[u8]) -> Option<u32> {
    // R (1 bit) + Window Size Increment (31 bits), RFC 9113 section 6.9.
    let [b0, b1, b2, b3, ..] = *payload else {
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
fn extract_priority_frames(frames: &[Http2Frame]) -> Vec<Http2Priority> {
    frames
        .iter()
        .filter(|f| f.frame_type == Http2FrameType::Priority)
        .filter_map(|frame| parse_priority_payload(frame.stream_id, &frame.payload))
        .collect()
}

#[doc(hidden)]
pub fn parse_priority_payload(stream_id: u32, payload: &[u8]) -> Option<Http2Priority> {
    // E (1 bit) + Stream Dependency (31 bits) + Weight (8 bits), RFC 9113 section 6.3.
    let [b0, b1, b2, b3, weight, ..] = *payload else {
        return None;
    };
    Some(Http2Priority {
        stream_id,
        exclusive: b0 & 0x80 != 0,
        depends_on: u32::from_be_bytes([b0 & 0x7F, b1, b2, b3]),
        weight,
    })
}

/// Extract pseudo-header order from HEADERS frame.
///
/// Returns:
/// - `Ok(vec![])` if no HEADERS frame is present yet (legitimate, data may arrive later).
/// - `Ok(headers)` if decoded successfully.
/// - `Err(MalformedPseudoHeaders)` if a HEADERS frame is present but its payload is corrupt.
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
        return Ok(Vec::new()); // no HEADERS frame yet, legitimate, not an error
    };

    // The first block of that stream: HEADERS plus any CONTINUATION (RFC 9113 section 4.3).
    let blocks = header_blocks(frames, frame.stream_id)
        .map_err(HuginnNetHttpError::MalformedPseudoHeaders)?;
    let Some(block) = blocks.first() else {
        return Ok(Vec::new());
    };

    let mut order = Vec::new();
    Decoder::new()
        .decode_with_cb(block, |name, value| {
            if name.starts_with(b":") && std::str::from_utf8(&value).is_ok() {
                if let Ok(name) = std::str::from_utf8(&name) {
                    order.push(PseudoHeader::from(name));
                }
            }
        })
        .map_err(|e| {
            HuginnNetHttpError::MalformedPseudoHeaders(format!("HPACK decode error: {e:?}"))
        })?;
    Ok(order)
}
