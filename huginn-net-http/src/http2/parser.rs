use super::frames::{
    FLAG_END_HEADERS, HTTP2_CONNECTION_PREFACE, Http2Frame, Http2FrameType, headers_fragment,
    settings_pairs,
};
use crate::http;
use crate::http::common::{
    HeaderSource, HttpCookie, HttpHeader, ParsingMetadata, header_value, parse_cookie_values,
};
use loona_hpack::Decoder;
use std::collections::HashMap;
use std::time::Instant;

#[derive(Debug, Clone, Default)]
pub struct Http2Settings {
    pub header_table_size: Option<u32>,
    pub enable_push: Option<bool>,
    pub max_concurrent_streams: Option<u32>,
    pub initial_window_size: Option<u32>,
    pub max_frame_size: Option<u32>,
    pub max_header_list_size: Option<u32>,
}

#[derive(Debug, Clone)]
pub struct Http2Stream {
    pub stream_id: u32,
    pub headers: Vec<HttpHeader>,
    pub method: Option<String>,
    pub path: Option<String>,
    pub authority: Option<String>,
    pub scheme: Option<String>,
    pub status: Option<u16>,
}

/// Limits of the HTTP/2 parser.
pub struct Http2Config {
    /// Largest frame payload accepted; frames above it end frame parsing. Default 16384, the
    /// initial `SETTINGS_MAX_FRAME_SIZE` (RFC 9113 section 6.5.2).
    pub max_frame_size: u32,
}

impl Default for Http2Config {
    fn default() -> Self {
        Self { max_frame_size: 16384 }
    }
}

#[derive(Debug, Clone)]
pub struct Http2Request {
    pub method: String,
    pub path: String,
    pub authority: Option<String>,
    pub scheme: Option<String>,
    pub version: http::Version,
    pub headers: Vec<HttpHeader>,
    pub cookies: Vec<HttpCookie>,
    pub referer: Option<String>,
    pub stream_id: u32,
    pub parsing_metadata: ParsingMetadata,
    pub frame_sequence: Vec<Http2FrameType>,
    pub settings: Http2Settings,
}

#[derive(Debug, Clone)]
pub struct Http2Response {
    pub status: u16,
    pub version: http::Version,
    pub headers: Vec<HttpHeader>,
    pub stream_id: u32,
    pub parsing_metadata: ParsingMetadata,
    pub frame_sequence: Vec<Http2FrameType>,
    pub server: Option<String>,
    pub content_type: Option<String>,
}

#[derive(Debug, Clone)]
pub enum Http2ParseError {
    InvalidPreface,
    FrameTooLarge(u32),
    MissingRequiredHeaders,
    IncompleteFrame,
    HpackDecodingFailed,
}

impl std::fmt::Display for Http2ParseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidPreface => write!(f, "Invalid HTTP/2 connection preface"),
            Self::FrameTooLarge(size) => write!(f, "Frame too large: {size} bytes"),
            Self::MissingRequiredHeaders => write!(f, "Missing required pseudo-headers"),
            Self::IncompleteFrame => write!(f, "Incomplete HTTP/2 frame"),
            Self::HpackDecodingFailed => write!(f, "HPACK decoding failed"),
        }
    }
}

impl std::error::Error for Http2ParseError {}

/// HTTP/2 Protocol Parser
///
/// Provides parsing capabilities for HTTP/2 requests and responses according to RFC 9113.
/// Supports HPACK header compression and handles various frame types.
///
/// Each `parse_request` / `parse_response` call uses a fresh HPACK state: the parser keeps no
/// state between calls.
pub struct Http2Parser {
    config: Http2Config,
}

impl Default for Http2Parser {
    fn default() -> Self {
        Self::new()
    }
}

impl Http2Parser {
    pub fn new() -> Self {
        Self::with_config(Http2Config::default())
    }

    pub fn with_config(config: Http2Config) -> Self {
        Self { config }
    }

    /// Parse HTTP/2 request from binary data
    pub fn parse_request(&self, data: &[u8]) -> Result<Option<Http2Request>, Http2ParseError> {
        let start_time = Instant::now();

        let frame_data = data
            .strip_prefix(HTTP2_CONNECTION_PREFACE)
            .ok_or(Http2ParseError::InvalidPreface)?;
        let frames = self.parse_frames(frame_data)?;
        let Some(stream_id) = Self::find_primary_stream(&frames) else {
            return Ok(None);
        };
        let stream = Self::build_stream(stream_id, &frames)?;

        let method = stream
            .method
            .ok_or(Http2ParseError::MissingRequiredHeaders)?;
        let path = stream.path.ok_or(Http2ParseError::MissingRequiredHeaders)?;

        let is = |header: &HttpHeader, name: &str| header.name.eq_ignore_ascii_case(name);
        let cookies = parse_cookie_values(
            stream
                .headers
                .iter()
                .filter(|h| is(h, "cookie"))
                .filter_map(|h| h.value.as_deref()),
        );
        let referer = stream
            .headers
            .iter()
            .rev()
            .find(|h| is(h, "referer"))
            .and_then(|h| h.value.clone());
        let headers: Vec<HttpHeader> = stream
            .headers
            .into_iter()
            .filter(|h| !is(h, "cookie") && !is(h, "referer"))
            .collect();

        Ok(Some(Http2Request {
            method,
            path,
            authority: stream.authority,
            scheme: stream.scheme,
            version: http::Version::V20,
            parsing_metadata: metadata(&headers, start_time),
            headers,
            cookies,
            referer,
            stream_id,
            frame_sequence: frames.iter().map(|f| f.frame_type.clone()).collect(),
            settings: Self::extract_settings(&frames),
        }))
    }

    /// Parse HTTP/2 response from binary data
    pub fn parse_response(&self, data: &[u8]) -> Result<Option<Http2Response>, Http2ParseError> {
        let start_time = Instant::now();

        let frames = self.parse_frames(data)?;
        let Some(stream_id) = Self::find_primary_stream(&frames) else {
            return Ok(None);
        };
        let stream = Self::build_stream(stream_id, &frames)?;

        let status = stream
            .status
            .ok_or(Http2ParseError::MissingRequiredHeaders)?;

        Ok(Some(Http2Response {
            status,
            version: http::Version::V20,
            parsing_metadata: metadata(&stream.headers, start_time),
            server: header_value(&stream.headers, "server"),
            content_type: header_value(&stream.headers, "content-type"),
            headers: stream.headers,
            stream_id,
            frame_sequence: frames.iter().map(|f| f.frame_type.clone()).collect(),
        }))
    }

    /// Parse HTTP/2 frames from raw data
    ///
    /// Parses all frames from the given data, handling connection preface if present.
    /// Returns a vector of parsed frames or an error if parsing fails.
    pub fn parse_frames(&self, data: &[u8]) -> Result<Vec<Http2Frame>, Http2ParseError> {
        let mut frames = Vec::new();
        let mut remaining = data;
        // Stops at the first incomplete or oversized frame.
        while let Ok((rest, frame)) = self.parse_single_frame(remaining) {
            frames.push(frame);
            remaining = rest;
        }
        Ok(frames)
    }

    /// Parse HTTP/2 frames from raw data and return the number of bytes consumed
    ///
    /// This is a convenience method that returns both the parsed frames and the number of bytes
    /// consumed from the input buffer. Useful for tracking parsing progress when processing
    /// incremental data.
    ///
    /// # Parameters
    /// - `data`: Raw HTTP/2 frame data (may include connection preface)
    ///
    /// # Returns
    /// - `Ok((frames, bytes_consumed))` on success
    /// - `Err(Http2ParseError)` on parsing failure
    ///
    /// # Example
    /// ```no_run
    /// use huginn_net_http::http2_parser::Http2Parser;
    ///
    /// let parser = Http2Parser::new();
    /// let data = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\x00\x00\x06\x04\x00\x00\x00\x00\x00";
    /// match parser.parse_frames_with_offset(data) {
    ///     Ok((frames, bytes_consumed)) => {
    ///         println!("Parsed {} frames, consumed {} bytes", frames.len(), bytes_consumed);
    ///     }
    ///     Err(e) => eprintln!("Parsing error: {:?}", e),
    /// }
    /// ```
    pub fn parse_frames_with_offset(
        &self,
        data: &[u8],
    ) -> Result<(Vec<Http2Frame>, usize), Http2ParseError> {
        let frames = self.parse_frames(data)?;
        let bytes_consumed: usize = frames.iter().map(|f| f.total_size()).sum();
        Ok((frames, bytes_consumed))
    }

    /// Parse HTTP/2 frames from raw data, automatically skipping the connection preface if present
    ///
    /// This is a convenience method that handles the HTTP/2 connection preface automatically,
    /// making it easier to parse frames from raw connection data.
    ///
    /// # Parameters
    /// - `data`: Raw HTTP/2 frame data (may include connection preface)
    ///
    /// # Returns
    /// - `Ok((frames, bytes_consumed))` on success, where `bytes_consumed` includes the preface if present
    /// - `Err(Http2ParseError)` on parsing failure
    ///
    /// # Example
    /// ```no_run
    /// use huginn_net_http::http2_parser::Http2Parser;
    ///
    /// let parser = Http2Parser::new();
    /// let data = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\x00\x00\x06\x04\x00\x00\x00\x00\x00";
    /// match parser.parse_frames_skip_preface(data) {
    ///     Ok((frames, bytes_consumed)) => {
    ///         println!("Parsed {} frames, consumed {} bytes (including preface)", frames.len(), bytes_consumed);
    ///     }
    ///     Err(e) => eprintln!("Parsing error: {:?}", e),
    /// }
    /// ```
    pub fn parse_frames_skip_preface(
        &self,
        data: &[u8],
    ) -> Result<(Vec<Http2Frame>, usize), Http2ParseError> {
        let start = if data.starts_with(HTTP2_CONNECTION_PREFACE) {
            HTTP2_CONNECTION_PREFACE.len()
        } else {
            0
        };
        let (frames, bytes_consumed) = self.parse_frames_with_offset(&data[start..])?;
        Ok((frames, start.saturating_add(bytes_consumed)))
    }

    fn parse_single_frame<'b>(
        &self,
        data: &'b [u8],
    ) -> Result<(&'b [u8], Http2Frame), Http2ParseError> {
        // Frame header (RFC 9113 section 4.1): length (24), type, flags, R + stream id (31).
        let [l0, l1, l2, frame_type, flags, s0, s1, s2, s3, rest @ ..] = data else {
            return Err(Http2ParseError::IncompleteFrame);
        };
        let length = u32::from_be_bytes([0, *l0, *l1, *l2]);
        if length > self.config.max_frame_size {
            return Err(Http2ParseError::FrameTooLarge(length));
        }
        let payload_len =
            usize::try_from(length).map_err(|_| Http2ParseError::FrameTooLarge(length))?;
        let (payload, rest) = rest
            .split_at_checked(payload_len)
            .ok_or(Http2ParseError::IncompleteFrame)?;

        let frame = Http2Frame {
            frame_type: Http2FrameType::from(*frame_type),
            stream_id: u32::from_be_bytes([*s0, *s1, *s2, *s3]) & 0x7FFF_FFFF,
            flags: *flags,
            payload: payload.to_vec(),
            length,
        };
        Ok((rest, frame))
    }

    fn find_primary_stream(frames: &[Http2Frame]) -> Option<u32> {
        frames
            .iter()
            .find(|f| f.stream_id > 0 && f.frame_type == Http2FrameType::Headers)
            .map(|f| f.stream_id)
    }

    fn build_stream(stream_id: u32, frames: &[Http2Frame]) -> Result<Http2Stream, Http2ParseError> {
        let mut headers = Vec::new();
        let mut method = None;
        let mut path = None;
        let mut authority = None;
        let mut scheme = None;
        let mut status = None;

        // A header block is a HEADERS fragment plus its CONTINUATION fragments, up to
        // END_HEADERS (RFC 9113 section 4.3).
        let mut decoder = Decoder::new();
        let mut blocks: Vec<Vec<u8>> = Vec::new();
        let mut open = false;
        for frame in frames.iter().filter(|f| f.stream_id == stream_id) {
            match frame.frame_type {
                Http2FrameType::Headers => {
                    let fragment = headers_fragment(frame.flags, &frame.payload)
                        .map_err(|_| Http2ParseError::HpackDecodingFailed)?;
                    blocks.push(fragment.to_vec());
                }
                Http2FrameType::Continuation if open => {
                    if let Some(block) = blocks.last_mut() {
                        block.extend_from_slice(&frame.payload);
                    }
                }
                _ => continue,
            }
            open = frame.flags & FLAG_END_HEADERS == 0;
        }
        // A block without END_HEADERS is decoded as is; if incomplete, the decode fails.
        for block in &blocks {
            for header in Self::decode_block(&mut decoder, block)? {
                match header.name.as_str() {
                    ":method" => method = Some(header.value.clone().unwrap_or_default()),
                    ":path" => path = Some(header.value.clone().unwrap_or_default()),
                    ":authority" => authority = Some(header.value.clone().unwrap_or_default()),
                    ":scheme" => scheme = Some(header.value.clone().unwrap_or_default()),
                    ":status" => status = header.value.as_ref().and_then(|v| v.parse().ok()),
                    _ => headers.push(header),
                }
            }
        }

        Ok(Http2Stream { stream_id, headers, method, path, authority, scheme, status })
    }

    fn decode_block(
        decoder: &mut Decoder<'_>,
        block: &[u8],
    ) -> Result<Vec<HttpHeader>, Http2ParseError> {
        let headers = decoder
            .decode(block)
            .map_err(|_| Http2ParseError::HpackDecodingFailed)?;

        let mut http_headers = Vec::new();

        for (position, (name, value)) in headers.iter().enumerate() {
            let name_str = String::from_utf8_lossy(name).to_string();
            let value_str = String::from_utf8_lossy(value);
            let value_opt = if value_str.is_empty() {
                None
            } else {
                Some(value_str.to_string())
            };

            http_headers.push(HttpHeader {
                name: name_str,
                value: value_opt,
                position,
                source: HeaderSource::Http2Header,
            });
        }

        Ok(http_headers)
    }

    fn extract_settings(frames: &[Http2Frame]) -> Http2Settings {
        let mut settings = Http2Settings::default();

        for frame in frames {
            if frame.frame_type == Http2FrameType::Settings {
                for (id, value) in settings_pairs(&frame.payload) {
                    match id {
                        1 => settings.header_table_size = Some(value),
                        2 => settings.enable_push = Some(value != 0),
                        3 => settings.max_concurrent_streams = Some(value),
                        4 => settings.initial_window_size = Some(value),
                        5 => settings.max_frame_size = Some(value),
                        6 => settings.max_header_list_size = Some(value),
                        _ => {}
                    }
                }
            }
        }

        settings
    }

    /// HTTP/2 cookie parsing - handles multiple cookie headers according to RFC 7540
    pub fn parse_cookies_from_headers(&self, cookie_headers: &[&HttpHeader]) -> Vec<HttpCookie> {
        parse_cookie_values(cookie_headers.iter().filter_map(|h| h.value.as_deref()))
    }
}

pub fn is_http2_traffic(data: &[u8]) -> bool {
    data.starts_with(HTTP2_CONNECTION_PREFACE)
}

/// Metadata of a parsed HTTP/2 message. HPACK has no malformed lines, case variants or request
/// line, so those fields stay empty.
fn metadata(headers: &[HttpHeader], start_time: Instant) -> ParsingMetadata {
    ParsingMetadata {
        header_count: headers.len(),
        duplicate_headers: Vec::new(),
        case_variations: HashMap::new(),
        parsing_time_ns: start_time.elapsed().as_nanos() as u64,
        has_malformed_headers: false,
        request_line_length: 0,
        total_headers_length: headers
            .iter()
            .map(|h| {
                h.name
                    .len()
                    .saturating_add(h.value.as_ref().map_or(0, String::len))
            })
            .sum(),
    }
}
