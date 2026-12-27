use super::frames::{
    HTTP2_CONNECTION_PREFACE, Http2Frame, Http2FrameType, header_blocks, settings_pairs,
};
use crate::http;
use crate::http::common::{
    HeaderSource, HttpCookie, HttpHeader, header_value, is_interim, parse_cookie_values,
};
use loona_hpack::Decoder;

#[derive(Debug, Clone, Default)]
pub struct Http2Settings {
    pub header_table_size: Option<u32>,
    pub enable_push: Option<bool>,
    pub max_concurrent_streams: Option<u32>,
    pub initial_window_size: Option<u32>,
    pub max_frame_size: Option<u32>,
    pub max_header_list_size: Option<u32>,
}

/// The headers of a request or response.
#[derive(Debug, Default)]
struct Http2Message {
    stream_id: u32,
    headers: Vec<HttpHeader>,
    method: Option<String>,
    path: Option<String>,
    authority: Option<String>,
    scheme: Option<String>,
    status: Option<u16>,
}

impl Http2Message {
    fn new(stream_id: u32, fields: Vec<HttpHeader>) -> Self {
        let mut message = Self { stream_id, ..Self::default() };
        for field in fields {
            // A pseudo-header without a value was sent empty.
            let text = || field.value.clone().unwrap_or_default();
            match field.name.as_str() {
                ":method" => message.method = Some(text()),
                ":path" => message.path = Some(text()),
                ":authority" => message.authority = Some(text()),
                ":scheme" => message.scheme = Some(text()),
                ":status" => message.status = text().parse().ok(),
                _ => message.headers.push(field),
            }
        }
        message
    }
}

/// Limits of the HTTP/2 parser.
pub struct Http2Config {
    /// Largest frame payload accepted; frames above it end frame parsing. Default 16384, the
    /// initial `SETTINGS_MAX_FRAME_SIZE` (RFC 9113 section 6.5.2).
    pub max_frame_size: u32,
    /// Largest decoded header list accepted per message, counted as
    /// `SETTINGS_MAX_HEADER_LIST_SIZE` does: name length + value length + 32 for each header
    /// (RFC 9113 section 6.5.2). Above it the message is `HeaderListTooLarge`. Default 65536.
    ///
    /// HPACK lets a few bytes on the wire repeat a large header thousands of times (32 KB can
    /// decode to more than 100 MB); this bounds the memory one message can take.
    ///
    /// Why 65536: the RFC sets no limit, so the default follows what servers accept. nginx
    /// takes 32 KB of decoded request headers by default (`large_client_header_buffers 4 8k`)
    /// and Envoy 60 KiB (`max_request_headers_kb`), so a larger request is refused by the
    /// usual servers and is not ordinary client traffic. It also leaves room for anything the
    /// pipeline can carry: it buffers 32 KB per direction, at most about 52 KB of header text
    /// with the densest Huffman coding (5 bits per character). The limits of p0f (32 headers
    /// of 1 KB) are too low for HTTP/2, where each cookie is a header of its own.
    pub max_header_list_size: usize,
}

impl Default for Http2Config {
    fn default() -> Self {
        Self { max_frame_size: 16384, max_header_list_size: 65536 }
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
    pub frame_sequence: Vec<Http2FrameType>,
    /// The parameters of its SETTINGS frames. `Err` has the payload of the first one that is not a
    /// whole number of parameters.
    pub settings: Result<Http2Settings, Vec<u8>>,
}

#[derive(Debug, Clone)]
pub struct Http2Response {
    pub status: u16,
    pub version: http::Version,
    pub headers: Vec<HttpHeader>,
    pub stream_id: u32,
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
    HeaderListTooLarge(usize),
}

impl std::fmt::Display for Http2ParseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidPreface => write!(f, "Invalid HTTP/2 connection preface"),
            Self::FrameTooLarge(size) => write!(f, "Frame too large: {size} bytes"),
            Self::MissingRequiredHeaders => write!(f, "Missing required pseudo-headers"),
            Self::IncompleteFrame => write!(f, "Incomplete HTTP/2 frame"),
            Self::HpackDecodingFailed => write!(f, "HPACK decoding failed"),
            Self::HeaderListTooLarge(limit) => {
                write!(f, "Header list larger than {limit} bytes")
            }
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
        if !data.starts_with(HTTP2_CONNECTION_PREFACE) {
            return Err(Http2ParseError::InvalidPreface);
        }
        let (frames, _) = self.parse_frames(data);
        let Some(message) = self.first_message(&frames)? else {
            return Ok(None);
        };

        let method = message
            .method
            .ok_or(Http2ParseError::MissingRequiredHeaders)?;
        let path = message
            .path
            .ok_or(Http2ParseError::MissingRequiredHeaders)?;

        let is = |header: &HttpHeader, name: &str| header.name.eq_ignore_ascii_case(name);
        let cookies = parse_cookie_values(
            message
                .headers
                .iter()
                .filter(|h| is(h, "cookie"))
                .filter_map(|h| h.value.as_deref()),
        );
        let referer = message
            .headers
            .iter()
            .rev()
            .find(|h| is(h, "referer"))
            .and_then(|h| h.value.clone());

        Ok(Some(Http2Request {
            method,
            path,
            authority: message.authority,
            scheme: message.scheme,
            version: http::Version::V20,
            headers: message.headers,
            cookies,
            referer,
            stream_id: message.stream_id,
            frame_sequence: frames.iter().map(|f| f.frame_type.clone()).collect(),
            settings: Self::extract_settings(&frames),
        }))
    }

    /// The final response at the start of `data`, after the interim ones (1xx). `None` if its header
    /// block has not ended.
    pub fn parse_response(&self, data: &[u8]) -> Result<Option<Http2Response>, Http2ParseError> {
        let (frames, _) = self.parse_frames(data);
        let Some(message) = self.first_message(&frames)? else {
            return Ok(None);
        };

        let status = message
            .status
            .ok_or(Http2ParseError::MissingRequiredHeaders)?;

        Ok(Some(Http2Response {
            status,
            version: http::Version::V20,
            server: header_value(&message.headers, "server"),
            content_type: header_value(&message.headers, "content-type"),
            headers: message.headers,
            stream_id: message.stream_id,
            frame_sequence: frames.iter().map(|f| f.frame_type.clone()).collect(),
        }))
    }

    /// Parses the complete frames at the start of `data`, after the connection preface if
    /// `data` begins with it. Parsing stops at the first incomplete frame or at one larger than
    /// `max_frame_size`.
    ///
    /// Returns the frames and the bytes they take, preface included: the offset where parsing
    /// resumes when more data arrives.
    ///
    /// # Example
    /// ```
    /// use huginn_net_http::http2_parser::Http2Parser;
    ///
    /// let parser = Http2Parser::new();
    /// let data = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\x00\x00\x00\x04\x00\x00\x00\x00\x00\x00";
    /// let (frames, consumed) = parser.parse_frames(data);
    /// assert_eq!(frames.len(), 1); // the empty SETTINGS frame
    /// assert_eq!(consumed, 24 + 9); // the trailing byte is the start of the next frame
    /// ```
    pub fn parse_frames(&self, data: &[u8]) -> (Vec<Http2Frame>, usize) {
        match data.strip_prefix(HTTP2_CONNECTION_PREFACE) {
            Some(rest) => {
                let (frames, consumed) = self.parse_frames_only(rest);
                (frames, consumed.saturating_add(HTTP2_CONNECTION_PREFACE.len()))
            }
            None => self.parse_frames_only(data),
        }
    }

    /// As [`Self::parse_frames`], for `data` that is not the start of the connection: it has no preface.
    pub(crate) fn parse_frames_only(&self, data: &[u8]) -> (Vec<Http2Frame>, usize) {
        let mut frames = Vec::new();
        let mut remaining = data;
        while let Ok((rest, frame)) = self.parse_single_frame(remaining) {
            frames.push(frame);
            remaining = rest;
        }
        (frames, data.len().saturating_sub(remaining.len()))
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
        };
        Ok((rest, frame))
    }

    /// The first message, on any stream, that is not an interim response. What comes after it, such as
    /// its trailers, is not read. `None` if its header block has not ended.
    fn first_message(
        &self,
        frames: &[Http2Frame],
    ) -> Result<Option<Http2Message>, Http2ParseError> {
        let mut decoder = Decoder::new();
        for block in header_blocks(frames) {
            let block = block.map_err(|_| Http2ParseError::HpackDecodingFailed)?;
            // Also the ones that are skipped: they change the table of the next ones.
            let fields = self.decode_block(&mut decoder, &block.fragment)?;
            if block.is_promise {
                continue;
            }
            let message = Http2Message::new(block.stream_id, fields);
            if !message.status.is_some_and(is_interim) {
                return Ok(Some(message));
            }
        }
        Ok(None)
    }

    /// Decodes one header block, up to `max_header_list_size`.
    fn decode_block(
        &self,
        decoder: &mut Decoder<'_>,
        block: &[u8],
    ) -> Result<Vec<HttpHeader>, Http2ParseError> {
        let mut headers = Vec::new();
        let mut left = Some(self.config.max_header_list_size);
        decoder
            .decode_with_cb(block, |name, value| {
                let size = name.len().saturating_add(value.len()).saturating_add(32);
                // Once a header does not fit, nothing more is kept.
                left = left.and_then(|left| left.checked_sub(size));
                if left.is_none() {
                    return;
                }
                headers.push(HttpHeader {
                    name: String::from_utf8_lossy(&name).into_owned(),
                    value: (!value.is_empty())
                        .then(|| String::from_utf8_lossy(&value).into_owned()),
                    position: headers.len(),
                    source: HeaderSource::Http2Header,
                });
            })
            .map_err(|_| Http2ParseError::HpackDecodingFailed)?;
        if left.is_none() {
            return Err(Http2ParseError::HeaderListTooLarge(self.config.max_header_list_size));
        }
        Ok(headers)
    }

    fn extract_settings(frames: &[Http2Frame]) -> Result<Http2Settings, Vec<u8>> {
        let mut settings = Http2Settings::default();

        for frame in frames {
            if frame.frame_type == Http2FrameType::Settings {
                let pairs = settings_pairs(&frame.payload).ok_or_else(|| frame.payload.clone())?;
                for (id, value) in pairs {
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

        Ok(settings)
    }
}

pub fn is_http2_traffic(data: &[u8]) -> bool {
    data.starts_with(HTTP2_CONNECTION_PREFACE)
}
