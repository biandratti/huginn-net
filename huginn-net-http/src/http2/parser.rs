use super::frames::{
    HTTP2_CONNECTION_PREFACE, Http2Frame, Http2FrameType, header_blocks, malformed_frames,
    read_u31, settings_pairs,
};
#[cfg(feature = "akamai")]
use crate::akamai::PseudoHeader;
use crate::http;
use crate::http::common::{
    HeaderSource, HttpCookie, HttpHeader, header_value, is_interim, parse_cookie_values,
};
use crate::http::names::{self, pseudo};
use crate::shared::parse::{Malformed, Parsed};
use loona_hpack::Decoder;

/// The parameters of SETTINGS (RFC 9113, 6.5.2). `None` for one that was not sent.
#[derive(Debug, Clone, Default)]
pub struct Http2Settings {
    /// `SETTINGS_HEADER_TABLE_SIZE`.
    pub header_table_size: Option<u32>,
    /// `SETTINGS_ENABLE_PUSH`.
    pub enable_push: Option<bool>,
    /// `SETTINGS_MAX_CONCURRENT_STREAMS`.
    pub max_concurrent_streams: Option<u32>,
    /// `SETTINGS_INITIAL_WINDOW_SIZE`.
    pub initial_window_size: Option<u32>,
    /// `SETTINGS_MAX_FRAME_SIZE`.
    pub max_frame_size: Option<u32>,
    /// `SETTINGS_MAX_HEADER_LIST_SIZE`.
    pub max_header_list_size: Option<u32>,
}

/// The 9 bytes before the payload of a frame.
pub(super) struct Http2FrameHeader {
    pub(super) length: u32,
    pub(super) frame_type: Http2FrameType,
    flags: u8,
    pub(super) stream_id: u32,
}

impl Http2FrameHeader {
    const SIZE: usize = 9;

    /// The one at the start of `data` (RFC 9113, 4.1). `None` if it has not arrived.
    pub(super) fn read(data: &[u8]) -> Option<Self> {
        // Length (24 bits), type (8), flags (8), a reserved bit and the stream id (31).
        let [l0, l1, l2, frame_type, flags, s0, s1, s2, s3, ..] = *data else {
            return None;
        };
        Some(Self {
            length: u32::from_be_bytes([0, l0, l1, l2]),
            frame_type: Http2FrameType::from(frame_type),
            flags,
            stream_id: read_u31([s0, s1, s2, s3]),
        })
    }

    /// Size of the frame, header included.
    pub(super) fn total_size(&self) -> usize {
        Self::SIZE.saturating_add(self.length as usize)
    }

    /// Whether its type allows its size.
    #[cfg(any(feature = "p0f-request", feature = "akamai"))]
    pub(super) fn has_valid_size(&self) -> bool {
        super::frames::is_valid_size(&self.frame_type, self.length as usize)
    }

    /// The frame, which starts `data`, and what follows it. `None` if its payload has not arrived.
    pub(super) fn with_payload(self, data: &[u8]) -> Option<(Http2Frame, &[u8])> {
        let (frame, rest) = data.split_at_checked(self.total_size())?;
        let payload = frame.get(Self::SIZE..)?.to_vec();
        let Self { frame_type, flags, stream_id, .. } = self;
        Some((Http2Frame { frame_type, stream_id, flags, payload }, rest))
    }
}

/// The headers of a request or response.
#[derive(Debug, Default)]
pub(super) struct Http2Message {
    stream_id: u32,
    headers: Vec<HttpHeader>,
    method: Option<String>,
    path: Option<String>,
    authority: Option<String>,
    scheme: Option<String>,
    /// As sent. Only a response has it.
    status: Option<String>,
    /// The pseudo-headers in the order sent, for the Akamai fingerprint.
    #[cfg(feature = "akamai")]
    pseudo_header_order: Vec<PseudoHeader>,
}

impl Http2Message {
    pub(super) fn new(stream_id: u32, fields: Vec<HttpHeader>) -> Self {
        let mut message = Self { stream_id, ..Self::default() };
        for field in fields {
            #[cfg(feature = "akamai")]
            if field.name.starts_with(':') {
                message
                    .pseudo_header_order
                    .push(PseudoHeader::from(field.name.as_str()));
            }
            // A pseudo-header without a value was sent empty.
            let text = || field.value.clone().unwrap_or_default();
            match field.name.as_str() {
                pseudo::METHOD => message.method = Some(text()),
                pseudo::PATH => message.path = Some(text()),
                pseudo::AUTHORITY => message.authority = Some(text()),
                pseudo::SCHEME => message.scheme = Some(text()),
                pseudo::STATUS => message.status = Some(text()),
                _ => message.headers.push(field),
            }
        }
        message
    }

    /// The status code of a response: three digits (RFC 9110, 15), as in HTTP/1.
    fn status_code(&self) -> Result<u16, Http2ParseError> {
        let Some(status) = &self.status else {
            return Err(Http2ParseError::MissingRequiredHeaders);
        };
        let is_code = status.len() == 3 && status.bytes().all(|byte| byte.is_ascii_digit());
        match status.parse() {
            Ok(code) if is_code => Ok(code),
            _ => Err(Http2ParseError::InvalidStatusCode(status.clone())),
        }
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

/// A request.
#[derive(Debug, Clone)]
pub struct Http2Request {
    /// `:method`.
    pub method: String,
    /// `:path`. `None` in a `CONNECT`, which only has `:authority` (RFC 9113, 8.5).
    pub path: Option<String>,
    /// `:authority`.
    pub authority: Option<String>,
    /// `:scheme`.
    pub scheme: Option<String>,
    /// HTTP/2.
    pub version: http::Version,
    /// The headers in wire order, without the pseudo-headers.
    pub headers: Vec<HttpHeader>,
    /// The cookies of every `cookie` header.
    pub cookies: Vec<HttpCookie>,
    /// The last `referer` header.
    pub referer: Option<String>,
    /// Its stream.
    pub stream_id: u32,
    /// Types of the frames it was read from.
    pub frame_sequence: Vec<Http2FrameType>,
    /// The parameters of its SETTINGS frames.
    pub settings: Http2Settings,
    /// The payloads of the SETTINGS, WINDOW_UPDATE and PRIORITY frames of a size that their type does
    /// not allow, with their position in `frame_sequence`.
    pub malformed: Vec<Malformed>,
}

/// A request, with what its Akamai fingerprint needs.
pub(super) struct ReadRequest {
    pub(super) request: Http2Request,
    /// The frames until its end.
    #[cfg(feature = "akamai")]
    pub(super) frames: Vec<Http2Frame>,
    /// Kept from the only time that its header block is decoded: HPACK is most of the cost.
    #[cfg(feature = "akamai")]
    pub(super) pseudo_header_order: Vec<PseudoHeader>,
}

impl ReadRequest {
    /// The request of a message that came in `frames`.
    pub(super) fn new(
        message: Http2Message,
        frames: Vec<Http2Frame>,
    ) -> Result<Self, Http2ParseError> {
        #[cfg(feature = "akamai")]
        let mut message = message;
        #[cfg(feature = "akamai")]
        let pseudo_header_order = std::mem::take(&mut message.pseudo_header_order);
        Ok(Self {
            request: Http2Parser::request(message, &frames)?,
            #[cfg(feature = "akamai")]
            frames,
            #[cfg(feature = "akamai")]
            pseudo_header_order,
        })
    }
}

/// A response.
#[derive(Debug, Clone)]
pub struct Http2Response {
    /// `:status`.
    pub status: u16,
    /// HTTP/2.
    pub version: http::Version,
    /// The headers in wire order, without the pseudo-headers.
    pub headers: Vec<HttpHeader>,
    /// Its stream.
    pub stream_id: u32,
    /// Types of the frames it was read from.
    pub frame_sequence: Vec<Http2FrameType>,
    /// The first `server` header.
    pub server: Option<String>,
    /// The first `content-type` header.
    pub content_type: Option<String>,
}

/// Why a request or response cannot be read.
#[derive(Debug, Clone)]
pub enum Http2ParseError {
    /// A request does not start with the connection preface.
    InvalidPreface,
    /// A frame is larger than `max_frame_size`: its size.
    FrameTooLarge(u32),
    /// A pseudo-header that every request or response has is missing.
    MissingRequiredHeaders,
    /// The `:status` of a response is not three digits: what was sent.
    InvalidStatusCode(String),
    /// The frames of a header block are broken: why.
    MalformedHeaderBlock(String),
    /// The header block cannot be decoded.
    HpackDecodingFailed,
    /// The headers are larger than `max_header_list_size`: that limit.
    HeaderListTooLarge(usize),
}

impl std::fmt::Display for Http2ParseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidPreface => write!(f, "Invalid HTTP/2 connection preface"),
            Self::FrameTooLarge(size) => write!(f, "Frame too large: {size} bytes"),
            Self::MissingRequiredHeaders => write!(f, "Missing required pseudo-headers"),
            Self::InvalidStatusCode(code) => write!(f, "Invalid status code: {code}"),
            Self::MalformedHeaderBlock(reason) => write!(f, "Malformed header block: {reason}"),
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
    /// A parser with the default limits.
    pub fn new() -> Self {
        Self::with_config(Http2Config::default())
    }

    /// A parser with other limits.
    pub fn with_config(config: Http2Config) -> Self {
        Self { config }
    }

    /// The first request of the connection that `data` starts, from its preface.
    pub fn parse_request(&self, data: &[u8]) -> Result<Parsed<Http2Request>, Http2ParseError> {
        Ok(self.read_request(data)?.map(|read| read.request))
    }

    /// As [`Self::parse_request`], with what the Akamai fingerprint needs.
    pub(super) fn read_request(&self, data: &[u8]) -> Result<Parsed<ReadRequest>, Http2ParseError> {
        if !data.starts_with(HTTP2_CONNECTION_PREFACE) {
            return Err(Http2ParseError::InvalidPreface);
        }
        let (mut frames, rest) = self.split_frames(data);
        let Some((message, read)) = self.first_message(&frames, |_| Ok(false))? else {
            return self.incomplete(rest);
        };
        let read = read.len();
        frames.truncate(read);
        Ok(Parsed::Complete(ReadRequest::new(message, frames)?))
    }

    /// The request of a message that came in `frames`.
    fn request(
        message: Http2Message,
        frames: &[Http2Frame],
    ) -> Result<Http2Request, Http2ParseError> {
        let method = message
            .method
            .ok_or(Http2ParseError::MissingRequiredHeaders)?;
        if message.path.is_none() && method != names::CONNECT {
            return Err(Http2ParseError::MissingRequiredHeaders);
        }

        let is = |header: &HttpHeader, name: &str| header.name.eq_ignore_ascii_case(name);
        let cookies = parse_cookie_values(
            message
                .headers
                .iter()
                .filter(|h| is(h, names::COOKIE))
                .filter_map(|h| h.value.as_deref()),
        );
        let referer = message
            .headers
            .iter()
            .rev()
            .find(|h| is(h, names::REFERER))
            .and_then(|h| h.value.clone());

        Ok(Http2Request {
            method,
            path: message.path,
            authority: message.authority,
            scheme: message.scheme,
            version: http::Version::V20,
            headers: message.headers,
            cookies,
            referer,
            stream_id: message.stream_id,
            frame_sequence: frames.iter().map(|f| f.frame_type.clone()).collect(),
            settings: Self::extract_settings(frames),
            malformed: malformed_frames(frames),
        })
    }

    /// The final response at the start of `data`, after the interim ones (1xx).
    pub fn parse_response(&self, data: &[u8]) -> Result<Parsed<Http2Response>, Http2ParseError> {
        let (frames, rest) = self.split_frames(data);
        let is_skipped = |message: &Http2Message| message.status_code().map(is_interim);
        let Some((message, frames)) = self.first_message(&frames, is_skipped)? else {
            return self.incomplete(rest);
        };

        Ok(Parsed::Complete(Http2Response {
            status: message.status_code()?,
            version: http::Version::V20,
            server: header_value(&message.headers, names::SERVER),
            content_type: header_value(&message.headers, names::CONTENT_TYPE),
            headers: message.headers,
            stream_id: message.stream_id,
            frame_sequence: frames.iter().map(|f| f.frame_type.clone()).collect(),
        }))
    }

    /// There is no whole message, and `rest` follows the frames.
    fn incomplete<T>(&self, rest: &[u8]) -> Result<Parsed<T>, Http2ParseError> {
        self.check_next(rest)?;
        Ok(Parsed::Incomplete)
    }

    /// # Errors
    /// If the frame that `data` starts is too large: [`Self::parse_frames`] never returns it, however
    /// much data arrives.
    pub(crate) fn check_next(&self, data: &[u8]) -> Result<(), Http2ParseError> {
        // A preface that is cut off is not a frame.
        if HTTP2_CONNECTION_PREFACE.starts_with(data) {
            return Ok(());
        }
        match Http2FrameHeader::read(data) {
            Some(header) => self.check_size(&header),
            // It has not arrived.
            None => Ok(()),
        }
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
        let (frames, rest) = self.split_frames(data);
        (frames, data.len().saturating_sub(rest.len()))
    }

    /// As [`Self::parse_frames`], with what follows the frames.
    pub(crate) fn split_frames<'d>(&self, data: &'d [u8]) -> (Vec<Http2Frame>, &'d [u8]) {
        match data.strip_prefix(HTTP2_CONNECTION_PREFACE) {
            Some(frames) => self.split_frames_only(frames),
            None => self.split_frames_only(data),
        }
    }

    /// As [`Self::split_frames`], for `data` that is not the start of the connection: it has no preface.
    pub(crate) fn split_frames_only<'d>(&self, data: &'d [u8]) -> (Vec<Http2Frame>, &'d [u8]) {
        let mut frames = Vec::new();
        let mut remaining = data;
        while let Some(header) = Http2FrameHeader::read(remaining) {
            if self.check_size(&header).is_err() {
                break;
            }
            let Some((frame, rest)) = header.with_payload(remaining) else {
                break;
            };
            frames.push(frame);
            remaining = rest;
        }
        (frames, remaining)
    }

    /// # Errors
    /// If the frame is larger than `max_frame_size`.
    pub(super) fn check_size(&self, header: &Http2FrameHeader) -> Result<(), Http2ParseError> {
        if header.length > self.config.max_frame_size {
            return Err(Http2ParseError::FrameTooLarge(header.length));
        }
        Ok(())
    }

    /// The first message, on any stream, that `is_skipped` does not skip, and the frames up to its end.
    /// What comes after it, such as its trailers, is not read. `None` if its header block has not ended.
    fn first_message<'f>(
        &self,
        frames: &'f [Http2Frame],
        is_skipped: impl Fn(&Http2Message) -> Result<bool, Http2ParseError>,
    ) -> Result<Option<(Http2Message, &'f [Http2Frame])>, Http2ParseError> {
        let mut decoder = Decoder::new();
        for block in header_blocks(frames) {
            let block = block?;
            // Also the ones that are skipped: they change the table of the next ones.
            let fields = self.decode_block(&mut decoder, &block.fragment)?;
            if block.is_promise {
                continue;
            }
            let message = Http2Message::new(block.stream_id, fields);
            if !is_skipped(&message)? {
                let end = frames.len().saturating_sub(block.frames_left);
                return Ok(Some((message, frames.split_at(end).0)));
            }
        }
        Ok(None)
    }

    /// Decodes one header block, up to `max_header_list_size`.
    pub(super) fn decode_block(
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

    fn extract_settings(frames: &[Http2Frame]) -> Http2Settings {
        let mut settings = Http2Settings::default();

        for frame in frames {
            if frame.frame_type == Http2FrameType::Settings {
                for (id, value) in settings_pairs(&frame.payload).into_iter().flatten() {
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
}

/// Whether the data starts with the connection preface.
pub fn is_http2_traffic(data: &[u8]) -> bool {
    data.starts_with(HTTP2_CONNECTION_PREFACE)
}
