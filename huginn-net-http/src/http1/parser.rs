use crate::http;
use crate::http::common::{
    HeaderSource, HttpCookie, HttpHeader, header_value, is_interim, parse_cookie_values,
};
use crate::http::names;
use crate::shared::malformed::Malformed;
use crate::shared::parsed::Parsed;

/// Options of the HTTP/1 parser.
///
/// There are no limits here: HTTP has none for the request line, a header or the whole head (RFC 9110,
/// 5.4, and RFC 9112, 3), so a long one is still a fingerprint. The caller bounds the data it passes.
pub struct Http1Config {
    /// Fill `Http1Request::cookies`. Default true.
    pub parse_cookies: bool,
    /// An invalid header line is an error. Default false: it goes to `malformed`.
    pub strict_parsing: bool,
}

impl Default for Http1Config {
    fn default() -> Self {
        Self { parse_cookies: true, strict_parsing: false }
    }
}

/// The head of a request.
#[derive(Debug, Clone)]
pub struct Http1Request {
    /// The method, such as `GET`.
    pub method: String,
    /// The target, as sent.
    pub uri: String,
    /// HTTP/1.0 or HTTP/1.1.
    pub version: http::Version,
    /// The valid headers in wire order.
    pub headers: Vec<HttpHeader>,
    /// The lines that are not valid headers (RFC 9112, 5), such as `Host : a`, without
    /// their line ending. The position is the one of the header that follows in `headers`.
    pub malformed: Vec<Malformed>,
    /// The cookies of every `Cookie` header.
    pub cookies: Vec<HttpCookie>,
    /// The last `Referer` header.
    pub referer: Option<String>,
    /// `Content-Length` as sent, also if it is not a number.
    pub content_length: Option<String>,
    /// The first `Transfer-Encoding` header, as sent.
    pub transfer_encoding: Option<String>,
    /// The first `Connection` header.
    pub connection: Option<String>,
    /// The first `Host` header.
    pub host: Option<String>,
    /// The first `User-Agent` header.
    pub user_agent: Option<String>,
    /// The first `Accept-Language` header, as sent.
    pub accept_language: Option<String>,
    /// The first line.
    pub raw_request_line: String,
}

/// The head of a response.
#[derive(Debug, Clone)]
pub struct Http1Response {
    /// HTTP/1.0 or HTTP/1.1.
    pub version: http::Version,
    /// The status code, such as 200.
    pub status_code: u16,
    /// The text after the status code. Can be empty.
    pub reason_phrase: String,
    /// The valid headers in wire order.
    pub headers: Vec<HttpHeader>,
    /// The lines that are not valid headers (RFC 9112, 5), such as `Host : a`, without
    /// their line ending. The position is the one of the header that follows in `headers`.
    pub malformed: Vec<Malformed>,
    /// `Content-Length` as sent, also if it is not a number.
    pub content_length: Option<String>,
    /// The first `Transfer-Encoding` header, as sent.
    pub transfer_encoding: Option<String>,
    /// The first `Server` header.
    pub server: Option<String>,
    /// The first `Content-Type` header.
    pub content_type: Option<String>,
    /// The first line.
    pub raw_status_line: String,
}

/// Why a head cannot be read. Most have the line.
#[derive(Debug, Clone)]
pub enum Http1ParseError {
    /// The first line is not one of a request.
    InvalidRequestLine(String),
    /// The first line is not one of a response.
    InvalidStatusLine(String),
    /// The version is not HTTP/1.0 or HTTP/1.1.
    InvalidVersion(String),
    /// The status code is not a number of three digits.
    InvalidStatusCode(String),
    /// A header line is not valid.
    MalformedHeader(String),
    /// The first line is not UTF-8.
    InvalidUtf8,
}

impl std::fmt::Display for Http1ParseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidRequestLine(line) => write!(f, "Invalid request line: {line}"),
            Self::InvalidStatusLine(line) => write!(f, "Invalid status line: {line}"),
            Self::InvalidVersion(version) => write!(f, "Invalid HTTP version: {version}"),
            Self::InvalidStatusCode(code) => write!(f, "Invalid status code: {code}"),
            Self::MalformedHeader(header) => write!(f, "Malformed header: {header}"),
            Self::InvalidUtf8 => write!(f, "Invalid UTF-8 in HTTP data"),
        }
    }
}

impl std::error::Error for Http1ParseError {}

/// HTTP/1.x Protocol Parser
///
/// Provides parsing capabilities for HTTP/1.0 and HTTP/1.1 requests and responses according to RFC 9112.
/// Supports header parsing and cookie extraction.
///
/// # Thread Safety
///
/// **This parser is thread-safe.** It keeps no state between calls and can be shared between
/// threads.
pub struct Http1Parser {
    config: Http1Config,
    wire: httparse::ParserConfig,
}

impl Http1Parser {
    /// A parser with the default options.
    pub fn new() -> Self {
        Self::with_config(Http1Config::default())
    }

    /// A parser with other options.
    pub fn with_config(config: Http1Config) -> Self {
        let mut wire = httparse::ParserConfig::default();
        wire.allow_multiple_spaces_in_request_line_delimiters(true)
            .allow_multiple_spaces_in_response_status_delimiters(true)
            .ignore_invalid_headers_in_requests(true)
            .ignore_invalid_headers_in_responses(true);
        Self { config, wire }
    }

    /// The request at the start of `data`, up to the end of its headers.
    pub fn parse_request(&self, data: &[u8]) -> Result<Parsed<Http1Request>, Http1ParseError> {
        Ok(self.read_request(data)?.map(|(request, _)| request))
    }

    /// As [`Self::parse_request`], with the size of the head.
    pub(crate) fn read_request(
        &self,
        data: &[u8],
    ) -> Result<Parsed<(Http1Request, usize)>, Http1ParseError> {
        let mut slots = header_slots(data);
        let mut request = httparse::Request::new(&mut slots);
        let head_len = match self.wire.parse_request(&mut request, data) {
            Ok(httparse::Status::Complete(len)) => len,
            Ok(httparse::Status::Partial) => return Ok(Parsed::Incomplete),
            Err(error) => return Err(wire_error(error, data, true)),
        };
        let mut lines = head_lines(&data[..head_len]);
        let (Some(line), Some(method), Some(uri), Some(minor)) =
            (lines.next(), request.method, request.path, request.version)
        else {
            return Err(wire_error(httparse::Error::Token, data, true));
        };
        let request_line = first_line(line)?;
        let (headers, malformed) = self.read_headers(lines, request.headers)?;

        let is = |header: &HttpHeader, name: &str| header.name.eq_ignore_ascii_case(name);
        let cookies = if self.config.parse_cookies {
            parse_cookie_values(
                headers
                    .iter()
                    .filter(|h| is(h, names::COOKIE))
                    .filter_map(|h| h.value.as_deref()),
            )
        } else {
            Vec::new()
        };
        let referer = headers
            .iter()
            .rev()
            .find(|h| is(h, names::REFERER))
            .and_then(|h| h.value.clone());

        let request = Http1Request {
            method: method.to_string(),
            uri: uri.to_string(),
            version: version(minor, request_line)?,
            content_length: header_value(&headers, names::CONTENT_LENGTH),
            transfer_encoding: header_value(&headers, names::TRANSFER_ENCODING),
            connection: header_value(&headers, names::CONNECTION),
            host: header_value(&headers, names::HOST),
            user_agent: header_value(&headers, names::USER_AGENT),
            accept_language: header_value(&headers, names::ACCEPT_LANGUAGE),
            raw_request_line: request_line.to_string(),
            headers,
            malformed,
            cookies,
            referer,
        };
        Ok(Parsed::Complete((request, head_len)))
    }

    /// The final response at the start of `data`, after the interim ones (1xx, but not 101), up to the
    /// end of its headers.
    pub fn parse_response(&self, data: &[u8]) -> Result<Parsed<Http1Response>, Http1ParseError> {
        let mut data = data;
        loop {
            let mut slots = header_slots(data);
            let mut response = httparse::Response::new(&mut slots);
            let head_len = match self.wire.parse_response(&mut response, data) {
                Ok(httparse::Status::Complete(len)) => len,
                Ok(httparse::Status::Partial) => return Ok(Parsed::Incomplete),
                Err(error) => return Err(wire_error(error, data, false)),
            };
            let (head, next) = data.split_at(head_len);
            if !response.code.is_some_and(is_interim) {
                return self.response(head, &response).map(Parsed::Complete);
            }
            data = next;
        }
    }

    fn response(
        &self,
        head: &[u8],
        response: &httparse::Response<'_, '_>,
    ) -> Result<Http1Response, Http1ParseError> {
        let mut lines = head_lines(head);
        // Without a reason phrase, `reason` is an empty one.
        let (Some(line), Some(minor), Some(status_code), Some(reason)) =
            (lines.next(), response.version, response.code, response.reason)
        else {
            return Err(wire_error(httparse::Error::Token, head, false));
        };
        let status_line = first_line(line)?;
        let (headers, malformed) = self.read_headers(lines, response.headers)?;

        Ok(Http1Response {
            version: version(minor, status_line)?,
            status_code,
            reason_phrase: reason.to_string(),
            content_length: header_value(&headers, names::CONTENT_LENGTH),
            transfer_encoding: header_value(&headers, names::TRANSFER_ENCODING),
            server: header_value(&headers, names::SERVER),
            content_type: header_value(&headers, names::CONTENT_TYPE),
            raw_status_line: status_line.to_string(),
            headers,
            malformed,
        })
    }

    /// Reads the header lines of a complete head, next to what httparse parsed: the header list, and
    /// the header lines httparse skipped as invalid.
    fn read_headers<'d>(
        &self,
        lines: impl Iterator<Item = &'d [u8]>,
        parsed: &[httparse::Header<'_>],
    ) -> Result<(Vec<HttpHeader>, Vec<Malformed>), Http1ParseError> {
        let mut headers = Vec::with_capacity(parsed.len());
        let mut malformed = Vec::new();
        let mut next_parsed = parsed.iter().peekable();
        for line in lines {
            match next_parsed.next_if(|header| is_line_of(line, header)) {
                // A value outside UTF-8 (RFC 9110 obs-text) is kept, its bytes replaced.
                Some(header) => headers.push(HttpHeader {
                    name: header.name.to_string(),
                    value: Some(String::from_utf8_lossy(header.value).trim().to_string()),
                    position: headers.len(),
                    source: HeaderSource::Http1Line,
                }),
                None if self.config.strict_parsing => {
                    return Err(Http1ParseError::MalformedHeader(
                        String::from_utf8_lossy(line).into_owned(),
                    ));
                }
                None => {
                    malformed.push(Malformed { position: headers.len(), content: line.to_vec() })
                }
            }
        }
        Ok((headers, malformed))
    }

    /// HTTP/1.x cookie parsing - single cookie header with '; ' separation according to RFC 6265
    pub fn parse_cookies(&self, cookie_header: &str) -> Vec<HttpCookie> {
        parse_cookie_values([cookie_header])
    }
}

impl Default for Http1Parser {
    fn default() -> Self {
        Self::new()
    }
}

/// Token character (RFC 9110 section 5.6.2), the grammar of a method name. httparse checks
/// the full method; this is for cheap detection before parsing.
pub(crate) fn is_tchar(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte)
}

/// Head lines without their line ending, from the first line to the blank line. Leading blank
/// lines are skipped, as httparse does.
fn head_lines(head: &[u8]) -> impl Iterator<Item = &[u8]> {
    head.split(|&byte| byte == b'\n')
        .map(without_cr)
        .skip_while(|line| line.is_empty())
        .take_while(|line| !line.is_empty())
}

/// The line without the CR before its LF, if it has one.
pub(crate) fn without_cr(line: &[u8]) -> &[u8] {
    match line {
        [line @ .., b'\r'] => line,
        line => line,
    }
}

/// The first line of a head, as text.
fn first_line(line: &[u8]) -> Result<&str, Http1ParseError> {
    std::str::from_utf8(line).map_err(|_| Http1ParseError::InvalidUtf8)
}

/// Room for the headers httparse finds: one for each line of the head.
fn header_slots<'h>(data: &[u8]) -> Vec<httparse::Header<'h>> {
    vec![httparse::EMPTY_HEADER; head_lines(data).count()]
}

/// Whether a raw header line is the one httparse parsed as `header`: the name httparse returns
/// is a slice of the same buffer, at the start of its line.
fn is_line_of(line: &[u8], header: &httparse::Header<'_>) -> bool {
    std::ptr::eq(line.as_ptr(), header.name.as_ptr())
}

fn version(minor: u8, first_line: &str) -> Result<http::Version, Http1ParseError> {
    match minor {
        0 => Ok(http::Version::V10),
        1 => Ok(http::Version::V11),
        _ => Err(Http1ParseError::InvalidVersion(first_line.to_string())),
    }
}

fn wire_error(error: httparse::Error, data: &[u8], is_request: bool) -> Http1ParseError {
    let Some(line) = head_lines(data).next() else {
        return if is_request {
            Http1ParseError::InvalidRequestLine(error.to_string())
        } else {
            Http1ParseError::InvalidStatusLine(error.to_string())
        };
    };
    let first_line = || String::from_utf8_lossy(line).into_owned();
    match error {
        httparse::Error::Version => Http1ParseError::InvalidVersion(first_line()),
        httparse::Error::Status => Http1ParseError::InvalidStatusCode(first_line()),
        // Too many headers does not happen: there is a slot for each line.
        httparse::Error::HeaderName
        | httparse::Error::HeaderValue
        | httparse::Error::TooManyHeaders => Http1ParseError::MalformedHeader(error.to_string()),
        httparse::Error::Token | httparse::Error::NewLine if is_request => {
            Http1ParseError::InvalidRequestLine(first_line())
        }
        httparse::Error::Token | httparse::Error::NewLine => {
            Http1ParseError::InvalidStatusLine(first_line())
        }
    }
}
