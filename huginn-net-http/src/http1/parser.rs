use crate::http;
use crate::http::common::{
    HeaderSource, HttpCookie, HttpHeader, ParsingMetadata, parse_cookie_values,
};
use std::collections::HashMap;
use std::time::Instant;

pub struct Http1Config {
    pub max_headers: usize,
    pub max_request_line_length: usize,
    pub max_header_length: usize,
    pub preserve_header_order: bool,
    pub parse_cookies: bool,
    pub strict_parsing: bool,
}

impl Default for Http1Config {
    fn default() -> Self {
        Self {
            max_headers: 100,
            max_request_line_length: 8192,
            max_header_length: 8192,
            preserve_header_order: true,
            parse_cookies: true,
            strict_parsing: false,
        }
    }
}

#[derive(Debug, Clone)]
pub struct Http1Request {
    pub method: String,
    pub uri: String,
    pub version: http::Version,
    pub headers: Vec<HttpHeader>,
    pub cookies: Vec<HttpCookie>,
    pub referer: Option<String>,
    pub content_length: Option<usize>,
    pub transfer_encoding: Option<String>,
    pub connection: Option<String>,
    pub host: Option<String>,
    pub user_agent: Option<String>,
    pub accept_language: Option<String>,
    pub raw_request_line: String,
    pub parsing_metadata: ParsingMetadata,
}

#[derive(Debug, Clone)]
pub struct Http1Response {
    pub version: http::Version,
    pub status_code: u16,
    pub reason_phrase: String,
    pub headers: Vec<HttpHeader>,
    pub content_length: Option<usize>,
    pub transfer_encoding: Option<String>,
    pub server: Option<String>,
    pub content_type: Option<String>,
    pub raw_status_line: String,
    pub parsing_metadata: ParsingMetadata,
}

#[derive(Debug, Clone)]
pub enum Http1ParseError {
    InvalidRequestLine(String),
    InvalidStatusLine(String),
    InvalidVersion(String),
    InvalidMethod(String),
    InvalidStatusCode(String),
    HeaderTooLong(usize),
    TooManyHeaders(usize),
    MalformedHeader(String),
    IncompleteData,
    InvalidUtf8,
}

impl std::fmt::Display for Http1ParseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidRequestLine(line) => write!(f, "Invalid request line: {line}"),
            Self::InvalidStatusLine(line) => write!(f, "Invalid status line: {line}"),
            Self::InvalidVersion(version) => write!(f, "Invalid HTTP version: {version}"),
            Self::InvalidMethod(method) => write!(f, "Invalid HTTP method: {method}"),
            Self::InvalidStatusCode(code) => write!(f, "Invalid status code: {code}"),
            Self::HeaderTooLong(len) => write!(f, "Header too long: {len} bytes"),
            Self::TooManyHeaders(count) => write!(f, "Too many headers: {count}"),
            Self::MalformedHeader(header) => write!(f, "Malformed header: {header}"),
            Self::IncompleteData => write!(f, "Incomplete HTTP data"),
            Self::InvalidUtf8 => write!(f, "Invalid UTF-8 in HTTP data"),
        }
    }
}

impl std::error::Error for Http1ParseError {}

/// HTTP/1.x Protocol Parser
///
/// Provides parsing capabilities for HTTP/1.0 and HTTP/1.1 requests and responses according to RFC 7230.
/// Supports header parsing, cookie extraction, and various configuration options for security and performance.
///
/// # Thread Safety
///
/// **This parser is thread-safe.** Unlike the HTTP/2 parser, this parser does not maintain internal state
/// and can be safely shared between threads or used concurrently.
pub struct Http1Parser {
    config: Http1Config,
    wire: httparse::ParserConfig,
}

impl Http1Parser {
    pub fn new() -> Self {
        Self::with_config(Http1Config::default())
    }

    pub fn with_config(config: Http1Config) -> Self {
        // Clients are observed, not served: skip bad header lines instead of rejecting the
        // message (strict_parsing rejects them later), and accept extra spaces in the first line.
        let mut wire = httparse::ParserConfig::default();
        wire.allow_multiple_spaces_in_request_line_delimiters(true)
            .allow_multiple_spaces_in_response_status_delimiters(true)
            .ignore_invalid_headers_in_requests(true)
            .ignore_invalid_headers_in_responses(true);
        Self { config, wire }
    }

    pub fn parse_request(&self, data: &[u8]) -> Result<Option<Http1Request>, Http1ParseError> {
        let start_time = Instant::now();

        let mut slots = vec![httparse::EMPTY_HEADER; self.config.max_headers];
        let mut request = httparse::Request::new(&mut slots);
        let head_len = match self.wire.parse_request(&mut request, data) {
            Ok(httparse::Status::Complete(len)) => len,
            Ok(httparse::Status::Partial) => return Ok(None),
            Err(error) => return Err(wire_error(error, data, true)),
        };
        let (Some(method), Some(uri), Some(minor)) =
            (request.method, request.path, request.version)
        else {
            return Err(Http1ParseError::IncompleteData);
        };

        let (request_line, all_headers, mut metadata) =
            self.read_head(&data[..head_len], request.headers)?;
        if request_line.len() > self.config.max_request_line_length {
            return Err(Http1ParseError::InvalidRequestLine(format!(
                "Request line too long: {} bytes",
                request_line.len()
            )));
        }
        if !is_valid_method(method) {
            return Err(Http1ParseError::InvalidMethod(method.to_string()));
        }

        let is = |header: &HttpHeader, name: &str| header.name.eq_ignore_ascii_case(name);
        let cookies = if self.config.parse_cookies {
            parse_cookie_values(
                all_headers
                    .iter()
                    .filter(|h| is(h, "cookie"))
                    .filter_map(|h| h.value.as_deref()),
            )
        } else {
            Vec::new()
        };
        let referer = all_headers
            .iter()
            .rev()
            .find(|h| is(h, "referer"))
            .and_then(|h| h.value.clone());
        let headers: Vec<HttpHeader> = all_headers
            .into_iter()
            .filter(|h| !is(h, "cookie") && !is(h, "referer"))
            .collect();

        metadata.request_line_length = request_line.len();
        metadata.parsing_time_ns = start_time.elapsed().as_nanos() as u64;

        Ok(Some(Http1Request {
            method: method.to_string(),
            uri: uri.to_string(),
            version: version(minor, request_line)?,
            content_length: first_value(&headers, "content-length").and_then(|v| v.parse().ok()),
            transfer_encoding: first_value(&headers, "transfer-encoding"),
            connection: first_value(&headers, "connection"),
            host: first_value(&headers, "host"),
            user_agent: first_value(&headers, "user-agent"),
            accept_language: first_value(&headers, "accept-language"),
            raw_request_line: request_line.to_string(),
            headers,
            cookies,
            referer,
            parsing_metadata: metadata,
        }))
    }

    pub fn parse_response(&self, data: &[u8]) -> Result<Option<Http1Response>, Http1ParseError> {
        let start_time = Instant::now();

        let mut slots = vec![httparse::EMPTY_HEADER; self.config.max_headers];
        let mut response = httparse::Response::new(&mut slots);
        let head_len = match self.wire.parse_response(&mut response, data) {
            Ok(httparse::Status::Complete(len)) => len,
            Ok(httparse::Status::Partial) => return Ok(None),
            Err(error) => return Err(wire_error(error, data, false)),
        };
        let (Some(minor), Some(status_code)) = (response.version, response.code) else {
            return Err(Http1ParseError::IncompleteData);
        };
        // No reason phrase on the wire is an empty one.
        let reason_phrase = response.reason.unwrap_or_default().to_string();

        let (status_line, headers, mut metadata) =
            self.read_head(&data[..head_len], response.headers)?;
        metadata.parsing_time_ns = start_time.elapsed().as_nanos() as u64;

        Ok(Some(Http1Response {
            version: version(minor, status_line)?,
            status_code,
            reason_phrase,
            content_length: first_value(&headers, "content-length").and_then(|v| v.parse().ok()),
            transfer_encoding: first_value(&headers, "transfer-encoding"),
            server: first_value(&headers, "server"),
            content_type: first_value(&headers, "content-type"),
            raw_status_line: status_line.to_string(),
            headers,
            parsing_metadata: metadata,
        }))
    }

    /// Reads the first line and the header lines of a complete head, next to what httparse
    /// parsed: line limits, header lines httparse skipped as invalid, and the header list.
    fn read_head<'d>(
        &self,
        head: &'d [u8],
        parsed: &[httparse::Header<'_>],
    ) -> Result<(&'d str, Vec<HttpHeader>, ParsingMetadata), Http1ParseError> {
        let mut lines = head_lines(head);
        let first_line = lines.next().ok_or(Http1ParseError::IncompleteData)?;
        let first_line =
            std::str::from_utf8(first_line).map_err(|_| Http1ParseError::InvalidUtf8)?;

        let mut total_length: usize = 0;
        let mut skipped = None;
        let mut next_parsed = parsed.iter().peekable();
        for line in lines {
            if line.len() > self.config.max_header_length {
                return Err(Http1ParseError::HeaderTooLong(line.len()));
            }
            total_length = total_length.saturating_add(line.len());
            match next_parsed.peek() {
                Some(header) if is_line_of(line, header) => {
                    next_parsed.next();
                }
                _ => {
                    skipped.get_or_insert(line);
                }
            }
        }
        if let (true, Some(line)) = (self.config.strict_parsing, skipped) {
            return Err(Http1ParseError::MalformedHeader(
                String::from_utf8_lossy(line).into_owned(),
            ));
        }

        let mut headers = Vec::with_capacity(parsed.len());
        let mut duplicate_headers = Vec::new();
        let mut case_variations: HashMap<String, Vec<String>> = HashMap::new();
        for (position, header) in parsed.iter().enumerate() {
            let value = std::str::from_utf8(header.value)
                .map_err(|_| Http1ParseError::InvalidUtf8)?
                .trim();
            let name_lower = header.name.to_ascii_lowercase();
            let spellings = case_variations.entry(name_lower.clone()).or_default();
            if !spellings.is_empty() {
                duplicate_headers.push(name_lower);
            }
            spellings.push(header.name.to_string());
            headers.push(HttpHeader {
                name: header.name.to_string(),
                value: Some(value.to_string()),
                position,
                source: HeaderSource::Http1Line,
            });
        }

        let metadata = ParsingMetadata {
            header_count: headers.len(),
            duplicate_headers,
            case_variations,
            parsing_time_ns: 0,
            has_malformed_headers: skipped.is_some(),
            request_line_length: 0,
            total_headers_length: total_length,
        };
        Ok((first_line, headers, metadata))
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

/// HTTP/1 methods accepted as a request (RFC 9110 plus WebDAV and CalDAV).
pub(crate) fn is_valid_method(method: &str) -> bool {
    matches!(
        method,
        "GET"
            | "POST"
            | "PUT"
            | "DELETE"
            | "HEAD"
            | "OPTIONS"
            | "PATCH"
            | "TRACE"
            | "CONNECT"
            | "PROPFIND"
            | "PROPPATCH"
            | "MKCOL"
            | "COPY"
            | "MOVE"
            | "LOCK"
            | "UNLOCK"
            | "MKCALENDAR"
            | "REPORT"
    )
}

/// Head lines without their line ending, from the first line to the blank line. Leading blank
/// lines are skipped, as httparse does.
fn head_lines(head: &[u8]) -> impl Iterator<Item = &[u8]> {
    head.split(|&byte| byte == b'\n')
        .map(|line| line.strip_suffix(b"\r").unwrap_or(line))
        .skip_while(|line| line.is_empty())
        .take_while(|line| !line.is_empty())
}

/// Whether a raw header line is the one httparse parsed as `header`.
fn is_line_of(line: &[u8], header: &httparse::Header<'_>) -> bool {
    line.starts_with(header.name.as_bytes()) && line.get(header.name.len()) == Some(&b':')
}

fn first_value(headers: &[HttpHeader], name: &str) -> Option<String> {
    headers
        .iter()
        .find(|h| h.name.eq_ignore_ascii_case(name))
        .and_then(|h| h.value.clone())
}

fn version(minor: u8, first_line: &str) -> Result<http::Version, Http1ParseError> {
    match minor {
        0 => Ok(http::Version::V10),
        1 => Ok(http::Version::V11),
        _ => Err(Http1ParseError::InvalidVersion(first_line.to_string())),
    }
}

fn wire_error(error: httparse::Error, data: &[u8], is_request: bool) -> Http1ParseError {
    let first_line = || {
        head_lines(data)
            .next()
            .map(|line| String::from_utf8_lossy(line).into_owned())
            .unwrap_or_default()
    };
    match error {
        httparse::Error::TooManyHeaders => {
            Http1ParseError::TooManyHeaders(head_lines(data).count().saturating_sub(1))
        }
        httparse::Error::Version => Http1ParseError::InvalidVersion(first_line()),
        httparse::Error::Status => Http1ParseError::InvalidStatusCode(first_line()),
        httparse::Error::HeaderName | httparse::Error::HeaderValue => {
            Http1ParseError::MalformedHeader(error.to_string())
        }
        httparse::Error::Token | httparse::Error::NewLine if is_request => {
            Http1ParseError::InvalidRequestLine(first_line())
        }
        httparse::Error::Token | httparse::Error::NewLine => {
            Http1ParseError::InvalidStatusLine(first_line())
        }
    }
}
