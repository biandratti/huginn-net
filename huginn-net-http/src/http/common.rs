use super::{HttpParams, Version};
use std::collections::HashMap;
use std::time::Instant;

#[derive(Debug, Clone, PartialEq)]
pub enum HeaderSource {
    Http1Line,
    Http2PseudoHeader,
    Http2Header,
    Http3Header,
}

/// Represents an HTTP header with metadata
#[derive(Debug, Clone, PartialEq)]
pub struct HttpHeader {
    pub name: String,
    pub value: Option<String>,
    /// Position in the original header sequence (0-based)
    pub position: usize,
    /// Source protocol/type of this header
    pub source: HeaderSource,
}

impl HttpHeader {
    pub fn new(name: &str, value: Option<&str>, position: usize, source: HeaderSource) -> Self {
        Self { name: name.to_string(), value: value.map(String::from), position, source }
    }
}

/// Represents an HTTP cookie
#[derive(Debug, Clone, PartialEq)]
pub struct HttpCookie {
    pub name: String,
    pub value: Option<String>,
    /// Position in the cookie header (0-based)
    pub position: usize,
}

/// Value of the first header with this name, compared without case.
pub(crate) fn header_value(headers: &[HttpHeader], name: &str) -> Option<String> {
    headers
        .iter()
        .find(|h| h.name.eq_ignore_ascii_case(name))
        .and_then(|h| h.value.clone())
}

/// Cookies from one or more `Cookie` header values, split on `;`, numbered across all values.
/// A cookie without `=` is kept with `value: None`.
pub(crate) fn parse_cookie_values<'v>(
    values: impl IntoIterator<Item = &'v str>,
) -> Vec<HttpCookie> {
    values
        .into_iter()
        .flat_map(|value| value.split(';'))
        .map(str::trim)
        .filter(|cookie| !cookie.is_empty())
        .enumerate()
        .map(|(position, cookie)| match cookie.split_once('=') {
            Some((name, value)) => HttpCookie {
                name: name.trim().to_string(),
                value: Some(value.trim().to_string()),
                position,
            },
            None => HttpCookie { name: cookie.to_string(), value: None, position },
        })
        .collect()
}

/// Advanced parsing metadata for fingerprinting
#[derive(Debug, Clone)]
pub struct ParsingMetadata {
    pub header_count: usize,
    pub duplicate_headers: Vec<String>,
    pub case_variations: HashMap<String, Vec<String>>,
    pub parsing_time_ns: u64,
    pub has_malformed_headers: bool,
    pub request_line_length: usize,
    pub total_headers_length: usize,
}

impl ParsingMetadata {
    pub fn new() -> Self {
        Self {
            header_count: 0,
            duplicate_headers: Vec::new(),
            case_variations: HashMap::new(),
            parsing_time_ns: 0,
            has_malformed_headers: false,
            request_line_length: 0,
            total_headers_length: 0,
        }
    }

    pub fn with_timing<F, R>(mut self, f: F) -> (R, Self)
    where
        F: FnOnce() -> R,
    {
        let start = Instant::now();
        let result = f();
        self.parsing_time_ns = start.elapsed().as_nanos() as u64;
        (result, self)
    }
}

impl Default for ParsingMetadata {
    fn default() -> Self {
        Self::new()
    }
}

use super::observable::{ObservableHttpRequest, ObservableHttpResponse};

/// Common trait for all HTTP parsers across different versions
pub trait HttpParser {
    /// Get the HTTP version this parser supports
    fn supported_version(&self) -> Version;

    /// Check if this parser can handle the given data
    fn can_parse(&self, data: &[u8]) -> bool;

    /// Get a human-readable name for this parser
    fn name(&self) -> &'static str;

    /// Parse HTTP request data into observable signals
    /// Returns None if data cannot be parsed by this parser
    fn parse_request(&self, data: &[u8]) -> Option<ObservableHttpRequest>;

    /// Parse HTTP response data into observable signals  
    /// Returns None if data cannot be parsed by this parser
    fn parse_response(&self, data: &[u8]) -> Option<ObservableHttpResponse>;
}

/// Common trait for HTTP protocol processors
pub trait HttpProcessor {
    /// Check if this processor can handle the given request data
    fn can_process_request(&self, data: &[u8]) -> bool;

    /// Check if this processor can handle the given response data
    fn can_process_response(&self, data: &[u8]) -> bool;

    /// Process HTTP request data and return observable request
    fn process_request(
        &self,
        data: &[u8],
    ) -> Result<Option<ObservableHttpRequest>, crate::error::HuginnNetHttpError>;

    /// Process HTTP response data and return observable response  
    fn process_response(
        &self,
        data: &[u8],
    ) -> Result<Option<ObservableHttpResponse>, crate::error::HuginnNetHttpError>;

    /// Get the HTTP version this processor handles
    fn supported_version(&self) -> Version;

    /// Get a human-readable name for this processor
    fn name(&self) -> &'static str;
}

/// Build the [`HttpParams`] notes for a matched (or unmatched) observation.
///
/// # Arguments
/// * `software` - the observation's `expsw`, i.e. the `User-Agent` or `Server`
///   value, or [`UNKNOWN_SOFTWARE`] when the header was absent
/// * `matched` - `None` when no signature matched; otherwise whether the
///   matched signature was a generic catch-all and whether its declared
///   software contradicts the traffic
///
/// [`UNKNOWN_SOFTWARE`]: crate::http::UNKNOWN_SOFTWARE
pub fn build_params(software: &str, matched: Option<MatchedSignatureNotes>) -> HttpParams {
    HttpParams {
        dishonest: matched.as_ref().is_some_and(|m| m.dishonest),
        anonymous: software.is_empty() || software == super::UNKNOWN_SOFTWARE,
        generic: matched.as_ref().is_some_and(|m| m.generic),
    }
}

/// What the winning signature contributes to [`HttpParams`].
pub struct MatchedSignatureNotes {
    pub dishonest: bool,
    pub generic: bool,
}

/// p0f header list of a message: headers in the optional list are marked `?`, headers in the
/// skip-value list keep only their name. `same_name` compares a list entry with a header name:
/// HTTP/1 compares exactly, HTTP/2 ignores case (its names are lowercase on the wire).
pub(crate) fn signature_headers(
    headers: &[HttpHeader],
    is_request: bool,
    same_name: fn(&str, &str) -> bool,
) -> Vec<super::Header> {
    let (optional, skip_value) = if is_request {
        (super::request_optional_headers(), super::request_skip_value_headers())
    } else {
        (super::response_optional_headers(), super::response_skip_value_headers())
    };
    headers
        .iter()
        .map(|header| {
            let listed = |list: &[&str]| list.iter().any(|name| same_name(name, &header.name));
            if listed(&optional) {
                super::Header::new(&header.name).optional()
            } else if listed(&skip_value) {
                super::Header::new(&header.name)
            } else {
                super::Header::new(&header.name).with_optional_value(header.value.as_deref())
            }
        })
        .collect()
}

/// Common headers of the signature that the message does not carry (names compared without
/// case).
pub(crate) fn absent_headers(headers: &[HttpHeader], is_request: bool) -> Vec<super::Header> {
    let common = if is_request {
        super::request_common_headers()
    } else {
        super::response_common_headers()
    };
    common
        .into_iter()
        .filter(|name| !headers.iter().any(|h| h.name.eq_ignore_ascii_case(name)))
        .map(super::Header::new)
        .collect()
}

/// Traffic classification of a user agent or server header, `???` when absent (p0f).
pub fn extract_traffic_classification(value: Option<&str>) -> String {
    value.unwrap_or("???").to_string()
}

/// Turns a parser result into an observation, logging and wrapping parse errors.
pub(crate) fn observe<T, O, E: std::fmt::Display>(
    parsed: Result<Option<T>, E>,
    what: &str,
    convert: impl FnOnce(T) -> O,
) -> Result<Option<O>, crate::error::HuginnNetHttpError> {
    parsed.map(|message| message.map(convert)).map_err(|e| {
        tracing::debug!("Failed to parse {what}: {e}");
        crate::error::HuginnNetHttpError::Parse(format!("Failed to parse {what}: {e}"))
    })
}
