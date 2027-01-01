use super::HttpParams;

/// Where a header was read from.
#[derive(Debug, Clone, PartialEq)]
pub enum HeaderSource {
    /// A header line of HTTP/1.
    Http1Line,
    /// A pseudo-header of HTTP/2, such as `:method`.
    Http2PseudoHeader,
    /// A header of HTTP/2.
    Http2Header,
    /// A header of HTTP/3.
    Http3Header,
}

/// Represents an HTTP header with metadata
#[derive(Debug, Clone, PartialEq)]
pub struct HttpHeader {
    /// Its name, as sent.
    pub name: String,
    /// Its value, as sent. `None` if it is empty in HTTP/2.
    pub value: Option<String>,
    /// Position in the original header sequence (0-based)
    pub position: usize,
    /// Source protocol/type of this header
    pub source: HeaderSource,
}

impl HttpHeader {
    /// A header at the given position.
    pub fn new(name: &str, value: Option<&str>, position: usize, source: HeaderSource) -> Self {
        Self { name: name.to_string(), value: value.map(String::from), position, source }
    }
}

/// Represents an HTTP cookie
#[derive(Debug, Clone, PartialEq)]
pub struct HttpCookie {
    /// Its name. Without a `=`, all the text, which RFC 10025 (5.6) takes as the value of a cookie with
    /// no name.
    pub name: String,
    /// Its value. `None` without a `=`.
    pub value: Option<String>,
    /// Position in the cookie header (0-based)
    pub position: usize,
}

/// Whether another response follows this one (RFC 9110, 15.2). After a 101 the connection is no longer
/// HTTP/1, and HTTP/2 does not have it (RFC 9113, 8.6).
pub(crate) const fn is_interim(status: u16) -> bool {
    matches!(status, 100 | 102..=199)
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
    /// Whether its software contradicts the traffic.
    pub dishonest: bool,
    /// Whether it is a generic one, not of a concrete product.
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
        (super::REQUEST_OPTIONAL_HEADERS, super::REQUEST_SKIP_VALUE_HEADERS)
    } else {
        (super::RESPONSE_OPTIONAL_HEADERS, super::RESPONSE_SKIP_VALUE_HEADERS)
    };
    headers
        .iter()
        .map(|header| {
            let listed = |list: &[&str]| list.iter().any(|name| same_name(name, &header.name));
            if listed(optional) {
                super::Header::new(&header.name).optional()
            } else if listed(skip_value) {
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
        super::REQUEST_COMMON_HEADERS
    } else {
        super::RESPONSE_COMMON_HEADERS
    };
    common
        .iter()
        .filter(|name| !headers.iter().any(|h| h.name.eq_ignore_ascii_case(name)))
        .map(super::Header::new)
        .collect()
}

/// Traffic classification of a user agent or server header, `???` when absent (p0f).
pub fn extract_traffic_classification(value: Option<&str>) -> String {
    value.unwrap_or("???").to_string()
}

/// What a parser was reading, for its errors.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Message {
    Http1Request,
    Http1Response,
    Http2Request,
    Http2Response,
}

impl std::fmt::Display for Message {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Http1Request => "HTTP/1.x request",
            Self::Http1Response => "HTTP/1.x response",
            Self::Http2Request => "HTTP/2 request",
            Self::Http2Response => "HTTP/2 response",
        })
    }
}

/// Turns a parser result into an observation, logging and wrapping parse errors.
pub(crate) fn observe<T, O, E: std::fmt::Display>(
    parsed: Result<crate::shared::parse::Parsed<T>, E>,
    message: Message,
    convert: impl FnOnce(T) -> O,
) -> Result<crate::shared::parse::Parsed<O>, crate::error::HuginnNetHttpError> {
    parsed
        .map(|parsed| parsed.map(convert))
        .map_err(|error| parse_error(error, message))
}

/// Logs and wraps the error of a parser.
pub(crate) fn parse_error(
    error: impl std::fmt::Display,
    message: Message,
) -> crate::error::HuginnNetHttpError {
    tracing::debug!("Failed to parse {message}: {error}");
    crate::error::HuginnNetHttpError::Parse(format!("Failed to parse {message}: {error}"))
}
