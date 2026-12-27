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

/// A header line of an HTTP/1 message that is not a valid header (RFC 9112 section 5), such as
/// `Host : a`, a line without a colon or a folded continuation line. It is kept as observed: it
/// is not in `headers` and not in the signature.
#[derive(Debug, Clone, PartialEq)]
pub struct MalformedHeaderLine {
    /// The line as received, without its line ending. Invalid UTF-8 is replaced by U+FFFD.
    pub line: String,
    /// Where the line sits among the valid headers: the `position` of the header that follows
    /// it, or the number of headers when it is the last line.
    pub position: usize,
}

/// Represents an HTTP cookie
#[derive(Debug, Clone, PartialEq)]
pub struct HttpCookie {
    /// Its name.
    pub name: String,
    /// Its value. `None` without a `=`.
    pub value: Option<String>,
    /// Position in the cookie header (0-based)
    pub position: usize,
}

/// What a parser found at the start of the data.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Parsed<T> {
    /// All of it has arrived.
    Complete(T),
    /// Its end has not arrived: call again with more data.
    Incomplete,
}

impl<T> Parsed<T> {
    /// Applies `convert` to a complete one.
    pub fn map<O>(self, convert: impl FnOnce(T) -> O) -> Parsed<O> {
        match self {
            Self::Complete(value) => Parsed::Complete(convert(value)),
            Self::Incomplete => Parsed::Incomplete,
        }
    }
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

/// Turns a parser result into an observation, logging and wrapping parse errors.
pub(crate) fn observe<T, O, E: std::fmt::Display>(
    parsed: Result<Parsed<T>, E>,
    what: &str,
    convert: impl FnOnce(T) -> O,
) -> Result<Parsed<O>, crate::error::HuginnNetHttpError> {
    parsed.map(|message| message.map(convert)).map_err(|e| {
        tracing::debug!("Failed to parse {what}: {e}");
        crate::error::HuginnNetHttpError::Parse(format!("Failed to parse {what}: {e}"))
    })
}
