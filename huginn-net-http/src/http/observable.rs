use super::common::{HttpCookie, HttpHeader};
use super::{Header, Version};
use crate::shared::parse::Malformed;
use core::fmt;
use std::fmt::Formatter;

/// Placeholder an observation carries in `expsw` when the traffic had no
/// `User-Agent` (request) or `Server` (response) header at all.
///
/// p0f leaves the field empty in that case; code comparing software strings
/// must treat this value as "nothing to compare", not as a literal claim.
pub const UNKNOWN_SOFTWARE: &str = "???";

/// The p0f fingerprint of a request. `to_string()` gives its text.
///
/// `huginn-net-http` defines this type so the crate stays independent of any
/// signature database. `huginn-net-db` re-exports it from here for matching.
#[derive(Clone, Debug, PartialEq)]
pub struct P0fHttpRequest {
    /// HTTP version
    pub version: Version,
    /// ordered list of headers that should appear in matching traffic (p0f style).
    pub horder: Vec<Header>,
    /// list of headers that must *not* appear in matching traffic (p0f style).
    pub habsent: Vec<Header>,
    /// expected substring in 'User-Agent' or 'Server'.
    pub expsw: String,
}

/// The p0f fingerprint of a response. `to_string()` gives its text.
#[derive(Clone, Debug, PartialEq)]
pub struct P0fHttpResponse {
    /// HTTP version
    pub version: Version,
    /// ordered list of headers that should appear in matching traffic (p0f style).
    pub horder: Vec<Header>,
    /// list of headers that must *not* appear in matching traffic (p0f style).
    pub habsent: Vec<Header>,
    /// expected substring in 'User-Agent' or 'Server'.
    pub expsw: String,
}

/// A request, the same for HTTP/1 and HTTP/2: what [`Http1Request`](crate::http1_parser::Http1Request)
/// or [`Http2Request`](crate::http2_parser::Http2Request) read, with its fingerprints.
#[derive(Debug, Clone)]
pub struct ObservableHttpRequest {
    /// The p0f fingerprint, which is compared with the signatures.
    #[cfg(feature = "p0f-request")]
    #[cfg_attr(docsrs, doc(cfg(feature = "p0f-request")))]
    pub p0f: P0fHttpRequest,
    /// The Akamai fingerprint of the client: it is of the connection, and is in its first HTTP/2
    /// request. `None` in HTTP/1, if the client sent no SETTINGS before the request, if the name of a
    /// pseudo-header is not UTF-8, or if a frame that the fingerprint needs is broken: `malformed` has it.
    #[cfg(feature = "akamai")]
    #[cfg_attr(docsrs, doc(cfg(feature = "akamai")))]
    pub akamai: Option<crate::akamai::Akamai>,
    /// HTTP/1.0, HTTP/1.1 or HTTP/2.
    pub version: Version,
    /// The preferred language of `Accept-Language`.
    pub lang: Option<String>,
    /// Value of the `User-Agent` header.
    pub user_agent: Option<String>,
    /// Every header of the request in wire order, `Cookie` and `Referer` included.
    pub headers: Vec<HttpHeader>,
    /// What is not valid.
    ///
    /// - HTTP/1: the lines that are not headers (RFC 9112, 5), such as `Host : a`, without their line
    ///   ending. The position is the one of the header that follows in `headers`.
    /// - HTTP/2: the payloads of the SETTINGS, WINDOW_UPDATE and PRIORITY frames before the request,
    ///   and after the previous one, of a size that their type does not allow. The position is the
    ///   number of the frame in the connection, from 0.
    pub malformed: Vec<Malformed>,
    /// The cookies of every `Cookie` header, parsed. The headers themselves are in `headers`.
    pub cookies: Vec<HttpCookie>,
    /// Value of the `Referer` header, which is also in `headers`.
    pub referer: Option<String>,
    /// The method, such as `GET`.
    pub method: Option<String>,
    /// The target of the request, as sent: its path and query in most cases. `None` in a `CONNECT` of
    /// HTTP/2, which has it in `authority`.
    pub uri: Option<String>,
    /// Value of `:authority`, the host of an HTTP/2 request (RFC 9113, 8.3.1). `None` in HTTP/1,
    /// where the host is the `Host` header in `headers`.
    pub authority: Option<String>,
}

/// A response, the same for HTTP/1 and HTTP/2: what
/// [`Http1Response`](crate::http1_parser::Http1Response) or
/// [`Http2Response`](crate::http2_parser::Http2Response) read, with its p0f fingerprint.
#[derive(Debug, Clone)]
pub struct ObservableHttpResponse {
    /// The p0f fingerprint, which is compared with the signatures.
    pub p0f: P0fHttpResponse,
    /// Every header of the response in wire order.
    pub headers: Vec<HttpHeader>,
    /// The lines of HTTP/1 that are not valid headers (RFC 9112, 5), such as `Host : a`, without
    /// their line ending. The position is the one of the header that follows in `headers`.
    pub malformed: Vec<Malformed>,
    /// The status code, such as 200.
    pub status_code: Option<u16>,
}

/// Trait used to render HTTP signatures in the canonical p0f text form
/// `version:horder:habsent:expsw`.
///
/// `huginn-net-db` implements this trait for its own `http::Signature` and
/// reuses the same shape, so observations and DB signatures print identically.
pub trait HttpDisplayFormat {
    /// The `version` field.
    fn get_version(&self) -> Version;
    /// The `horder` field: the headers in order.
    fn get_horder(&self) -> &[Header];
    /// The `habsent` field: the headers that are missing.
    fn get_habsent(&self) -> &[Header];
    /// The `expsw` field: the software.
    fn get_expsw(&self) -> &str;

    /// Writes the signature.
    fn format_http_display(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(f, "{}:", self.get_version())?;

        for (i, h) in self.get_horder().iter().enumerate() {
            if i > 0 {
                f.write_str(",")?;
            }
            write!(f, "{h}")?;
        }

        f.write_str(":")?;

        for (i, h) in self.get_habsent().iter().enumerate() {
            if i > 0 {
                f.write_str(",")?;
            }
            write!(f, "{h}")?;
        }

        write!(f, ":{}", self.get_expsw())
    }
}

impl HttpDisplayFormat for P0fHttpRequest {
    fn get_version(&self) -> Version {
        self.version
    }
    fn get_horder(&self) -> &[Header] {
        &self.horder
    }
    fn get_habsent(&self) -> &[Header] {
        &self.habsent
    }
    fn get_expsw(&self) -> &str {
        &self.expsw
    }
}

impl HttpDisplayFormat for P0fHttpResponse {
    fn get_version(&self) -> Version {
        self.version
    }
    fn get_horder(&self) -> &[Header] {
        &self.horder
    }
    fn get_habsent(&self) -> &[Header] {
        &self.habsent
    }
    fn get_expsw(&self) -> &str {
        &self.expsw
    }
}

impl fmt::Display for P0fHttpRequest {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        self.format_http_display(f)
    }
}

impl fmt::Display for P0fHttpResponse {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        self.format_http_display(f)
    }
}

#[cfg(feature = "p0f-request")]
impl HttpDisplayFormat for ObservableHttpRequest {
    fn get_version(&self) -> Version {
        self.p0f.version
    }
    fn get_horder(&self) -> &[Header] {
        &self.p0f.horder
    }
    fn get_habsent(&self) -> &[Header] {
        &self.p0f.habsent
    }
    fn get_expsw(&self) -> &str {
        &self.p0f.expsw
    }
}

impl HttpDisplayFormat for ObservableHttpResponse {
    fn get_version(&self) -> Version {
        self.p0f.version
    }
    fn get_horder(&self) -> &[Header] {
        &self.p0f.horder
    }
    fn get_habsent(&self) -> &[Header] {
        &self.p0f.habsent
    }
    fn get_expsw(&self) -> &str {
        &self.p0f.expsw
    }
}

/// The text of its p0f fingerprint.
#[cfg(feature = "p0f-request")]
impl fmt::Display for ObservableHttpRequest {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        self.format_http_display(f)
    }
}

impl fmt::Display for ObservableHttpResponse {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        self.format_http_display(f)
    }
}

impl fmt::Display for HttpHeader {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        if let Some(ref value) = self.value {
            write!(f, "{}={}", self.name, value)
        } else {
            write!(f, "{}", self.name)
        }
    }
}
