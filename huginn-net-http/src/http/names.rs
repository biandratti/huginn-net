//! The names of HTTP that the parsers look for. Header names are compared without case (RFC 9110, 5.1).
//!
//! The lists of p0f are apart, in [`crate::http`]: they are the text of its signatures.

/// RFC 9110, 12.5.4.
pub(crate) const ACCEPT_LANGUAGE: &str = "accept-language";
/// RFC 9110, 7.6.1.
pub(crate) const CONNECTION: &str = "connection";
/// RFC 9110, 8.6.
pub(crate) const CONTENT_LENGTH: &str = "content-length";
/// RFC 9110, 8.3.
pub(crate) const CONTENT_TYPE: &str = "content-type";
/// RFC 6265, 4.2.
pub(crate) const COOKIE: &str = "cookie";
/// RFC 9110, 7.2.
pub(crate) const HOST: &str = "host";
/// RFC 9110, 10.1.3.
pub(crate) const REFERER: &str = "referer";
/// RFC 9110, 10.2.4.
pub(crate) const SERVER: &str = "server";
/// RFC 9112, 6.1.
pub(crate) const TRANSFER_ENCODING: &str = "transfer-encoding";
/// RFC 9110, 7.8.
#[cfg(any(feature = "p0f-request", feature = "akamai"))]
pub(crate) const UPGRADE: &str = "upgrade";
/// RFC 9110, 10.1.5.
pub(crate) const USER_AGENT: &str = "user-agent";

/// The coding of `Transfer-Encoding` that says where the body ends (RFC 9112, 7.1).
#[cfg(any(feature = "p0f-request", feature = "akamai"))]
pub(crate) const CHUNKED: &str = "chunked";

/// The method that opens a tunnel (RFC 9110, 9.3.6). Methods are compared with case.
#[cfg(any(feature = "p0f-request", feature = "akamai"))]
pub(crate) const CONNECT: &str = "CONNECT";

/// The pseudo-headers of HTTP/2 (RFC 9113, 8.3), always lowercase.
pub(crate) mod pseudo {
    pub(crate) const AUTHORITY: &str = ":authority";
    pub(crate) const METHOD: &str = ":method";
    pub(crate) const PATH: &str = ":path";
    pub(crate) const SCHEME: &str = ":scheme";
    /// Only in a response.
    pub(crate) const STATUS: &str = ":status";
}
