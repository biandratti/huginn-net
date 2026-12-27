//! HTTP matcher trait owned by `huginn-net-http`.
//!
//! Mirrors `huginn_net_tcp::matcher_api::TcpMatcher`. Any consumer that wants
//! HTTP signature matching feeds an implementation of this trait into
//! [`crate::HuginnNetHttp`]. The reference implementation lives in
//! `huginn-net-db` (`HttpSignatureMatcher` and `SharedHttpSignatureMatcher`),
//! but downstream users are free to plug their own.

use crate::observable::{HttpRequestObservation, HttpResponseObservation};
use crate::output::{Browser, MatchRank, WebServer};

/// Result of matching an [`HttpRequestObservation`] against a database.
/// `dishonest` is set when the User-Agent does not back the matched signature.
#[derive(Debug, Clone)]
pub struct HttpRequestMatch {
    /// The browser or application of the signature.
    pub browser: Browser,
    /// How specific the signature is.
    pub rank: MatchRank,
    /// Whether the `User-Agent` contradicts the signature.
    pub dishonest: bool,
}

/// Result of matching an [`HttpResponseObservation`] against a database.
/// `dishonest` is set when the Server header does not back the matched signature.
#[derive(Debug, Clone)]
pub struct HttpResponseMatch {
    /// The server of the signature.
    pub web_server: WebServer,
    /// How specific the signature is.
    pub rank: MatchRank,
    /// Whether the `Server` header contradicts the signature.
    pub dishonest: bool,
}

/// Result of mapping a User-Agent string against the database's UA→OS table.
///
/// `family` is the OS family (e.g. `"Windows"`, `"Linux"`); `flavor` is the
/// optional sub-variant (e.g. `"7 or 8"`).
#[derive(Debug, Clone)]
pub struct UaOsMatch {
    /// The OS.
    pub family: String,
    /// Its version, if the table has it.
    pub flavor: Option<String>,
}

/// Pluggable HTTP signature matcher.
///
/// Implementations must be `Send + Sync` so they can be shared across the
/// worker threads spawned by [`crate::HuginnNetHttp`].
pub trait HttpMatcher: Send + Sync {
    /// Match an HTTP request observation. Returns `None` if no candidate
    /// signature meets the configured quality threshold.
    fn match_http_request(&self, obs: &HttpRequestObservation) -> Option<HttpRequestMatch>;

    /// Match an HTTP response observation.
    fn match_http_response(&self, obs: &HttpResponseObservation) -> Option<HttpResponseMatch>;

    /// Map a User-Agent string against the database UA→OS table.
    fn match_user_agent(&self, ua: &str) -> Option<UaOsMatch>;
}
