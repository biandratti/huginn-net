/// What requests and responses share.
pub mod common;
/// Requests.
#[cfg(any(feature = "p0f-request", feature = "akamai"))]
pub mod request;
/// Responses.
#[cfg(feature = "p0f-response")]
pub mod response;

// Only the request / response outputs stringify a field this way.
#[cfg(all(
    feature = "json",
    any(feature = "p0f-request", feature = "p0f-response")
))]
pub(crate) fn serialize_display<T: std::fmt::Display, S: serde::Serializer>(
    val: &T,
    s: S,
) -> Result<S::Ok, S::Error> {
    s.serialize_str(&val.to_string())
}

pub use common::*;
#[cfg(any(feature = "p0f-request", feature = "akamai"))]
pub use request::*;
#[cfg(feature = "p0f-response")]
pub use response::*;

/// Result of analyzing HTTP packets, mirrors the database-agnostic shape of
/// `HuginnNetHttp::analyze_*`.
///
/// Field availability depends on the enabled HTTP features:
/// - [`Self::http_requests`] requires the `p0f-request` or the `akamai` feature.
/// - [`Self::http_response`] requires the `p0f-response` feature.
///
/// Use [`Self::empty`] to construct a fallback value that is valid under any
/// feature combination.
#[derive(Debug)]
#[cfg_attr(feature = "json", derive(serde::Serialize))]
pub struct HttpAnalysisResult {
    /// The requests that end in the packet: at most one, unless
    /// [every request is read](crate::HuginnNetHttp::with_all_requests).
    #[cfg(any(feature = "p0f-request", feature = "akamai"))]
    pub http_requests: Vec<HttpRequestOutput>,
    /// Information derived from HTTP response packets.
    #[cfg(feature = "p0f-response")]
    pub http_response: Option<HttpResponseOutput>,
}

impl HttpAnalysisResult {
    /// A result with nothing.
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            #[cfg(any(feature = "p0f-request", feature = "akamai"))]
            http_requests: Vec::new(),
            #[cfg(feature = "p0f-response")]
            http_response: None,
        }
    }

    /// Whether it has nothing.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        [
            #[cfg(any(feature = "p0f-request", feature = "akamai"))]
            self.http_requests.is_empty(),
            #[cfg(feature = "p0f-response")]
            self.http_response.is_none(),
        ]
        .into_iter()
        .all(std::convert::identity)
    }
}
