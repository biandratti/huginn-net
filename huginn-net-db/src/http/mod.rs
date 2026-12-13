//! HTTP signature and field-comparison helpers for the p0f database.

pub use huginn_net_http::http::{
    Header, HttpParams, REQUEST_COMMON_HEADERS, REQUEST_OPTIONAL_HEADERS,
    REQUEST_SKIP_VALUE_HEADERS, RESPONSE_COMMON_HEADERS, RESPONSE_OPTIONAL_HEADERS,
    RESPONSE_SKIP_VALUE_HEADERS, UNKNOWN_SOFTWARE, Version,
};

mod distances;
mod matching;
mod signature;

pub use distances::{absent_headers_match, expsw_matches, headers_match, http_version_matches};
pub use signature::Signature;
