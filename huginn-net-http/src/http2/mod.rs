/// The Akamai fingerprint, as the bytes of a client arrive.
#[cfg(feature = "akamai")]
pub mod fingerprint;
/// Frames and header blocks.
pub mod frames;
/// The parser.
pub mod parser;
/// From the parsed message to what is observed.
pub mod process;
#[cfg(any(feature = "p0f-request", feature = "akamai"))]
pub(crate) mod requests;

#[cfg(feature = "akamai")]
pub use fingerprint::Http2FingerprintExtractor;
pub use frames::{HTTP2_CONNECTION_PREFACE, Http2Frame, Http2FrameType};
pub use parser::{
    Http2Config, Http2ParseError, Http2Parser, Http2Request, Http2Response, Http2Settings,
    is_http2_traffic,
};
pub use process::{Http2Processor, parse_http2_request};
