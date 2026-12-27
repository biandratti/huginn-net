use thiserror::Error;

/// Why a packet or some HTTP data gives no result.
#[derive(Error, Debug)]
pub enum HuginnNetHttpError {
    /// Packet parsing failed.
    #[error("Parse error: {0}")]
    Parse(String),

    /// Unsupported protocol.
    #[error("Unsupported protocol: {0}")]
    UnsupportedProtocol(String),

    /// The data is not HTTP: more of it will not help.
    #[error("Not HTTP")]
    NotHttp,

    /// No HTTP/2 SETTINGS frame before the first request.
    #[error("No SETTINGS frame found in captured frames")]
    NoSettingsFrame,

    /// No complete first request (HEADERS and its CONTINUATION frames) in the captured HTTP/2
    /// frames, so far: the Akamai fingerprint needs its pseudo-header order.
    #[error("No complete request HEADERS found in captured frames")]
    NoRequestHeaders,

    /// An HTTP/2 SETTINGS, WINDOW_UPDATE or PRIORITY frame whose payload has a size the frame
    /// type does not allow (RFC 9113 sections 6.3, 6.5 and 6.9), or a frame too large to be read.
    #[error("Malformed HTTP/2 frame: {0}")]
    MalformedFrame(String),

    /// Malformed pseudo-headers in an HTTP/2 HEADERS frame.
    #[error("Malformed pseudo-headers in HEADERS frame: {0}")]
    MalformedPseudoHeaders(String),

    /// Invalid parallel configuration.
    #[error("Invalid parallel configuration: {0}")]
    InvalidConfig(#[from] crate::shared::pool::InvalidConfig),

    /// A worker thread could not be started.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}
