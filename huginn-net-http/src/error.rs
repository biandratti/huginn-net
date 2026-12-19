use thiserror::Error;

#[derive(Error, Debug)]
pub enum HuginnNetHttpError {
    /// Packet parsing failed.
    #[error("Parse error: {0}")]
    Parse(String),

    /// Unsupported protocol.
    #[error("Unsupported protocol: {0}")]
    UnsupportedProtocol(String),

    /// No HTTP/2 SETTINGS frame in the captured frames.
    #[error("No SETTINGS frame found in captured frames")]
    NoSettingsFrame,

    /// The first HTTP/2 request did not arrive within the bytes an extractor keeps.
    #[error("No complete request HEADERS in the first {0} bytes")]
    NoRequestHeaders(usize),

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
