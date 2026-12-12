use thiserror::Error;

#[derive(Error, Debug)]
pub enum HuginnNetHttpError {
    /// An error occurred while parsing packet data.
    #[error("Parse error: {0}")]
    Parse(String),

    /// An unsupported protocol was encountered.
    #[error("Unsupported protocol: {0}")]
    UnsupportedProtocol(String),

    /// No HTTP/2 SETTINGS frame was found in the captured frames.
    #[error("No SETTINGS frame found in captured frames")]
    NoSettingsFrame,

    /// An HTTP/2 HEADERS frame has malformed pseudo-headers.
    #[error("Malformed pseudo-headers in HEADERS frame: {0}")]
    MalformedPseudoHeaders(String),

    /// The parallel configuration is invalid.
    #[error("Invalid parallel configuration: {0}")]
    InvalidConfig(#[from] crate::shared::pool::InvalidConfig),

    /// A worker thread could not be started.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}
