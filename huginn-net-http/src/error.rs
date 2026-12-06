use thiserror::Error;

#[derive(Error, Debug)]
pub enum HuginnNetHttpError {
    #[error("Parse error: {0}")]
    Parse(String),

    #[error("Unsupported protocol: {0}")]
    UnsupportedProtocol(String),

    #[error("No SETTINGS frame found in captured frames")]
    NoSettingsFrame,

    #[error("Malformed pseudo-headers in HEADERS frame: {0}")]
    MalformedPseudoHeaders(String),

    #[error("Invalid parallel configuration: {0}")]
    InvalidConfig(#[from] crate::shared::pool::InvalidConfig),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}
