use thiserror::Error;

#[derive(Error, Debug)]
pub enum HuginnNetTlsError {
    /// An error occurred while parsing TLS data.
    #[error("Parse error: {0}")]
    Parse(String),

    /// An unsupported protocol was encountered.
    #[error("Unsupported protocol: {0}")]
    UnsupportedProtocol(String),

    /// The TLS record is valid but does not contain a ClientHello message.
    #[error("TLS record is not a ClientHello")]
    NotClientHello,

    /// The ClientHello has not ended: call again with more data.
    #[error("The ClientHello has not ended")]
    IncompleteClientHello,

    /// An unknown error occurred.
    #[error("Unknown error")]
    Unknown,

    /// The parallel configuration is invalid.
    #[error("Invalid parallel configuration: {0}")]
    InvalidConfig(#[from] crate::shared::pool::InvalidConfig),

    /// A worker thread could not be started.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}
