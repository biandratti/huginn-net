use thiserror::Error;

#[derive(Error, Debug)]
pub enum HuginnNetTcpError {
    /// An error occurred while parsing packet data.
    #[error("Parse error: {0}")]
    Parse(String),

    /// An unsupported protocol was encountered.
    #[error("Unsupported protocol: {0}")]
    UnsupportedProtocol(String),

    /// The TCP flags are an invalid combination.
    #[error("Invalid TCP flags: {0}")]
    InvalidTcpFlags(u8),

    /// The packet is not what the processing step expected.
    #[error("Invalid package: {0}")]
    UnexpectedPackage(String),

    /// The parallel configuration is invalid.
    #[error("Invalid parallel configuration: {0}")]
    InvalidConfig(#[from] crate::shared::pool::InvalidConfig),

    /// A worker thread could not be started.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}
