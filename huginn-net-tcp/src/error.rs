use thiserror::Error;

#[derive(Error, Debug)]
pub enum HuginnNetTcpError {
    /// Packet parsing failed.
    #[error("Parse error: {0}")]
    Parse(String),

    /// Unsupported protocol.
    #[error("Unsupported protocol: {0}")]
    UnsupportedProtocol(String),

    /// Invalid combination of TCP flags.
    #[error("Invalid TCP flags: {0}")]
    InvalidTcpFlags(u8),

    /// Unexpected packet.
    #[error("Invalid package: {0}")]
    UnexpectedPackage(String),

    /// Invalid parallel configuration.
    #[error("Invalid parallel configuration: {0}")]
    InvalidConfig(#[from] crate::shared::pool::InvalidConfig),

    /// A worker thread could not be started.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}
