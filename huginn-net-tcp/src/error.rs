use thiserror::Error;

/// Why a packet gives no result.
#[derive(Error, Debug)]
pub enum HuginnNetTcpError {
    /// The packet cannot be read.
    #[error("Parse error: {0}")]
    Parse(String),

    /// The IP packet does not carry TCP.
    #[error("Unsupported protocol: {0}")]
    UnsupportedProtocol(String),

    /// Invalid combination of TCP flags.
    #[error("Invalid TCP flags: {0}")]
    InvalidTcpFlags(u8),

    /// The analyzer, or its parallel mode, cannot be built like this.
    #[error("Invalid configuration: {0}")]
    InvalidConfig(#[from] crate::shared::pool::InvalidConfig),

    /// The interface or the capture file cannot be read, or a worker thread could not be started.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}
