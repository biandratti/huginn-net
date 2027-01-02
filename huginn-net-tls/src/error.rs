use crate::shared::pool::RunError;
use thiserror::Error;

/// Why a packet or some TLS data gives no result.
#[derive(Error, Debug)]
pub enum HuginnNetTlsError {
    /// The packet, or its TLS data, cannot be read.
    #[error("Parse error: {0}")]
    Parse(String),

    /// The IP packet does not carry TCP.
    #[error("Unsupported protocol: {0}")]
    UnsupportedProtocol(String),

    /// The data is not a ClientHello: more of it will not help.
    #[error("Not a ClientHello")]
    NotClientHello,

    /// The analyzer, or its parallel mode, cannot be built like this.
    #[error("Invalid configuration: {0}")]
    InvalidConfig(#[from] crate::shared::pool::InvalidConfig),

    /// The interface or the capture file cannot be read, or a worker thread could not be started.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// This number of worker threads panicked in parallel mode: a bug here or in the matcher, not in the
    /// traffic. The packets that they had left were not processed.
    #[error("{0} worker(s) panicked")]
    WorkerPanic(usize),
}

impl From<RunError> for HuginnNetTlsError {
    fn from(error: RunError) -> Self {
        match error {
            RunError::Io(error) => Self::Io(error),
            RunError::WorkerPanic(workers) => Self::WorkerPanic(workers),
        }
    }
}
