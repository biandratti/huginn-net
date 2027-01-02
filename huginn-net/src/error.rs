use huginn_net_tcp::shared::pool::RunError;
use thiserror::Error;

/// Why an analysis failed. What failed in one protocol is in
/// [`ProtocolErrors`](crate::process::ProtocolErrors).
#[derive(Error, Debug)]
pub enum HuginnNetError {
    /// The packet cannot be read.
    #[error("Parse error: {0}")]
    Parse(String),

    /// The IP packet does not carry TCP.
    #[error("Unsupported protocol: {0}")]
    UnsupportedProtocol(String),

    /// No protocol is enabled: there would never be a result.
    #[error("At least one protocol must be enabled")]
    NoProtocol,

    /// The database cannot be loaded.
    #[cfg(feature = "db")]
    #[cfg_attr(docsrs, doc(cfg(feature = "db")))]
    #[error("Database error: {0}")]
    Database(#[from] huginn_net_db::error::DatabaseError),

    /// The analyzer cannot be built like this.
    #[error("Invalid configuration: {0}")]
    InvalidConfig(#[from] huginn_net_tcp::InvalidConfig),

    /// The interface or the capture file cannot be read.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// This number of worker threads panicked in parallel mode: a bug here, not in the traffic. The
    /// packets that they had left were not processed.
    #[error("{0} worker(s) panicked")]
    WorkerPanic(usize),
}

impl From<RunError> for HuginnNetError {
    fn from(error: RunError) -> Self {
        match error {
            RunError::Io(error) => Self::Io(error),
            RunError::WorkerPanic(workers) => Self::WorkerPanic(workers),
        }
    }
}
