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

    /// `matcher_enabled` needs a database.
    #[error("A database is required when the matcher is enabled")]
    NoDatabase,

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
}
