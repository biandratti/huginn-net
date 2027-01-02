use crate::shared::pool::RunError;
use thiserror::Error;

/// Why a packet or some HTTP data gives no result.
#[derive(Error, Debug)]
pub enum HuginnNetHttpError {
    /// The packet, or its HTTP data, cannot be read.
    #[error("Parse error: {0}")]
    Parse(String),

    /// The IP packet does not carry TCP.
    #[error("Unsupported protocol: {0}")]
    UnsupportedProtocol(String),

    /// The data is not HTTP: more of it will not help.
    #[error("Not HTTP")]
    NotHttp,

    /// No HTTP/2 SETTINGS frame before the first request.
    #[error("No SETTINGS frame found in captured frames")]
    NoSettingsFrame,

    /// No complete first request (HEADERS and its CONTINUATION frames) in all the bytes that
    /// `AkamaiReader` reads: the Akamai fingerprint needs its pseudo-header order.
    #[error("No complete request HEADERS found in captured frames")]
    NoRequestHeaders,

    /// An HTTP/2 SETTINGS, WINDOW_UPDATE or PRIORITY frame whose payload has a size the frame
    /// type does not allow (RFC 9113 sections 6.3, 6.5 and 6.9), or a frame too large to be read.
    #[error("Malformed HTTP/2 frame: {0}")]
    MalformedFrame(String),

    /// Malformed pseudo-headers in an HTTP/2 HEADERS frame.
    #[error("Malformed pseudo-headers in HEADERS frame: {0}")]
    MalformedPseudoHeaders(String),

    /// The secrets of the key log are known, but the connection cannot be decrypted.
    #[cfg(feature = "keylog")]
    #[cfg_attr(docsrs, doc(cfg(feature = "keylog")))]
    #[error("TLS: {0}")]
    Decrypt(#[from] crate::keylog::DecryptError),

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

impl From<RunError> for HuginnNetHttpError {
    fn from(error: RunError) -> Self {
        match error {
            RunError::Io(error) => Self::Io(error),
            RunError::WorkerPanic(workers) => Self::WorkerPanic(workers),
        }
    }
}
