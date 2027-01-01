use thiserror::Error;

/// Why a connection of the key log cannot be decrypted. It never has secrets, nor decrypted data.
#[derive(Error, Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum DecryptError {
    /// Only TLS 1.2 and 1.3 are read.
    #[error("TLS version {0:#06x} is not supported")]
    UnsupportedVersion(u16),
    /// Only AES-GCM and ChaCha20-Poly1305 are read.
    #[error("Cipher suite {0:#06x} is not supported")]
    UnsupportedCipherSuite(u16),
    /// A second handshake in a TLS 1.2 connection (RFC 5246, 7.4.1.1).
    #[error("TLS renegotiation is not supported")]
    Renegotiation,
    /// A record does not open with the secret of the key log: it is of another connection, or the
    /// record is broken.
    #[error("The secret of the key log does not open the record")]
    WrongSecret,
    /// The data is not valid TLS.
    #[error("Malformed TLS data")]
    Malformed,
    /// A handshake message, or the early data, is larger than what is held.
    #[error("TLS data too large")]
    TooLarge,
    /// Part of the connection was not captured.
    #[error("Part of the TLS connection is missing")]
    Missing,
}
