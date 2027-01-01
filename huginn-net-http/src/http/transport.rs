use core::fmt;

/// How the data of a request was read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "json", derive(serde::Serialize))]
#[non_exhaustive]
pub enum Transport {
    /// As it was sent, without TLS.
    Cleartext,
    /// Decrypted with the secrets of a key log. See the feature `keylog`.
    Tls {
        /// The version that the server chose.
        version: TlsVersion,
        /// The cipher suite that the server chose, such as `0x1301` (IANA, TLS Cipher Suites).
        cipher_suite: u16,
    },
}

/// A version of TLS that can be decrypted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "json", derive(serde::Serialize))]
pub enum TlsVersion {
    /// TLS 1.2.
    Tls12,
    /// TLS 1.3.
    Tls13,
}

impl fmt::Display for TlsVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Tls12 => "TLS 1.2",
            Self::Tls13 => "TLS 1.3",
        })
    }
}

impl fmt::Display for Transport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Cleartext => f.write_str("cleartext"),
            Self::Tls { version, cipher_suite } => write!(f, "{version} ({cipher_suite:#06x})"),
        }
    }
}
