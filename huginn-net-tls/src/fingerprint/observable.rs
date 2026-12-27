use super::ja4::Ja4Payload;
use super::version::TlsVersion;

/// Observable TLS Client signals
#[derive(Debug, Clone)]
pub struct ObservableTlsClient {
    /// TLS version from ClientHello
    pub version: TlsVersion,
    /// Server Name Indication (SNI) if present. `Err` has the content of its extension if it cannot be
    /// read
    pub sni: Result<Option<String>, Vec<u8>>,
    /// Application-Layer Protocol Negotiation (ALPN) if present
    pub alpn: Option<String>,
    /// Cipher suites from ClientHello
    pub cipher_suites: Vec<u16>,
    /// Extensions from ClientHello
    pub extensions: Vec<u16>,
    /// Signature algorithms from extensions
    pub signature_algorithms: Vec<u16>,
    /// Elliptic curves from extensions, empty if not sent. `Err` has the content of their extension if
    /// it cannot be read
    pub elliptic_curves: Result<Vec<u16>, Vec<u8>>,
    /// Generated JA4 fingerprint from ClientHello
    pub ja4: Ja4Payload,
    /// Generated JA4 fingerprint from original ClientHello
    pub ja4_original: Ja4Payload,
    /// JA4_s1: official JA4 minus [`super::S1_SESSION_EXTENSIONS`]
    #[cfg(feature = "stable-v1")]
    #[cfg_attr(docsrs, doc(cfg(feature = "stable-v1")))]
    pub ja4_stable_v1: Ja4Payload,
}

/// Result of TLS packet processing
#[derive(Debug)]
pub struct ObservableTlsPackage {
    pub tls_client: Option<ObservableTlsClient>,
}
