use super::client_hello::ClientHello;
use super::ja4::Ja4;

/// What a TLS client sent, with its JA4
#[derive(Debug, Clone)]
pub struct ObservableTlsClient {
    /// What the ClientHello says
    pub client_hello: ClientHello,
    /// Generated JA4 fingerprint from ClientHello
    pub ja4: Ja4,
    /// Generated JA4 fingerprint from original ClientHello
    pub ja4_original: Ja4,
    /// JA4_s1: official JA4 minus [`super::S1_SESSION_EXTENSIONS`]
    #[cfg(feature = "stable-v1")]
    #[cfg_attr(docsrs, doc(cfg(feature = "stable-v1")))]
    pub ja4_stable_v1: Ja4,
}

/// Result of TLS packet processing
#[derive(Debug)]
pub struct ObservableTlsPackage {
    /// The client, if the packet completes its ClientHello
    pub tls_client: Option<ObservableTlsClient>,
}
