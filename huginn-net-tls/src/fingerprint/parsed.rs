use super::client_hello::ClientHello;
use super::ja4::Ja4;

/// What the parser gives for the bytes of a ClientHello: what it says, with its JA4
///
/// From a file or an interface, the analyzer gives [`super::ObservableTlsClient`].
#[derive(Debug, Clone)]
pub struct ParsedTls {
    /// What the ClientHello says, with what is `malformed`
    pub client_hello: ClientHello,
    /// JA4 with the ciphers and extensions sorted
    pub ja4: Ja4,
    /// JA4 with the ciphers and extensions in the order sent
    pub ja4_original: Ja4,
    /// JA4_s1: official JA4 minus [`super::S1_SESSION_EXTENSIONS`]
    #[cfg(feature = "stable-v1")]
    #[cfg_attr(docsrs, doc(cfg(feature = "stable-v1")))]
    pub ja4_stable_v1: Ja4,
}

impl From<ClientHello> for ParsedTls {
    fn from(client_hello: ClientHello) -> Self {
        Self {
            ja4: client_hello.generate_ja4(),
            ja4_original: client_hello.generate_ja4_original(),
            #[cfg(feature = "stable-v1")]
            ja4_stable_v1: client_hello.generate_ja4_stable_v1(),
            client_hello,
        }
    }
}
