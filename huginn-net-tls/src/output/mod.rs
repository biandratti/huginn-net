use crate::fingerprint::ObservableTlsClient;
use crate::fingerprint::extensions::TLS_EXT_SERVER_NAME;
#[cfg(feature = "json")]
use crate::process::tls::readable;
use crate::shared::parse::Malformed;
use std::fmt;
use std::fmt::Formatter;

/// One side of a connection.
#[derive(Debug, Clone, PartialEq)]
#[cfg_attr(feature = "json", derive(serde::Serialize))]
pub struct IpPort {
    /// Its address.
    pub ip: std::net::IpAddr,
    /// Its TCP port.
    pub port: u16,
}

impl IpPort {
    /// The side with this address and port.
    pub fn new(ip: std::net::IpAddr, port: u16) -> Self {
        Self { ip, port }
    }
}

/// Holds information derived from analyzing TLS ClientHello packets.
///
/// This structure contains details about the TLS client based on its ClientHello packet,
/// including the JA4 and extracted TLS parameters.
#[derive(Debug)]
#[cfg_attr(feature = "json", derive(serde::Serialize))]
pub struct TlsClientOutput {
    /// The source IP address and port of the client sending the ClientHello.
    pub source: IpPort,
    /// The destination IP address and port of the server receiving the ClientHello.
    pub destination: IpPort,
    /// What is observed of the ClientHello, with its JA4.
    #[cfg_attr(feature = "json", serde(serialize_with = "serialize_tls_client"))]
    pub sig: ObservableTlsClient,
}

/// An extension of `ClientHello::malformed`, by its type: the JSON has no list of extensions.
#[cfg(feature = "json")]
#[derive(serde::Serialize)]
struct MalformedExtension<'a> {
    extension: Option<&'a u16>,
    content: &'a [u8],
}

#[cfg(feature = "json")]
fn serialize_tls_client<S: serde::Serializer>(
    val: &ObservableTlsClient,
    s: S,
) -> Result<S::Ok, S::Error> {
    use serde::ser::SerializeMap;
    let client_hello = &val.client_hello;
    let mut map = s.serialize_map(None)?;
    map.serialize_entry("sni", &client_hello.sni)?;
    map.serialize_entry("version", &client_hello.version.to_string())?;
    map.serialize_entry("alpn", &client_hello.alpn.as_deref().map(readable))?;
    map.serialize_entry("ja4", val.ja4.full.value())?;
    map.serialize_entry("ja4_r", val.ja4.raw.value())?;
    map.serialize_entry("ja4_o", val.ja4_original.full.value())?;
    map.serialize_entry("ja4_ro", val.ja4_original.raw.value())?;
    #[cfg(feature = "stable-v1")]
    map.serialize_entry("ja4_s1", val.ja4_stable_v1.full.value())?;
    #[cfg(feature = "stable-v1")]
    map.serialize_entry("ja4_rs1", val.ja4_stable_v1.raw.value())?;
    let malformed: Vec<_> = client_hello
        .malformed
        .iter()
        .map(|malformed| MalformedExtension {
            extension: client_hello.extensions.get(malformed.position),
            content: &malformed.content,
        })
        .collect();
    map.serialize_entry("malformed", &malformed)?;
    map.end()
}

impl fmt::Display for TlsClientOutput {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let is_sni = |malformed: &Malformed| {
            self.sig.client_hello.extensions.get(malformed.position) == Some(&TLS_EXT_SERVER_NAME)
        };
        write!(
            f,
            "[TLS Client] {}:{} → {}:{}\n\
              SNI:     {}\n\
              Version: TLS {}\n\
              JA4:     {}\n\
              JA4_r:   {}\n\
              JA4_o:   {}\n\
              JA4_ro:  {}\n",
            self.source.ip,
            self.source.port,
            self.destination.ip,
            self.destination.port,
            match &self.sig.client_hello.sni {
                Some(name) => name,
                None if self.sig.client_hello.malformed.iter().any(is_sni) => "unreadable",
                None => "none",
            },
            self.sig.client_hello.version,
            self.sig.ja4.full.value(),
            self.sig.ja4.raw.value(),
            self.sig.ja4_original.full.value(),
            self.sig.ja4_original.raw.value(),
        )?;
        #[cfg(feature = "stable-v1")]
        write!(
            f,
            "JA4_s1:  {}\n\
              JA4_rs1: {}\n",
            self.sig.ja4_stable_v1.full.value(),
            self.sig.ja4_stable_v1.raw.value(),
        )?;
        Ok(())
    }
}
