/// What a ClientHello says: [`ClientHello`].
pub mod client_hello;
/// The numbers of some TLS extensions.
pub mod extensions;
/// The GREASE values (RFC 8701), which are not in a fingerprint.
pub mod grease;
/// The JA4: [`Ja4`].
pub mod ja4;
/// What the analyzer observes: [`ObservableTlsClient`].
pub mod observable;
/// What the parser gives: [`ParsedTls`].
pub mod parsed;
/// The TLS version: [`TlsVersion`].
pub mod version;

pub use client_hello::{ClientHello, hash12};
#[cfg(feature = "stable-v1")]
pub use extensions::S1_SESSION_EXTENSIONS;
pub use extensions::{
    TLS_EXT_ALPN, TLS_EXT_COOKIE, TLS_EXT_EARLY_DATA, TLS_EXT_PADDING, TLS_EXT_PRE_SHARED_KEY,
    TLS_EXT_PSK_KEY_EXCHANGE_MODES, TLS_EXT_SERVER_NAME, TLS_EXT_SESSION_TICKET,
};
pub use grease::TLS_GREASE_VALUES;
pub use ja4::{Ja4, Ja4Fingerprint, Ja4RawFingerprint};
pub use observable::{ObservableTlsClient, ObservableTlsPackage};
pub use parsed::ParsedTls;
pub use version::TlsVersion;
