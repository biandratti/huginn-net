use super::extensions::{TLS_EXT_ALPN, TLS_EXT_SERVER_NAME};
use super::grease::filter_grease_values;
#[cfg(feature = "stable-v1")]
use super::grease::filter_s1_extensions;
use super::ja4::{Ja4Mode, Ja4Payload};
use super::version::TlsVersion;
use sha2::{Digest, Sha256};
#[cfg(feature = "stable-v1")]
use std::borrow::Cow;
use std::fmt::Write as _;

/// TLS ClientHello Signature
#[derive(Debug, Clone, PartialEq)]
pub struct Signature {
    /// TLS version (used in JA4_a)
    pub version: TlsVersion,
    /// Cipher suites (used in JA4_b)
    pub cipher_suites: Vec<u16>,
    /// Extensions, without GREASE, also the ones whose content is broken (used in JA4_c)
    pub extensions: Vec<u16>,
    /// Elliptic curves (parsed for completeness, not used in JA4). Empty if their extension is broken
    pub elliptic_curves: Vec<u16>,
    /// Elliptic curve point formats (parsed for completeness, not used in JA4). Empty if their
    /// extension is broken
    pub elliptic_curve_point_formats: Vec<u8>,
    /// Signature algorithms (used in JA4_c)
    pub signature_algorithms: Vec<u16>,
    /// Server Name Indication. A name that is not UTF-8 has its other bytes escaped, as `\xff`.
    /// `None` if there is no name that can be read: JA4_a only looks at whether the extension is there
    pub sni: Option<String>,
    /// First value of Application-Layer Protocol Negotiation, as sent (used in JA4_a)
    pub alpn: Option<Vec<u8>>,
}

/// The two characters of JA4 for the first ALPN value.
///
/// The first and the last one, if both are ASCII letters or digits. If not, the first and the last
/// character of the value in hexadecimal. `00` if the value is empty.
pub fn first_last_alpn(alpn: &[u8]) -> (char, char) {
    const HEX: [u8; 16] = *b"0123456789abcdef";
    let (Some(&first), Some(&last)) = (alpn.first(), alpn.last()) else {
        return ('0', '0');
    };
    if first.is_ascii_alphanumeric() && last.is_ascii_alphanumeric() {
        return (char::from(first), char::from(last));
    }
    (
        char::from(HEX[usize::from(first >> 4)]),
        char::from(HEX[usize::from(last & 0x0f)]),
    )
}

/// Generate 12-character hash (first 12 chars of SHA256).
///
/// An empty input hashes to `000000000000` rather than the SHA-256 of the empty
/// string, so an absent field is visibly empty instead of a constant digest.
pub fn hash12(input: &str) -> String {
    if input.is_empty() {
        return "000000000000".to_owned();
    }
    Sha256::digest(input.as_bytes())[..6]
        .iter()
        .fold(String::with_capacity(12), |mut acc, b| {
            let _ = write!(acc, "{b:02x}");
            acc
        })
}

impl Signature {
    /// Generate JA4 fingerprint according to official FoxIO specification
    #[inline]
    pub fn generate_ja4(&self) -> Ja4Payload {
        self.compute_ja4(Ja4Mode::Sorted)
    }

    /// Generate JA4 fingerprint with original order
    #[inline]
    pub fn generate_ja4_original(&self) -> Ja4Payload {
        self.compute_ja4(Ja4Mode::Unsorted)
    }

    /// huginn `JA4_s1` (sorted): [`Self::generate_ja4`] minus [`super::S1_SESSION_EXTENSIONS`].
    /// Fresh, resumed and 0-RTT Hellos collapse to one value.
    #[cfg(feature = "stable-v1")]
    #[cfg_attr(docsrs, doc(cfg(feature = "stable-v1")))]
    #[inline]
    pub fn generate_ja4_stable_v1(&self) -> Ja4Payload {
        self.compute_ja4(Ja4Mode::StableV1)
    }

    /// `JA4_s1` plus extra denylist IDs (additive on [`super::S1_SESSION_EXTENSIONS`]).
    /// Empty `excluded` is [`Self::generate_ja4_stable_v1`]. Non-empty values are not
    /// comparable across deployments.
    #[cfg(feature = "stable-v1")]
    #[cfg_attr(docsrs, doc(cfg(feature = "stable-v1")))]
    #[inline]
    pub fn generate_ja4_stable_v1_excluding(&self, excluded: &[u16]) -> Ja4Payload {
        if excluded.is_empty() {
            return self.generate_ja4_stable_v1();
        }
        let mut custom = self.clone();
        custom.extensions.retain(|id| !excluded.contains(id));
        custom.generate_ja4_stable_v1()
    }

    /// Core JA4 computation
    fn compute_ja4(&self, mode: Ja4Mode) -> Ja4Payload {
        let original_order = mode.is_original_order();

        #[cfg(feature = "stable-v1")]
        let extensions_after_exclude: Cow<'_, [u16]> = if mode.is_stable_v1() {
            filter_s1_extensions(&self.extensions)
        } else {
            Cow::Borrowed(&self.extensions)
        };
        #[cfg(not(feature = "stable-v1"))]
        let extensions_after_exclude: std::borrow::Cow<'_, [u16]> =
            std::borrow::Cow::Borrowed(&self.extensions);

        let filtered_ciphers = filter_grease_values(&self.cipher_suites);
        let filtered_extensions = filter_grease_values(&extensions_after_exclude);
        let filtered_sig_algs = filter_grease_values(&self.signature_algorithms);

        let protocol = "t";
        let tls_version_str = format!("{}", self.version);

        let sni_indicator = if self.extensions.contains(&TLS_EXT_SERVER_NAME) {
            "d"
        } else {
            "i"
        };
        let cipher_count = format!("{:02}", filtered_ciphers.len().min(99));
        let extension_count = format!("{:02}", filtered_extensions.len().min(99));

        let (alpn_first, alpn_last) = match &self.alpn {
            Some(alpn) => first_last_alpn(alpn),
            // What JA4 prints without ALPN.
            None => ('0', '0'),
        };

        let ja4_a = format!(
            "{protocol}{tls_version_str}{sni_indicator}{cipher_count}{extension_count}{alpn_first}{alpn_last}"
        );

        let mut ciphers_for_b = filtered_ciphers;
        if !original_order {
            ciphers_for_b.sort_unstable();
        }
        let mut ja4_b_raw = String::with_capacity(ciphers_for_b.len().saturating_mul(5));
        for (i, &c) in ciphers_for_b.iter().enumerate() {
            if i > 0 {
                ja4_b_raw.push(',');
            }
            let _ = write!(ja4_b_raw, "{c:04x}");
        }

        let mut extensions_for_c = filtered_extensions;
        if !original_order {
            extensions_for_c.retain(|&ext| ext != TLS_EXT_SERVER_NAME && ext != TLS_EXT_ALPN);
            extensions_for_c.sort_unstable();
        }

        let mut extensions_str = String::with_capacity(extensions_for_c.len().saturating_mul(5));
        for (i, &e) in extensions_for_c.iter().enumerate() {
            if i > 0 {
                extensions_str.push(',');
            }
            let _ = write!(extensions_str, "{e:04x}");
        }

        let mut sig_algs_str = String::with_capacity(filtered_sig_algs.len().saturating_mul(5));
        for (i, &s) in filtered_sig_algs.iter().enumerate() {
            if i > 0 {
                sig_algs_str.push(',');
            }
            let _ = write!(sig_algs_str, "{s:04x}");
        }

        let ja4_c_raw = if sig_algs_str.is_empty() {
            extensions_str
        } else {
            format!("{extensions_str}_{sig_algs_str}")
        };

        let ja4_raw_full = format!("{ja4_a}_{ja4_b_raw}_{ja4_c_raw}");
        let ja4_b_hash = hash12(&ja4_b_raw);
        let ja4_c_hash = hash12(&ja4_c_raw);
        let ja4_hashed = format!("{ja4_a}_{ja4_b_hash}_{ja4_c_hash}");

        let (ja4_fingerprint, ja4_raw_fingerprint) =
            mode.into_fingerprints(ja4_hashed, ja4_raw_full);
        Ja4Payload {
            ja4_a,
            ja4_b: ja4_b_raw,
            ja4_c: ja4_c_raw,
            full: ja4_fingerprint,
            raw: ja4_raw_fingerprint,
        }
    }
}
