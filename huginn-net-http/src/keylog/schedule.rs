//! From a secret of the key log to the keys of the records that the client sends.

use super::error::DecryptError;
use super::record::CipherSuite;
use super::store::{ClientRandom, Secret};
use hkdf::Hkdf;
use hmac::{Hmac, KeyInit, Mac};
use sha2::{Sha256, Sha384};
use zeroize::{Zeroize, Zeroizing};

/// Hash function of a cipher suite.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Hash {
    /// SHA-256.
    Sha256,
    /// SHA-384.
    Sha384,
}

impl Hash {
    /// Bytes of its output, which are also the ones of a traffic secret.
    const fn size(self) -> usize {
        match self {
            Self::Sha256 => 32,
            Self::Sha384 => 48,
        }
    }
}

/// The key and the IV of the records of one direction.
pub struct TrafficKeys {
    /// The key.
    pub key: Secret,
    /// The IV, or its fixed part in AES-GCM of TLS 1.2.
    pub iv: Secret,
}

/// `HKDF-Expand-Label(secret, label, "", size)` (RFC 9846, 7.1).
fn expand_label(hash: Hash, secret: &[u8], label: &[u8], size: u8) -> Result<Secret, DecryptError> {
    const PREFIX: &[u8] = b"tls13 ";
    if secret.len() != hash.size() {
        return Err(DecryptError::WrongSecret);
    }
    // The labels are ours, and short.
    let label_size = PREFIX.len().saturating_add(label.len()) as u8;
    let info: [&[u8]; 4] = [&[0, size, label_size], PREFIX, label, &[0]];
    let mut output = Zeroizing::new(vec![0; usize::from(size)]);
    let is_expanded = match hash {
        Hash::Sha256 => Hkdf::<Sha256>::from_prk(secret)
            .is_ok_and(|hkdf| hkdf.expand_multi_info(&info, &mut output).is_ok()),
        Hash::Sha384 => Hkdf::<Sha384>::from_prk(secret)
            .is_ok_and(|hkdf| hkdf.expand_multi_info(&info, &mut output).is_ok()),
    };
    if is_expanded {
        Ok(output)
    } else {
        Err(DecryptError::WrongSecret)
    }
}

/// The keys of a traffic secret of TLS 1.3 (RFC 9846, 7.3).
///
/// # Errors
/// If the secret does not have the size of the hash of `suite`.
pub fn tls13_keys(suite: CipherSuite, secret: &[u8]) -> Result<TrafficKeys, DecryptError> {
    Ok(TrafficKeys {
        key: expand_label(suite.hash, secret, b"key", suite.key_size())?,
        iv: expand_label(suite.hash, secret, b"iv", suite.iv_size())?,
    })
}

/// The traffic secret after a KeyUpdate (RFC 9846, 7.2).
///
/// # Errors
/// As [`tls13_keys`].
pub fn next_secret(suite: CipherSuite, secret: &[u8]) -> Result<Secret, DecryptError> {
    expand_label(suite.hash, secret, b"traffic upd", suite.hash.size() as u8)
}

/// The keys of the client in TLS 1.2, from the master secret.
///
/// The suites with AEAD have no MAC keys, so the block is the key of the client, the one of the server, and
/// the IV of each one (RFC 5246, 6.3).
///
/// # Errors
/// Never with the suites that are read.
pub fn tls12_keys(
    suite: CipherSuite,
    master: &[u8],
    client_random: &ClientRandom,
    server_random: &[u8; 32],
) -> Result<TrafficKeys, DecryptError> {
    let seed = [b"key expansion".as_slice(), server_random, client_random].concat();
    let (key, iv) = (usize::from(suite.key_size()), usize::from(suite.iv_size()));
    let size = key.saturating_add(iv).saturating_mul(2);
    let block = prf(suite.hash, master, &seed, size)?;

    let (Some((keys, ivs)), true) =
        (block.split_at_checked(key.saturating_mul(2)), block.len() == size)
    else {
        return Err(DecryptError::WrongSecret);
    };
    let (Some(key), Some(iv)) = (keys.get(..key), ivs.get(..iv)) else {
        return Err(DecryptError::WrongSecret);
    };
    Ok(TrafficKeys { key: Zeroizing::new(key.to_vec()), iv: Zeroizing::new(iv.to_vec()) })
}

/// `P_hash(secret, seed)`, where the seed starts with the label: the PRF of TLS 1.2 (RFC 5246, 5).
///
/// # Errors
/// Never: HMAC takes a secret of any size.
pub fn prf(hash: Hash, secret: &[u8], seed: &[u8], size: usize) -> Result<Secret, DecryptError> {
    match hash {
        Hash::Sha256 => p_hash::<Hmac<Sha256>>(secret, seed, size),
        Hash::Sha384 => p_hash::<Hmac<Sha384>>(secret, seed, size),
    }
}

fn p_hash<M: Mac + KeyInit + Clone>(
    secret: &[u8],
    seed: &[u8],
    size: usize,
) -> Result<Secret, DecryptError> {
    let keyed = <M as KeyInit>::new_from_slice(secret).map_err(|_| DecryptError::WrongSecret)?;
    let hmac = |parts: [&[u8]; 2]| {
        let mut mac = keyed.clone();
        for part in parts {
            mac.update(part);
        }
        let mut output = mac.finalize().into_bytes();
        let copy = Zeroizing::new(output.to_vec());
        output.as_mut_slice().zeroize();
        copy
    };
    let mut output = Zeroizing::new(Vec::with_capacity(size));
    let mut a = hmac([seed, &[]]);
    while output.len() < size {
        let block = hmac([&a, seed]);
        let missing = size.saturating_sub(output.len());
        output.extend(block.iter().take(missing));
        a = hmac([&a, &[]]);
    }
    Ok(output)
}
