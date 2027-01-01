//! The records of TLS, and how to open them.

use super::error::DecryptError;
use super::schedule::{Hash, TrafficKeys};
use super::store::Secret;
use crate::http::{TlsVersion, Transport};
use crate::shared::parse::Parsed;
use aes_gcm::aead::{AeadInOut, KeyInit, Nonce};
use aes_gcm::{Aes128Gcm, Aes256Gcm};
use chacha20poly1305::ChaCha20Poly1305;

/// Content types (RFC 9846, 5.1).
pub const CHANGE_CIPHER_SPEC: u8 = 20;
/// See [`CHANGE_CIPHER_SPEC`].
pub const ALERT: u8 = 21;
/// See [`CHANGE_CIPHER_SPEC`].
pub const HANDSHAKE: u8 = 22;
/// See [`CHANGE_CIPHER_SPEC`].
pub const APPLICATION_DATA: u8 = 23;

const fn is_content_type(kind: u8) -> bool {
    matches!(kind, CHANGE_CIPHER_SPEC | ALERT | HANDSHAKE | APPLICATION_DATA)
}

/// The most that an encrypted record can have (RFC 9846, 5.2). TLS 1.2 allows 2^14 + 2048 (RFC 5246,
/// 6.2.3), but the ciphers that are read add 24 bytes at most.
const MAX_PAYLOAD: usize = (1 << 14) + 256;

/// Bytes of the tag of every cipher that is read.
const TAG_SIZE: usize = 16;

/// A record as sent.
#[derive(Debug, Clone, Copy)]
pub struct Record<'a> {
    /// Content type, version and length.
    pub header: &'a [u8; 5],
    /// What follows the header.
    pub payload: &'a [u8],
}

impl<'a> Record<'a> {
    /// The record at the start of `data`, and its size.
    ///
    /// # Errors
    /// If it is not a record: its type, its version or its length cannot be.
    pub fn read(data: &'a [u8]) -> Result<Parsed<(usize, Self)>, DecryptError> {
        // With the first bytes, so that nothing is held of another protocol. The major version is 3 in
        // every one (RFC 9846, 5.1).
        let is_record = match data {
            [] => true,
            [kind] => is_content_type(*kind),
            [kind, major, ..] => is_content_type(*kind) && *major == 3,
        };
        if !is_record {
            return Err(DecryptError::Malformed);
        }
        let Some((header, rest)) = data.split_first_chunk::<5>() else {
            return Ok(Parsed::Incomplete);
        };
        let &[_, _, _, high, low] = header;
        let length = usize::from(u16::from_be_bytes([high, low]));
        if length > MAX_PAYLOAD {
            return Err(DecryptError::Malformed);
        }
        let Some(payload) = rest.get(..length) else {
            return Ok(Parsed::Incomplete);
        };
        let size = header.len().saturating_add(length);
        Ok(Parsed::Complete((size, Self { header, payload })))
    }

    /// Its content type. In TLS 1.3, every encrypted record says [`APPLICATION_DATA`].
    #[must_use]
    pub const fn content_type(&self) -> u8 {
        let &[content_type, ..] = self.header;
        content_type
    }
}

/// The cipher of a suite.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Aead {
    Aes128Gcm,
    Aes256Gcm,
    ChaCha20Poly1305,
}

/// A cipher suite that can be read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CipherSuite {
    /// Its number (IANA, TLS Cipher Suites).
    id: u16,
    version: TlsVersion,
    aead: Aead,
    /// The hash of its key schedule.
    pub hash: Hash,
}

impl CipherSuite {
    /// The suite that a server chose.
    ///
    /// # Errors
    /// If it is not read, or is not of `version`.
    pub fn new(version: TlsVersion, id: u16) -> Result<Self, DecryptError> {
        let (aead, hash) = match (version, id) {
            (TlsVersion::Tls13, 0x1301) => (Aead::Aes128Gcm, Hash::Sha256),
            (TlsVersion::Tls13, 0x1302) => (Aead::Aes256Gcm, Hash::Sha384),
            (TlsVersion::Tls13, 0x1303) => (Aead::ChaCha20Poly1305, Hash::Sha256),
            // RSA, DHE_RSA, ECDHE_ECDSA and ECDHE_RSA (RFC 5288, 3 and RFC 5289, 3.2).
            (TlsVersion::Tls12, 0x009C | 0x009E | 0xC02B | 0xC02F) => {
                (Aead::Aes128Gcm, Hash::Sha256)
            }
            (TlsVersion::Tls12, 0x009D | 0x009F | 0xC02C | 0xC030) => {
                (Aead::Aes256Gcm, Hash::Sha384)
            }
            // ECDHE_RSA, ECDHE_ECDSA and DHE_RSA (RFC 7905, 2).
            (TlsVersion::Tls12, 0xCCA8..=0xCCAA) => (Aead::ChaCha20Poly1305, Hash::Sha256),
            _ => return Err(DecryptError::UnsupportedCipherSuite(id)),
        };
        Ok(Self { id, version, aead, hash })
    }

    /// The version of TLS it is used in.
    #[must_use]
    pub const fn version(self) -> TlsVersion {
        self.version
    }

    /// What a request read with this suite says.
    #[must_use]
    pub const fn transport(self) -> Transport {
        Transport::Tls { version: self.version, cipher_suite: self.id }
    }

    /// Bytes of its key.
    #[must_use]
    pub const fn key_size(self) -> u8 {
        match self.aead {
            Aead::Aes128Gcm => 16,
            Aead::Aes256Gcm | Aead::ChaCha20Poly1305 => 32,
        }
    }

    /// Bytes of the IV that comes from the secret: in AES-GCM of TLS 1.2, only the first 4 (RFC 5288,
    /// 3).
    #[must_use]
    pub const fn iv_size(self) -> u8 {
        match self.nonce() {
            NonceOf::Record => 4,
            NonceOf::Sequence => 12,
        }
    }

    const fn nonce(self) -> NonceOf {
        match (self.version, self.aead) {
            (TlsVersion::Tls12, Aead::Aes128Gcm | Aead::Aes256Gcm) => NonceOf::Record,
            (TlsVersion::Tls13, _) | (TlsVersion::Tls12, Aead::ChaCha20Poly1305) => {
                NonceOf::Sequence
            }
        }
    }
}

/// Where the part of the nonce that changes comes from.
enum NonceOf {
    /// It is sent at the start of each record (RFC 5288, 3).
    Record,
    /// It is the sequence number (RFC 9846, 5.3 and RFC 7905, 2).
    Sequence,
}

/// In the heap: they are large, and moving them would leave copies.
enum Cipher {
    Aes128(Box<Aes128Gcm>),
    Aes256(Box<Aes256Gcm>),
    ChaCha(Box<ChaCha20Poly1305>),
}

/// Opens the records sent with one key, in order.
pub struct Decryptor {
    suite: CipherSuite,
    cipher: Cipher,
    iv: Secret,
    /// Number of the next record.
    sequence: u64,
}

impl Decryptor {
    /// Starts at the first record of `keys`.
    ///
    /// # Errors
    /// If the keys are not of `suite`.
    pub fn new(suite: CipherSuite, keys: TrafficKeys) -> Result<Self, DecryptError> {
        let TrafficKeys { key, iv } = keys;
        let cipher = match suite.aead {
            Aead::Aes128Gcm => Aes128Gcm::new_from_slice(&key)
                .map(Box::new)
                .map(Cipher::Aes128),
            Aead::Aes256Gcm => Aes256Gcm::new_from_slice(&key)
                .map(Box::new)
                .map(Cipher::Aes256),
            Aead::ChaCha20Poly1305 => ChaCha20Poly1305::new_from_slice(&key)
                .map(Box::new)
                .map(Cipher::ChaCha),
        };
        let cipher = cipher.map_err(|_| DecryptError::WrongSecret)?;
        Ok(Self { suite, cipher, iv, sequence: 0 })
    }

    /// Opens the next record into `output`, replacing what it has. Returns its content type.
    ///
    /// # Errors
    /// [`DecryptError::WrongSecret`] if the record is not the next one of this key, and the same record
    /// can be tried with another.
    pub fn open(&mut self, record: &Record<'_>, output: &mut Vec<u8>) -> Result<u8, DecryptError> {
        let sequence = self.sequence.to_be_bytes();
        let (explicit, sealed) = match self.suite.nonce() {
            NonceOf::Record => record
                .payload
                .split_first_chunk::<8>()
                .ok_or(DecryptError::Malformed)?,
            NonceOf::Sequence => (&sequence, record.payload),
        };
        let length = sealed
            .len()
            .checked_sub(TAG_SIZE)
            .ok_or(DecryptError::Malformed)?;
        let nonce = self.nonce(*explicit)?;
        output.clear();
        output.extend_from_slice(sealed);

        let content_type = match self.suite.version {
            TlsVersion::Tls13 => {
                self.decrypt(nonce, record.header, output)?;
                // The type, and after it any number of zeros (RFC 9846, 5.2).
                let end = output.iter().rposition(|&byte| byte != 0);
                let end = end.ok_or(DecryptError::Malformed)?;
                let content_type = output.get(end).copied().ok_or(DecryptError::Malformed)?;
                output.truncate(end);
                content_type
            }
            TlsVersion::Tls12 => {
                // The sequence, and the header with the size of the plaintext (RFC 5246, 6.2.3.3).
                let &[content_type, major, minor, ..] = record.header;
                let length = u16::try_from(length).map_err(|_| DecryptError::Malformed)?;
                let [high, low] = length.to_be_bytes();
                let header = [content_type, major, minor, high, low];
                self.decrypt(nonce, &[sequence.as_slice(), &header].concat(), output)?;
                content_type
            }
        };
        // It does not wrap (RFC 9846, 5.3).
        self.sequence = self
            .sequence
            .checked_add(1)
            .ok_or(DecryptError::Malformed)?;
        Ok(content_type)
    }

    fn nonce(&self, changing: [u8; 8]) -> Result<[u8; 12], DecryptError> {
        let mut nonce = [0; 12];
        match self.suite.nonce() {
            NonceOf::Record => {
                for (byte, value) in nonce.iter_mut().zip(self.iv.iter().chain(&changing)) {
                    *byte = *value;
                }
            }
            NonceOf::Sequence => {
                let padded = [0; 4].into_iter().chain(changing);
                for (byte, (value, mask)) in nonce.iter_mut().zip(padded.zip(self.iv.iter())) {
                    *byte = value ^ mask;
                }
            }
        }
        if self.iv.len() == usize::from(self.suite.iv_size()) {
            Ok(nonce)
        } else {
            Err(DecryptError::WrongSecret)
        }
    }

    fn decrypt(
        &self,
        nonce: [u8; 12],
        associated_data: &[u8],
        data: &mut Vec<u8>,
    ) -> Result<(), DecryptError> {
        match &self.cipher {
            Cipher::Aes128(cipher) => {
                let nonce = Nonce::<Aes128Gcm>::from(nonce);
                cipher.decrypt_in_place(&nonce, associated_data, data)
            }
            Cipher::Aes256(cipher) => {
                let nonce = Nonce::<Aes256Gcm>::from(nonce);
                cipher.decrypt_in_place(&nonce, associated_data, data)
            }
            Cipher::ChaCha(cipher) => {
                let nonce = Nonce::<ChaCha20Poly1305>::from(nonce);
                cipher.decrypt_in_place(&nonce, associated_data, data)
            }
        }
        .map_err(|_| DecryptError::WrongSecret)
    }
}
