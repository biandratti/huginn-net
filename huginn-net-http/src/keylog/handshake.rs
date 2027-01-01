//! The handshake messages that say how a connection is encrypted.

use super::error::DecryptError;
use super::record::{ALERT, CHANGE_CIPHER_SPEC, CipherSuite, HANDSHAKE, Record};
use super::store::ClientRandom;
use crate::http::TlsVersion;
use crate::shared::parse::Parsed;
use tls_parser::{TlsMessage, TlsMessageHandshake, parse_tls_message_handshake};

/// Types of handshake messages (RFC 9846, 4).
pub(super) const END_OF_EARLY_DATA: u8 = 5;
pub(super) const FINISHED: u8 = 20;
pub(super) const KEY_UPDATE: u8 = 24;

/// Bytes of the type and the length of a message.
const HEADER_SIZE: usize = 4;

/// Extensions (RFC 9846, 4.3).
const EARLY_DATA: u16 = 42;
const SUPPORTED_VERSIONS: u16 = 43;

/// What is needed of a ClientHello.
pub(crate) struct ClientHello {
    pub(crate) random: ClientRandom,
    /// Whether data encrypted with the early secret may follow.
    pub(crate) offers_early_data: bool,
}

/// What is needed of a ServerHello.
pub(crate) struct ServerHello {
    pub(crate) random: [u8; 32],
    pub(crate) suite: CipherSuite,
}

/// Joins the records of the first message of one side, which is not encrypted.
#[derive(Default)]
pub(crate) struct HelloReader {
    data: Vec<u8>,
}

impl HelloReader {
    /// Adds a record.
    ///
    /// # Errors
    /// If it cannot come before the end of the message, or more than `limit` bytes are held.
    pub(crate) fn push(&mut self, record: &Record<'_>, limit: usize) -> Result<(), DecryptError> {
        match record.content_type() {
            HANDSHAKE => self.data.extend_from_slice(record.payload),
            // Neither is part of the message.
            CHANGE_CIPHER_SPEC | ALERT => {}
            _ => return Err(DecryptError::Malformed),
        }
        if self.data.len() > limit {
            return Err(DecryptError::TooLarge);
        }
        Ok(())
    }

    /// The ClientHello, once it is whole.
    ///
    /// # Errors
    /// If it is another message, or is broken.
    pub(crate) fn client_hello(&self) -> Result<Parsed<ClientHello>, DecryptError> {
        let Some((message, _)) = split_message(&self.data) else {
            return Ok(Parsed::Incomplete);
        };
        let Ok((_, TlsMessage::Handshake(TlsMessageHandshake::ClientHello(hello)))) =
            parse_tls_message_handshake(message)
        else {
            return Err(DecryptError::Malformed);
        };
        let random = hello
            .random
            .try_into()
            .map_err(|_| DecryptError::Malformed)?;
        let offers_early_data = find_extension(hello.ext, EARLY_DATA)?.is_some();
        Ok(Parsed::Complete(ClientHello { random, offers_early_data }))
    }

    /// The ServerHello, once it is whole. Or a HelloRetryRequest, which has the same format: the version
    /// and the suite do not change after it (RFC 9846, 4.2.4), and TLS 1.3 needs nothing else.
    ///
    /// # Errors
    /// If it is another message, is broken, or chooses a version or a cipher suite that is not read.
    pub(crate) fn server_hello(&self) -> Result<Parsed<ServerHello>, DecryptError> {
        let Some((message, _)) = split_message(&self.data) else {
            return Ok(Parsed::Incomplete);
        };
        let Ok((_, TlsMessage::Handshake(TlsMessageHandshake::ServerHello(hello)))) =
            parse_tls_message_handshake(message)
        else {
            return Err(DecryptError::Malformed);
        };
        // TLS 1.3 is only in the extension (RFC 9846, 4.3.1).
        let version = match find_extension(hello.ext, SUPPORTED_VERSIONS)? {
            Some(&[high, low]) => u16::from_be_bytes([high, low]),
            Some(_) => return Err(DecryptError::Malformed),
            None => hello.version.0,
        };
        let version = match version {
            0x0303 => TlsVersion::Tls12,
            0x0304 => TlsVersion::Tls13,
            other => return Err(DecryptError::UnsupportedVersion(other)),
        };
        let random = hello
            .random
            .try_into()
            .map_err(|_| DecryptError::Malformed)?;
        let suite = CipherSuite::new(version, hello.cipher.0)?;
        Ok(Parsed::Complete(ServerHello { random, suite }))
    }
}

/// The message at the start of `data`, and what follows it. `None` if it is not whole.
fn split_message(data: &[u8]) -> Option<(&[u8], &[u8])> {
    let &[_, high, middle, low] = data.first_chunk::<HEADER_SIZE>()?;
    data.split_at_checked(message_size(high, middle, low))
}

/// Bytes of a message, with its header.
fn message_size(high: u8, middle: u8, low: u8) -> usize {
    // 24 bits, so it always fits.
    (u32::from_be_bytes([0, high, middle, low]) as usize).saturating_add(HEADER_SIZE)
}

/// The data of the first extension with this number.
fn find_extension(extensions: Option<&[u8]>, number: u16) -> Result<Option<&[u8]>, DecryptError> {
    let Some(mut rest) = extensions else {
        return Ok(None);
    };
    while !rest.is_empty() {
        let Some((&[high, low, length_high, length_low], data)) = rest.split_first_chunk::<4>()
        else {
            return Err(DecryptError::Malformed);
        };
        let length = usize::from(u16::from_be_bytes([length_high, length_low]));
        let (data, next) = data
            .split_at_checked(length)
            .ok_or(DecryptError::Malformed)?;
        if u16::from_be_bytes([high, low]) == number {
            return Ok(Some(data));
        }
        rest = next;
    }
    Ok(None)
}

/// Follows the messages of decrypted records by their headers. Their content is not kept: a client
/// certificate can be large.
#[derive(Default)]
pub(super) struct MessageTracker {
    /// The header of the message being read, or the part of it that has arrived.
    header: Vec<u8>,
    /// Bytes of its content that have arrived.
    read: usize,
}

impl MessageTracker {
    /// The type of the message that ends with this record, if one does. The ones that change the key are
    /// always the last of their record (RFC 9846, 5.1).
    pub(super) fn read(&mut self, mut data: &[u8]) -> Option<u8> {
        let mut ended = None;
        while !data.is_empty() {
            ended = None;
            let missing = HEADER_SIZE.saturating_sub(self.header.len());
            data = self.take_header(data, missing);
            let &[kind, high, middle, low] = self.header.first_chunk::<HEADER_SIZE>()?;
            let missing = message_size(high, middle, low)
                .saturating_sub(HEADER_SIZE)
                .saturating_sub(self.read);
            let (content, rest) = data.split_at(missing.min(data.len()));
            self.read = self.read.saturating_add(content.len());
            data = rest;
            if content.len() == missing {
                self.header.clear();
                self.read = 0;
                ended = Some(kind);
            }
        }
        ended
    }

    fn take_header<'a>(&mut self, data: &'a [u8], missing: usize) -> &'a [u8] {
        let (header, rest) = data.split_at(missing.min(data.len()));
        self.header.extend_from_slice(header);
        rest
    }
}
