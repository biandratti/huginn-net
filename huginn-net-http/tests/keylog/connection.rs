//! TLS connections written by hand. A key log has the secrets, not what they come from, so any secret is
//! good: no key exchange is needed.

use aes_gcm::aead::{AeadInOut, KeyInit, Nonce};
use aes_gcm::{Aes128Gcm, Aes256Gcm};
use huginn_net_http::keylog::record::CipherSuite;
use huginn_net_http::keylog::schedule::{TrafficKeys, tls12_keys, tls13_keys};
use huginn_net_http::shared::link::Frame;
use huginn_net_http::shared::pool::{Outcome, Processor};
use huginn_net_http::shared::stats::FlowCounts;
use huginn_net_http::{
    HttpPacketProcessor, HttpRequestOutput, HuginnNetHttpError, KeyLog, LinkType, TlsVersion,
};
use std::time::SystemTime;

pub(crate) const CHANGE_CIPHER_SPEC: u8 = 20;
pub(crate) const ALERT: u8 = 21;
pub(crate) const HANDSHAKE: u8 = 22;
pub(crate) const DATA: u8 = 23;

pub(crate) const REQUEST: &[u8] = b"GET /one HTTP/1.1\r\nHost: a\r\n\r\n";

pub(crate) const RANDOM: [u8; 32] = [7; 32];
const SERVER_RANDOM: [u8; 32] = [8; 32];
pub(crate) const EARLY: [u8; 32] = [1; 32];
pub(crate) const IN_HANDSHAKE: [u8; 32] = [2; 32];
pub(crate) const APPLICATION: [u8; 32] = [3; 32];
const MASTER: [u8; 48] = [4; 48];

const SYN: u8 = 0b10;
const FIN: u8 = 0b1;
const ACK: u8 = 0b1_0000;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

pub(crate) fn key_log() -> String {
    let random = hex(&RANDOM);
    format!(
        "CLIENT_EARLY_TRAFFIC_SECRET {random} {}\nCLIENT_HANDSHAKE_TRAFFIC_SECRET {random} {}\n\
         CLIENT_TRAFFIC_SECRET_0 {random} {}\nCLIENT_RANDOM {random} {}\n",
        hex(&EARLY),
        hex(&IN_HANDSHAKE),
        hex(&APPLICATION),
        hex(&MASTER),
    )
}

pub(crate) fn record(kind: u8, payload: &[u8]) -> Vec<u8> {
    let length = u16::try_from(payload.len()).unwrap_or_else(|e| panic!("record: {e}"));
    [&[kind, 3, 3], length.to_be_bytes().as_slice(), payload].concat()
}

pub(crate) fn message(kind: u8, content: &[u8]) -> Vec<u8> {
    let length = u32::try_from(content.len()).unwrap_or_else(|e| panic!("message: {e}"));
    let [_, length @ ..] = length.to_be_bytes();
    [[kind].as_slice(), &length, content].concat()
}

fn with_extensions(hello: &[u8], extensions: &[(u16, &[u8])]) -> Vec<u8> {
    let size = |data: &[u8]| u16::try_from(data.len()).unwrap_or_else(|e| panic!("size: {e}"));
    let list: Vec<u8> = extensions
        .iter()
        .flat_map(|(kind, data)| {
            [&kind.to_be_bytes(), size(data).to_be_bytes().as_slice(), data].concat()
        })
        .collect();
    [hello, &size(&list).to_be_bytes(), &list].concat()
}

/// The message, without its record.
pub(crate) fn client_hello(extensions: &[(u16, &[u8])]) -> Vec<u8> {
    let hello = [[3, 3].as_slice(), &RANDOM, &[0, 0, 2, 0x13, 0x01, 1, 0]].concat();
    message(1, &with_extensions(&hello, extensions))
}

/// The message, without its record.
pub(crate) fn server_hello(random: [u8; 32], suite: u16, extensions: &[(u16, &[u8])]) -> Vec<u8> {
    let hello = [[3, 3].as_slice(), &random, &[0], &suite.to_be_bytes(), &[0]].concat();
    message(2, &with_extensions(&hello, extensions))
}

pub(crate) const TLS13: (u16, &[u8]) = (43, &[3, 4]);

/// The records of both hellos of TLS 1.3.
pub(crate) fn hellos() -> (Vec<u8>, Vec<u8>) {
    (
        record(HANDSHAKE, &client_hello(&[])),
        record(HANDSHAKE, &server_hello(SERVER_RANDOM, 0x1301, &[TLS13])),
    )
}

/// Encrypts records with one key, with another implementation of the nonces than the one tested.
pub(crate) struct Sealer {
    version: TlsVersion,
    keys: TrafficKeys,
    next: u64,
}

impl Sealer {
    pub(crate) fn tls13(secret: &[u8]) -> Self {
        let suite = CipherSuite::new(TlsVersion::Tls13, 0x1301);
        let keys = suite.and_then(|suite| tls13_keys(suite, secret));
        let keys = keys.unwrap_or_else(|e| panic!("keys: {e}"));
        Self { version: TlsVersion::Tls13, keys, next: 0 }
    }

    /// AES-256, with the master secret of the key log.
    pub(crate) fn tls12() -> Self {
        let suite = CipherSuite::new(TlsVersion::Tls12, 0xC030);
        let keys = suite.and_then(|suite| tls12_keys(suite, &MASTER, &RANDOM, &SERVER_RANDOM));
        let keys = keys.unwrap_or_else(|e| panic!("keys: {e}"));
        Self { version: TlsVersion::Tls12, keys, next: 0 }
    }

    pub(crate) fn seal(&mut self, kind: u8, content: &[u8]) -> Vec<u8> {
        self.seal_padded(kind, content, 0)
    }

    pub(crate) fn seal_padded(&mut self, kind: u8, content: &[u8], padding: usize) -> Vec<u8> {
        let number = self.next;
        self.next = self.next.saturating_add(1);
        match self.version {
            TlsVersion::Tls13 => {
                let iv: [u8; 12] = (*self.keys.iv)
                    .as_slice()
                    .try_into()
                    .unwrap_or_else(|e| panic!("iv: {e}"));
                let mut padded = [0; 16];
                padded[4..].copy_from_slice(&iv);
                let nonce = u128::from_be_bytes(padded) ^ u128::from(number);
                let nonce: [u8; 12] = nonce.to_be_bytes()[4..]
                    .try_into()
                    .unwrap_or_else(|e| panic!("nonce: {e}"));
                let mut data = [content, &[kind], &vec![0; padding]].concat();
                let length = u16::try_from(data.len().saturating_add(16))
                    .unwrap_or_else(|e| panic!("length: {e}"));
                let header = [[DATA, 3, 3].as_slice(), &length.to_be_bytes()].concat();
                let cipher = Aes128Gcm::new_from_slice(&self.keys.key)
                    .unwrap_or_else(|e| panic!("key: {e}"));
                cipher
                    .encrypt_in_place(&Nonce::<Aes128Gcm>::from(nonce), &header, &mut data)
                    .unwrap_or_else(|e| panic!("encrypt: {e}"));
                record(DATA, &data)
            }
            TlsVersion::Tls12 => {
                // The part of the nonce that is sent can be any number.
                let explicit = number.wrapping_add(0x1122_3344_5566).to_be_bytes();
                let nonce: [u8; 12] = [self.keys.iv.as_slice(), &explicit]
                    .concat()
                    .try_into()
                    .unwrap_or_else(|e| panic!("nonce: {e:?}"));
                let plain = record(kind, content);
                let associated = [number.to_be_bytes().as_slice(), &plain[..5]].concat();
                let mut data = content.to_vec();
                let cipher = Aes256Gcm::new_from_slice(&self.keys.key)
                    .unwrap_or_else(|e| panic!("key: {e}"));
                cipher
                    .encrypt_in_place(&Nonce::<Aes256Gcm>::from(nonce), &associated, &mut data)
                    .unwrap_or_else(|e| panic!("encrypt: {e}"));
                record(kind, &[explicit.as_slice(), &data].concat())
            }
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Side {
    Client,
    Server,
}

pub(crate) fn packet(from: Side, sequence: u32, flags: u8, data: &[u8]) -> Frame {
    let (client, server) = ([10, 0, 0, 1, 0x9C, 0x40], [10, 0, 0, 2, 0x01, 0xBB]);
    let (source, destination) = match from {
        Side::Client => (client, server),
        Side::Server => (server, client),
    };
    let data = [
        // IPv4 without a length: up to the end.
        &[0x45, 0, 0, 0, 0, 0, 0, 0, 64, 6, 0, 0],
        &source[..4],
        &destination[..4],
        &source[4..],
        &destination[4..],
        &sequence.to_be_bytes(),
        &[0, 0, 0, 0, 0x50, flags, 0, 0, 0, 0, 0, 0],
        data,
    ]
    .concat();
    Frame { link: LinkType::RawIp, received: SystemTime::UNIX_EPOCH, data: data.into() }
}

/// A connection read with [`key_log`].
pub(crate) struct Connection {
    processor: HttpPacketProcessor,
    next: [u32; 2],
    pub(crate) requests: Vec<HttpRequestOutput>,
    pub(crate) errors: Vec<HuginnNetHttpError>,
}

impl Connection {
    pub(crate) fn new() -> Self {
        Self::with_key_log(&key_log())
    }

    pub(crate) fn with_key_log(text: &str) -> Self {
        Self::with(KeyLog::parse(text.as_bytes()))
    }

    pub(crate) fn with(keylog: KeyLog) -> Self {
        let processor = HttpPacketProcessor::new(10, None, None, None)
            .with_all_requests()
            .with_keylog(keylog);
        // The numbers of the client wrap soon.
        let (client, server) = (u32::MAX - 20, 5000);
        let mut connection =
            Self { processor, next: [client, server], requests: Vec::new(), errors: Vec::new() };
        connection.send_packet(&packet(Side::Client, client.wrapping_sub(1), SYN, &[]));
        connection.send_packet(&packet(Side::Server, server.wrapping_sub(1), SYN | ACK, &[]));
        connection
    }

    pub(crate) fn send_packet(&mut self, frame: &Frame) {
        match self.processor.process(frame) {
            Ok(Outcome::Result(result)) => self.requests.extend(result.http_requests),
            Ok(Outcome::ResultAndError(result, error)) => {
                self.requests.extend(result.http_requests);
                self.errors.push(error);
            }
            Ok(Outcome::Nothing | Outcome::Filtered) => {}
            Err(error) => self.errors.push(error),
        }
    }

    /// The sequence number of the next byte of `side`, which moves `size` bytes.
    pub(crate) fn advance(&mut self, side: Side, size: usize) -> u32 {
        let next = &mut self.next[usize::from(side == Side::Server)];
        let sequence = *next;
        *next = next.wrapping_add(u32::try_from(size).unwrap_or_else(|e| panic!("size: {e}")));
        sequence
    }

    /// Sends `data` in segments of `size` bytes.
    pub(crate) fn send_in(&mut self, side: Side, data: &[u8], size: usize) {
        for segment in data.chunks(size) {
            let sequence = self.advance(side, segment.len());
            self.send_packet(&packet(side, sequence, ACK, segment));
        }
    }

    pub(crate) fn client(&mut self, data: &[u8]) {
        self.send_in(Side::Client, data, 1400);
    }

    pub(crate) fn server(&mut self, data: &[u8]) {
        self.send_in(Side::Server, data, 1400);
    }

    pub(crate) fn finish(&mut self, side: Side) {
        let sequence = self.advance(side, 1);
        self.send_packet(&packet(side, sequence, FIN | ACK, &[]));
    }

    /// There are no more packets.
    pub(crate) fn end_capture(&mut self) {
        self.processor.finish();
    }

    pub(crate) fn uris(&self) -> Vec<&str> {
        self.requests
            .iter()
            .map(|request| request.sig.uri.as_deref())
            .map(|uri| uri.unwrap_or_else(|| panic!("a request without a target")))
            .collect()
    }

    pub(crate) fn counts(&mut self) -> FlowCounts {
        let [counts] = self.processor.take_counts();
        counts
    }
}
