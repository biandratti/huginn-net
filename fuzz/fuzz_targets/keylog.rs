//! A key log, and the TLS connections that it opens.
#![no_main]

mod connection;

use aes_gcm::Aes128Gcm;
use aes_gcm::aead::{AeadInOut, KeyInit, Nonce};
use connection::{ACK, Side, check_segments, packet};
use huginn_net_http::http_process::MAX_BUFFERED_BYTES;
use huginn_net_http::keylog::record::CipherSuite;
use huginn_net_http::keylog::schedule::{TrafficKeys, tls13_keys};
use huginn_net_http::shared::link::Frame;
use huginn_net_http::shared::pool::{Outcome, Processor};
use huginn_net_http::{HttpPacketProcessor, KeyLog, LinkType, TlsVersion};
use libfuzzer_sys::fuzz_target;
use std::sync::LazyLock;
use std::time::SystemTime;

const HANDSHAKE: [u8; 32] = [0x22; 32];
const APPLICATION: [u8; 32] = [0x33; 32];
/// Of the random 0x11, repeated.
static KEY_LOG: LazyLock<KeyLog> = LazyLock::new(|| {
    let line = |label, secret| format!("{label} {} {}\n", "11".repeat(32), "22".repeat(secret));
    let text = [
        line("CLIENT_HANDSHAKE_TRAFFIC_SECRET", 32),
        line("CLIENT_TRAFFIC_SECRET_0", 32).replace("22", "33"),
        line("CLIENT_RANDOM", 48),
    ];
    KeyLog::parse(text.concat().as_bytes())
});

/// The records of both hellos: TLS 1.3, with 0x1301.
fn hellos() -> (Vec<u8>, Vec<u8>) {
    let client = [
        &[22, 3, 1, 0, 45, 1, 0, 0, 41, 3, 3],
        [0x11; 32].as_slice(),
        &[0, 0, 2, 0x13, 1, 1, 0],
    ];
    let server = [
        &[22, 3, 3, 0, 50, 2, 0, 0, 46, 3, 3],
        [0x44; 32].as_slice(),
        &[0, 0x13, 1, 0, 0, 6, 0, 43, 0, 2, 3, 4],
    ];
    (client.concat(), server.concat())
}

struct Sealer {
    keys: TrafficKeys,
    next: u64,
}

impl Sealer {
    fn new(secret: &[u8]) -> Self {
        let keys = CipherSuite::new(TlsVersion::Tls13, 0x1301)
            .and_then(|suite| tls13_keys(suite, secret))
            .unwrap_or_else(|e| panic!("the secrets are ours: {e}"));
        Self { keys, next: 0 }
    }

    fn seal(&mut self, kind: u8, content: &[u8]) -> Option<Vec<u8>> {
        let mut nonce: [u8; 12] = self.keys.iv.as_slice().try_into().ok()?;
        for (byte, number) in nonce.iter_mut().rev().zip(self.next.to_le_bytes()) {
            *byte ^= number;
        }
        self.next = self.next.checked_add(1)?;
        let mut data = [content, &[kind]].concat();
        let length = u16::try_from(data.len().checked_add(16)?).ok()?;
        let header = [[23, 3, 3].as_slice(), &length.to_be_bytes()].concat();
        let cipher = Aes128Gcm::new_from_slice(&self.keys.key).ok()?;
        cipher
            .encrypt_in_place(&Nonce::<Aes128Gcm>::from(nonce), &header, &mut data)
            .ok()?;
        Some([header, data].concat())
    }
}

/// Encrypts `data`, which has for each record: the key, the content type, the length and the content.
fn sealed(mut data: &[u8]) -> Option<Vec<u8>> {
    let mut handshake = Sealer::new(&HANDSHAKE);
    let mut application = Sealer::new(&APPLICATION);
    let mut records = Vec::new();
    while let Some((&[key, kind, high, low], rest)) = data.split_first_chunk() {
        let length = usize::from(u16::from_be_bytes([high, low]));
        let (content, rest) = rest.split_at(length.min(rest.len()));
        let sealer = if key % 2 == 0 {
            &mut handshake
        } else {
            &mut application
        };
        records.extend(sealer.seal(kind, content)?);
        data = rest;
    }
    Some(records)
}

/// The requests of a connection, and whether something was broken. `hello` is a packet of the other side,
/// for after the SYN+ACK.
fn read(mut packets: Vec<Vec<u8>>, hello: Vec<u8>, all: bool) -> String {
    packets.insert(2, hello);
    let mut http = HttpPacketProcessor::new(1, None, None, None).with_keylog(KEY_LOG.clone());
    if all {
        http = http.with_all_requests();
    }
    let (mut requests, mut is_broken) = (Vec::new(), false);
    for data in packets {
        let frame =
            Frame { link: LinkType::RawIp, received: SystemTime::UNIX_EPOCH, data: data.into() };
        // Only the first error of a packet is given, so their number depends on the segments.
        let result = match http.process(&frame) {
            Ok(Outcome::Result(result)) => result,
            Ok(Outcome::ResultAndError(result, _)) => {
                is_broken = true;
                result
            }
            Ok(Outcome::Nothing | Outcome::Filtered) => continue,
            Err(_) => {
                is_broken = true;
                continue;
            }
        };
        requests.extend(result.http_requests);
    }
    format!("{is_broken} {requests:?}")
}

/// Checks what the client sends after both hellos.
fn check_client(data: &[u8], all: bool) {
    let (client, server) = hellos();
    let data = [client.as_slice(), data].concat();
    // More than this is not held, so it cannot arrive in any order.
    if data.len() <= MAX_BUFFERED_BYTES {
        check_segments(Side::Client, &data, |packets| {
            Some(read(packets, packet(Side::Server, 1, ACK, &server), all))
        });
    }
}

fuzz_target!(|data: &[u8]| {
    let keylog = KeyLog::parse(data);
    assert!(keylog.len() <= data.len());
    let Some((&kind, data)) = data.split_first() else {
        return;
    };
    match kind % 3 {
        0 => {
            let hello = packet(Side::Client, 1, ACK, &hellos().0);
            check_segments(Side::Server, data, |packets| Some(read(packets, hello.clone(), false)));
        }
        1 => check_client(data, false),
        _ => {
            if let Some(records) = sealed(data) {
                check_client(&records, true);
            }
        }
    }
});
