//! A ClientHello.
#![no_main]

mod connection;

use connection::{Side, check_segments};
use huginn_net_tls::shared::link::Frame;
use huginn_net_tls::shared::pool::{Outcome, Processor};
use huginn_net_tls::tls_process::is_tls_traffic;
use huginn_net_tls::{
    ClientHello, LinkType, Parsed, TlsClientHelloReader, TlsPacketProcessor, parse_tls_client_hello,
};
use libfuzzer_sys::fuzz_target;
use std::sync::Arc;
use std::time::SystemTime;

/// The first ClientHello of a connection.
fn read(packets: Vec<Vec<u8>>) -> Option<String> {
    let mut tls = TlsPacketProcessor::new(1, None, Arc::from([]));
    packets.into_iter().find_map(|packet| {
        let frame =
            Frame { link: LinkType::RawIp, received: SystemTime::UNIX_EPOCH, data: packet.into() };
        match tls.process(&frame) {
            Ok(Outcome::Result(output)) => Some(format!("{output}\n{output:?}")),
            _ => None,
        }
    })
}

/// The JA4 of `data`, received in pieces of `size` bytes.
fn received(data: &[u8], size: usize) -> Option<String> {
    let mut reader = TlsClientHelloReader::new();
    let mut found = None;
    for piece in data.chunks(size) {
        if let Parsed::Complete(client_hello) = reader.add_bytes(piece).ok()? {
            found = Some(ja4(&client_hello));
        }
    }
    found
}

fn ja4(client_hello: &ClientHello) -> String {
    client_hello.generate_ja4().full.to_string()
}

/// The same data with its first record split in two.
fn with_two_records(data: &[u8]) -> Option<Vec<u8>> {
    let (&[kind, major, minor, high, low], body) = data.split_first_chunk()?;
    let len = u16::from_be_bytes([high, low]);
    let start = len / 2;
    let end = len.checked_sub(start)?;
    let (first, rest) = body.split_at_checked(usize::from(start))?;
    let header = |len: u16| [&[kind, major, minor], len.to_be_bytes().as_slice()].concat();
    // RFC 9846, 5.1: a handshake record is never empty.
    (start > 0).then(|| [&header(start), first, &header(end), rest].concat())
}

fuzz_target!(|data: &[u8]| {
    let Ok(Parsed::Complete(client_hello)) = parse_tls_client_hello(data) else {
        return;
    };
    let whole = ja4(&client_hello);
    assert_eq!(received(data, 7).as_ref(), Some(&whole));
    // A connection is only read as TLS if the version of the record is one of TLS.
    if is_tls_traffic(data) {
        let connection = check_segments(Side::Client, data, read);
        assert!(connection.is_some_and(|output| output.contains(&whole)));
    }
    if let Some(data) = with_two_records(data) {
        assert_eq!(received(&data, data.len()).as_ref(), Some(&whole));
    }
});
