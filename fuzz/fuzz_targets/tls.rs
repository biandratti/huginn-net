//! A ClientHello.
#![no_main]

use huginn_net_tls::{TlsClientHelloReader, parse_tls_client_hello};
use libfuzzer_sys::fuzz_target;

/// The JA4 of `data`, received in pieces of `size` bytes.
fn ja4(data: &[u8], size: usize) -> Option<String> {
    let mut reader = TlsClientHelloReader::new();
    data.chunks(size)
        .find_map(|piece| reader.add_bytes(piece).transpose())?
        .ok()
        .map(|signature| signature.generate_ja4().full.to_string())
}

fuzz_target!(|data: &[u8]| {
    let Ok(signature) = parse_tls_client_hello(data) else {
        return;
    };
    let _ = signature.generate_ja4_original();
    let _ = signature.generate_ja4_stable_v1();
    assert_eq!(ja4(data, 7), Some(signature.generate_ja4().full.to_string()));
});
