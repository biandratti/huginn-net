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
    let Ok(mut signature) = parse_tls_client_hello(data) else {
        return;
    };
    let _ = signature.generate_ja4_original();
    let whole = signature.generate_ja4().full.to_string();
    let stable = signature.generate_ja4_stable_v1().full.to_string();
    assert_eq!(ja4(data, 7).as_ref(), Some(&whole));

    // Browsers change the order of the extensions in each connection.
    signature.cipher_suites.reverse();
    signature.extensions.reverse();
    assert_eq!(signature.generate_ja4().full.to_string(), whole);
    assert_eq!(signature.generate_ja4_stable_v1().full.to_string(), stable);
});
