//! The keys, with values that others calculated. The key after a KeyUpdate is checked with a capture of
//! OpenSSL: `tls13-key-update.pcap`.

use huginn_net_http::keylog::record::CipherSuite;
use huginn_net_http::keylog::schedule::{Hash, prf, tls12_keys, tls13_keys};
use huginn_net_http::{DecryptError, TlsVersion};

fn bytes(hex: &str) -> Vec<u8> {
    let digits: Vec<u32> = hex.chars().filter_map(|digit| digit.to_digit(16)).collect();
    digits
        .chunks(2)
        .map(|pair| {
            let value = pair.iter().fold(0, |value, digit| (value << 4) | digit);
            u8::try_from(value).unwrap_or_else(|e| panic!("{hex}: {e}"))
        })
        .collect()
}

fn suite(version: TlsVersion, id: u16) -> CipherSuite {
    CipherSuite::new(version, id).unwrap_or_else(|e| panic!("{e}"))
}

/// RFC 8448, 3 (handshake and application data) and 4 (early data).
#[test]
fn keys_of_tls13() {
    for (secret, key, iv) in [
        (
            "b3eddb126e067f35a780b3abf45e2d8f3b1a950738f52e9600746a0e27a55a21",
            "dbfaa693d1762c5b666af5d950258d01",
            "5bd3c71b836e0b76bb73265f",
        ),
        (
            "9e40646ce79a7f9dc05af8889bce6552875afa0b06df0087f792ebb7c17504a5",
            "17422dda596ed5d9acd890e3c63f5051",
            "5b78923dee08579033e523d9",
        ),
        (
            "3fbbe6a60deb66c30a32795aba0eff7eaa10105586e7be5c09678d63b6caab62",
            "920205a5b7bf2115e6fc5c2942834f54",
            "6d475f0993c8e564610db2b9",
        ),
    ] {
        let keys = tls13_keys(suite(TlsVersion::Tls13, 0x1301), &bytes(secret))
            .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(*keys.key, bytes(key));
        assert_eq!(*keys.iv, bytes(iv));
    }
}

#[test]
fn a_secret_of_another_hash_is_an_error() {
    for (id, size) in [(0x1301, 48), (0x1302, 32), (0x1303, 48), (0x1301, 0)] {
        let keys = tls13_keys(suite(TlsVersion::Tls13, id), &vec![1; size]);
        assert_eq!(keys.err(), Some(DecryptError::WrongSecret));
    }
}

/// Calculated with `hmac` of Python: secret 0 to 47, and the seed is the label and 0 to 63.
#[test]
fn keys_of_tls12() {
    let master: Vec<u8> = (0..48).collect();
    let seed: Vec<u8> = b"key expansion".iter().copied().chain(0..64).collect();
    for (hash, block) in [
        (
            Hash::Sha256,
            "4ac38c4d46e5ff44538c63cd6644009fd1aa1b19a81b76452615cb3f94ce61ea9f2477bd23b09dfa855a5d\
             720e91e4b20588e7d3c8a7ea09ee756866999714e82ec648155182727f19c882dbc6845bd4b682147c403e\
             2560",
        ),
        (
            Hash::Sha384,
            "724152abe2fd4f3af374fb9420892f7f596f6d7ca573a31a50fb435dfd0c431ed62e5d92aa135958dbf903\
             5cf97c343bcdf6f744378ff8bd58030551645fe8cabcfa300b6c3ba5e6",
        ),
    ] {
        let block = bytes(block);
        let read = prf(hash, &master, &seed, block.len()).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(*read, block);
    }

    let server = std::array::from_fn(|i| i as u8);
    let client = std::array::from_fn(|i| i as u8 + 32);
    let keys = tls12_keys(suite(TlsVersion::Tls12, 0xC02F), &master, &client, &server)
        .unwrap_or_else(|e| panic!("{e}"));
    // The first 16 bytes, and 4 after both keys.
    assert_eq!(*keys.key, bytes("4ac38c4d46e5ff44538c63cd6644009f"));
    assert_eq!(*keys.iv, bytes("9f2477bd"));
}
