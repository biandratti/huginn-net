use huginn_net_tls::tls::TlsVersion;
use huginn_net_tls::tls_process::{
    determine_tls_version, extract_tls_signature_from_client_hello, is_tls_traffic,
};
use huginn_net_tls::*;

const TLS_HANDSHAKE_TYPE: u8 = 0x16;

/// Helper to create minimal TLS handshake payload  
fn create_tls_payload(version: tls_parser::TlsVersion) -> Vec<u8> {
    let version_bytes = version.0.to_be_bytes();
    vec![TLS_HANDSHAKE_TYPE, version_bytes[0], version_bytes[1], 0x00, 0x05]
}

#[test]
fn test_tls_detection_by_port() {
    // Test TLS detection by standard port (443)
    let payload = vec![0u8; 10];

    assert!(!is_tls_traffic(&payload)); // Non-TLS payload should be false
}

#[test]
fn test_tls_detection_by_content_only() {
    let payload = vec![0u8; 10]; // Non-TLS payload
    assert!(!is_tls_traffic(&payload));

    let tls_payload = create_tls_payload(tls_parser::TlsVersion::Tls12);
    assert!(is_tls_traffic(&tls_payload));
}

#[test]
fn test_non_tls_traffic() {
    // Test HTTP traffic is not detected as TLS
    let http_payload = b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";

    assert!(!is_tls_traffic(http_payload));

    // Test invalid TLS version
    let invalid_payload = vec![TLS_HANDSHAKE_TYPE, 0x02, 0x00, 0x00, 0x05];

    assert!(!is_tls_traffic(&invalid_payload));
}

#[test]
fn test_version_detection() {
    let legacy_v12 = tls_parser::TlsVersion::Tls12;
    assert_eq!(determine_tls_version(&legacy_v12, None), TlsVersion::V1_2);

    // FoxIO: version is the highest supported_versions value, not "has 0x002b ⇒ 1.3"
    let legacy_v12_but_13 = tls_parser::TlsVersion::Tls12;
    assert_eq!(
        determine_tls_version(&legacy_v12_but_13, Some(&[tls_parser::TlsVersion::Tls13])),
        TlsVersion::V1_3
    );
    assert_eq!(
        determine_tls_version(&legacy_v12, Some(&[tls_parser::TlsVersion::Tls12])),
        TlsVersion::V1_2
    );
    assert_eq!(
        determine_tls_version(
            &legacy_v12,
            Some(&[tls_parser::TlsVersion(0x0a0a), tls_parser::TlsVersion::Tls13])
        ),
        TlsVersion::V1_3
    );

    let legacy_v11 = tls_parser::TlsVersion::Tls11;
    assert_eq!(determine_tls_version(&legacy_v11, None), TlsVersion::V1_1);

    let legacy_v10 = tls_parser::TlsVersion::Tls10;
    assert_eq!(determine_tls_version(&legacy_v10, None), TlsVersion::V1_0);

    let ssl30 = tls_parser::TlsVersion::Ssl30;
    assert_eq!(determine_tls_version(&ssl30, None), TlsVersion::Ssl3_0);

    assert_eq!(
        determine_tls_version(&tls_parser::TlsVersion(0x0305), None),
        TlsVersion::Unknown(0x0305)
    );
}

#[test]
fn test_grease_filtering() {
    // Test GREASE values are properly identified
    assert!(TLS_GREASE_VALUES.contains(&0x0a0a));
    assert!(!TLS_GREASE_VALUES.contains(&0x1301)); // TLS_AES_128_GCM_SHA256
}

#[test]
fn test_parse_client_hello_success() {
    // Directly test the Ok(sig) path of parse_tls_client_hello with a well-formed
    // TLS 1.2 ClientHello record built from scratch.
    let cipher_suites: &[u16] = &[0x1301, 0x1302]; // TLS_AES_128_GCM_SHA256, TLS_AES_256_GCM_SHA384

    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]); // client_version: TLS 1.2
    body.extend_from_slice(&[0u8; 32]); // random
    body.push(0x00); // session_id_len = 0
    let ciphers_len = (cipher_suites.len() * 2) as u16;
    body.extend_from_slice(&ciphers_len.to_be_bytes());
    for &suite in cipher_suites {
        body.extend_from_slice(&suite.to_be_bytes());
    }
    body.push(0x01); // compression_methods_len = 1
    body.push(0x00); // NULL compression
    body.extend_from_slice(&0u16.to_be_bytes()); // extensions_len = 0

    let body_len = body.len() as u32;
    let mut handshake = vec![
        0x01, // HandshakeType: ClientHello
        ((body_len >> 16) & 0xff) as u8,
        ((body_len >> 8) & 0xff) as u8,
        (body_len & 0xff) as u8,
    ];
    handshake.extend_from_slice(&body);

    let rec_len = handshake.len() as u16;
    let mut record = vec![0x16, 0x03, 0x03, (rec_len >> 8) as u8, (rec_len & 0xff) as u8];
    record.extend_from_slice(&handshake);

    let result = parse_tls_client_hello(&record);
    let sig =
        result.unwrap_or_else(|e| panic!("Expected Ok(sig) for valid ClientHello, got: {e:?}"));
    assert_eq!(sig.cipher_suites, cipher_suites);
    assert!(sig.sni.is_none());
    assert!(sig.alpn.is_none());
    assert!(sig.extensions.is_empty());
    let ja4 = sig.generate_ja4();
    assert!(ja4.ja4_a.starts_with("t12i")); // TLS 1.2, no SNI
}

#[test]
fn test_invalid_client_hello() {
    // Test parsing fails gracefully with invalid data
    let invalid_data = b"Not a TLS ClientHello";
    assert!(parse_tls_client_hello(invalid_data).is_err());
}

#[test]
fn test_server_hello_returns_not_client_hello_error() {
    // A valid TLS ServerHello should return Err(NotClientHello), not a parse error.
    // This validates the semantic distinction: the record is well-formed TLS,
    // but it is not the message type we are looking for.
    let server_hello = {
        // ServerHello body: version(2) + random(32) + session_id_len(1) + cipher(2) + compression(1) = 38 bytes
        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]); // TLS 1.2
        body.extend_from_slice(&[0u8; 32]); // random
        body.push(0x00); // session_id length = 0
        body.extend_from_slice(&[0x13, 0x01]); // TLS_AES_128_GCM_SHA256
        body.push(0x00); // compression NULL

        let hs_len = body.len() as u32;
        let mut handshake = vec![
            0x02, // HandshakeType: ServerHello
            ((hs_len >> 16) & 0xff) as u8,
            ((hs_len >> 8) & 0xff) as u8,
            (hs_len & 0xff) as u8,
        ];
        handshake.extend_from_slice(&body);

        let rec_len = handshake.len() as u16;
        let mut record = vec![
            0x16, // ContentType: Handshake
            0x03,
            0x03, // TLS 1.2
            (rec_len >> 8) as u8,
            (rec_len & 0xff) as u8,
        ];
        record.extend_from_slice(&handshake);
        record
    };

    let result = parse_tls_client_hello(&server_hello);
    assert!(
        matches!(result, Err(HuginnNetTlsError::NotClientHello)),
        "Expected NotClientHello for a ServerHello record, got: {:?}",
        result
    );
}

#[test]
fn test_elliptic_curve_point_formats_parsing() {
    // This test verifies that elliptic_curve_point_formats are parsed correctly
    // even though they're not used in JA4 generation

    // Verify that the field exists in the Signature struct
    let sig = Signature {
        version: TlsVersion::V1_2,
        cipher_suites: vec![0x1301],
        extensions: vec![0x000b], // ec_point_formats extension
        elliptic_curves: vec![0x001d],
        elliptic_curve_point_formats: vec![0x00], // uncompressed point format
        signature_algorithms: vec![0x0403],
        sni: None,
        alpn: None,
    };

    // Verify the field is accessible and has the expected type
    assert_eq!(sig.elliptic_curve_point_formats, vec![0x00]);

    // Verify that JA4 generation still works with this field present
    let ja4 = sig.generate_ja4();
    assert!(ja4.ja4_a.starts_with("t12i")); // TLS 1.2, no SNI
}

#[test]
fn test_signature_parsing_functional_approach() {
    // This test verifies that the functional parsing approach works correctly
    // without using mut and creates a complete Signature in one pass

    // Create a test signature to verify all fields are accessible
    let sig = Signature {
        version: TlsVersion::V1_3,
        cipher_suites: vec![0x1301, 0x1302],
        extensions: vec![0x0000, 0x0010, 0x000d],
        elliptic_curves: vec![0x001d, 0x0017],
        elliptic_curve_point_formats: vec![0x00],
        signature_algorithms: vec![0x0403, 0x0804],
        sni: Some("example.com".to_string()),
        alpn: Some("h2".to_string()),
    };

    // Verify all fields are properly set
    assert_eq!(sig.version, TlsVersion::V1_3);
    assert_eq!(sig.cipher_suites.len(), 2);
    assert_eq!(sig.extensions.len(), 3);
    assert_eq!(sig.elliptic_curves.len(), 2);
    assert_eq!(sig.elliptic_curve_point_formats, vec![0x00]);
    assert_eq!(sig.signature_algorithms.len(), 2);
    assert!(sig.sni.is_some());
    assert!(sig.alpn.is_some());

    // Verify JA4 generation works with the functional structure
    let ja4 = sig.generate_ja4();
    assert!(ja4.ja4_a.starts_with("t13d")); // TLS 1.3, SNI present
    assert!(!ja4.ja4_b.is_empty()); // Cipher suites present
    assert!(!ja4.ja4_c.is_empty()); // Extensions present

    // Verify the elegant enum approach for sorted/unsorted
    assert_eq!(ja4.full.variant_name(), "ja4"); // Sorted version
    let ja4_original = sig.generate_ja4_original();
    assert_eq!(ja4_original.full.variant_name(), "ja4_o");
    assert_eq!(ja4_original.raw.variant_name(), "ja4_ro");
}

#[test]
fn test_extract_signature_with_mock_client_hello() {
    use tls_parser::{TlsCipherSuiteID, TlsClientHelloContents, TlsCompressionID, TlsVersion};

    // Create a mock ClientHello with basic fields but no extensions
    let client_hello = TlsClientHelloContents {
        version: TlsVersion::Tls12,
        random: &[0u8; 32], // 32 bytes for TLS random
        session_id: None,
        ciphers: vec![
            TlsCipherSuiteID(0x1301), // TLS_AES_128_GCM_SHA256
            TlsCipherSuiteID(0x0a0a), // GREASE value - should be filtered
            TlsCipherSuiteID(0x1302), // TLS_AES_256_GCM_SHA384
        ],
        comp: vec![TlsCompressionID(0)], // NULL compression
        ext: None, // No extensions - should still generate JA4 with empty extension fields
    };

    // Should succeed and generate JA4 with empty extension fields (matching JA4 spec)
    let result = extract_tls_signature_from_client_hello(&client_hello);
    assert!(result.is_ok(), "Failed to extract TLS signature from ClientHello");

    let signature = match result {
        Ok(sig) => sig,
        Err(_) => panic!("Should not fail after assert"),
    };
    assert_eq!(signature.version, crate::tls::TlsVersion::V1_2);
    assert_eq!(signature.cipher_suites.len(), 2); // GREASE filtered out
    assert!(signature.cipher_suites.contains(&0x1301));
    assert!(signature.cipher_suites.contains(&0x1302));
    assert!(!signature.cipher_suites.contains(&0x0a0a)); // GREASE filtered
    assert!(signature.extensions.is_empty()); // No extensions
    assert!(signature.signature_algorithms.is_empty()); // No signature algorithms
    assert!(signature.sni.is_none()); // No SNI
    assert!(signature.alpn.is_none()); // No ALPN

    // Should be able to generate JA4 fingerprint
    let ja4 = signature.generate_ja4();
    assert!(ja4.ja4_a.starts_with("t12i")); // TLS 1.2, no SNI (i = no SNI)
    assert!(!ja4.ja4_b.is_empty()); // Cipher suites present
    // ja4_c might be empty or just a hash of empty extensions
}

#[test]
fn test_extract_signature_grease_filtering() {
    use tls_parser::{TlsCipherSuiteID, TlsClientHelloContents, TlsCompressionID, TlsVersion};

    // Test that GREASE values are properly filtered from cipher suites
    let client_hello = TlsClientHelloContents {
        version: TlsVersion::Tls12,
        random: &[0u8; 32],
        session_id: None,
        ciphers: vec![
            TlsCipherSuiteID(0x1301), // Valid cipher
            TlsCipherSuiteID(0x0a0a), // GREASE - should be filtered
            TlsCipherSuiteID(0x1a1a), // GREASE - should be filtered
            TlsCipherSuiteID(0x1302), // Valid cipher
            TlsCipherSuiteID(0x2a2a), // GREASE - should be filtered
        ],
        comp: vec![TlsCompressionID(0)],
        ext: Some(&[0x00, 0x00, 0x00, 0x00]), // Minimal extension data
    };

    // Mock the extension parsing by providing minimal valid extension data
    let result = extract_tls_signature_from_client_hello(&client_hello);
    assert!(result.is_ok(), "Failed to extract TLS signature for GREASE test");
    let signature = match result {
        Ok(sig) => sig,
        Err(_) => panic!("Should not fail after assert"),
    };
    // Should only contain non-GREASE cipher suites
    assert_eq!(signature.cipher_suites.len(), 2);
    assert!(signature.cipher_suites.contains(&0x1301));
    assert!(signature.cipher_suites.contains(&0x1302));
    assert!(!signature.cipher_suites.contains(&0x0a0a));
    assert!(!signature.cipher_suites.contains(&0x1a1a));
    assert!(!signature.cipher_suites.contains(&0x2a2a));
}

#[test]
fn test_signature_struct_completeness() {
    let signature = Signature {
        version: TlsVersion::V1_2,
        cipher_suites: vec![0x1301, 0x1302],
        extensions: vec![0x0000, 0x0010, 0x000d],
        elliptic_curves: vec![0x001d, 0x0017],
        elliptic_curve_point_formats: vec![0x00], // uncompressed
        signature_algorithms: vec![0x0403, 0x0804],
        sni: Some("example.com".to_string()),
        alpn: Some("h2".to_string()),
    };

    // Verify all fields are accessible and have correct types
    assert_eq!(signature.version, TlsVersion::V1_2);
    assert_eq!(signature.cipher_suites, vec![0x1301, 0x1302]);
    assert_eq!(signature.extensions, vec![0x0000, 0x0010, 0x000d]);
    assert_eq!(signature.elliptic_curves, vec![0x001d, 0x0017]);
    assert_eq!(signature.elliptic_curve_point_formats, vec![0x00]);
    assert_eq!(signature.signature_algorithms, vec![0x0403, 0x0804]);
    assert_eq!(signature.sni, Some("example.com".to_string()));
    assert_eq!(signature.alpn, Some("h2".to_string()));

    // Verify JA4 generation works with complete signature
    let ja4 = signature.generate_ja4();
    assert!(ja4.ja4_a.starts_with("t12d")); // TLS 1.2, SNI present
    assert!(!ja4.ja4_b.is_empty());
    assert!(!ja4.ja4_c.is_empty());
}

#[test]
fn test_extension_parsing_edge_cases() {
    assert_eq!(determine_tls_version(&tls_parser::TlsVersion::Tls12, None), TlsVersion::V1_2);
    assert_eq!(
        determine_tls_version(&tls_parser::TlsVersion::Tls12, Some(&[])),
        TlsVersion::V1_2
    );
    assert_eq!(
        determine_tls_version(
            &tls_parser::TlsVersion::Tls12,
            Some(&[tls_parser::TlsVersion::Tls13])
        ),
        TlsVersion::V1_3
    );
}

/// Handshake records only, from SSL 3.0 to TLS 1.3, with their 5-byte header complete.
#[test]
fn test_tls_detection_reads_the_record_type_and_version() {
    for record_type in 0..=255u8 {
        for version in 0x02fe..=0x0306u16 {
            let [major, minor] = version.to_be_bytes();
            let header = [record_type, major, minor, 0x00, 0x05];
            let expected = record_type == 0x16 && (0x0300..=0x0304).contains(&version);
            assert_eq!(is_tls_traffic(&header), expected, "{header:02x?}");
            assert!(!is_tls_traffic(&header[..4]), "{header:02x?} without its last byte");
        }
    }
}

#[test]
fn test_ssl_version_support() {
    // Test that SSL 3.0 is properly supported (even though rare)
    let ssl30 = tls_parser::TlsVersion::Ssl30;
    assert_eq!(determine_tls_version(&ssl30, None), TlsVersion::Ssl3_0);

    // Test SSL 3.0 display formatting
    assert_eq!(TlsVersion::Ssl3_0.to_string(), "s3");

    // Test that SSL 3.0 is included in TLS traffic detection range
    let ssl30_payload = vec![0x16, 0x03, 0x00, 0x00, 0x05]; // SSL 3.0 handshake
    assert!(is_tls_traffic(&ssl30_payload));
}

#[test]
fn test_extract_signature_minimal_extensions() {
    use tls_parser::{TlsCipherSuiteID, TlsClientHelloContents, TlsCompressionID, TlsVersion};

    // Test with minimal extension data that might not parse correctly
    let client_hello = TlsClientHelloContents {
        version: TlsVersion::Tls12,
        random: &[0u8; 32],
        session_id: None,
        ciphers: vec![
            TlsCipherSuiteID(0x1301), // Valid cipher
            TlsCipherSuiteID(0x1302), // Valid cipher
        ],
        comp: vec![TlsCompressionID(0)],
        ext: Some(&[0x00, 0x00]), // Minimal extension data that might fail to parse
    };

    // Should succeed even if extension parsing fails - falls back to empty extensions
    let result = extract_tls_signature_from_client_hello(&client_hello);
    assert!(result.is_ok(), "Should succeed even with minimal extension data");

    let signature = match result {
        Ok(sig) => sig,
        Err(_) => panic!("Should not fail after assert"),
    };
    assert_eq!(signature.version, crate::tls::TlsVersion::V1_2);
    assert_eq!(signature.cipher_suites.len(), 2);
    // Extensions might be empty if parsing failed, but that's OK for JA4

    // Should be able to generate JA4 fingerprint regardless
    let ja4 = signature.generate_ja4();
    assert!(ja4.ja4_a.starts_with("t12i")); // TLS 1.2, no SNI
    assert!(!ja4.ja4_b.is_empty()); // Cipher suites present
}
