use huginn_net_tls::*;

fn create_test_signature() -> ClientHello {
    ClientHello {
        version: TlsVersion::V1_3,
        cipher_suites: vec![
            0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013, 0xc014,
            0x009c, 0x009d, 0x002f, 0x0035,
        ],
        extensions: vec![
            0x001b, 0x0000, 0x0033, 0x0010, 0x4469, 0x0017, 0x002d, 0x000d, 0x0005, 0x0023, 0x0012,
            0x002b, 0xff01, 0x000b, 0x000a, 0x0015,
        ],
        elliptic_curves: vec![0x001d, 0x0017, 0x0018, 0x0019],
        elliptic_curve_point_formats: vec![0x00],
        signature_algorithms: vec![0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601],
        sni: Some("example.com".to_string()),
        malformed: vec![],
        alpn: Some(b"h2".to_vec()),
    }
}

#[test]
fn test_ja4_generation() {
    let sig = create_test_signature();
    let ja4 = sig.generate_ja4();

    assert_eq!(ja4.ja4_a, "t13d1516h2");
    assert_eq!(ja4.full.value(), "t13d1516h2_8daaf6152771_e5627efa2ab1");
    assert_eq!(
        ja4.raw.value(),
        "t13d1516h2_002f,0035,009c,009d,1301,1302,1303,c013,c014,c02b,c02c,c02f,c030,cca8,cca9_0005,000a,000b,000d,0012,0015,0017,001b,0023,002b,002d,0033,4469,ff01_0403,0804,0401,0503,0805,0501,0806,0601"
    );

    // Test that cipher suites are sorted and properly formatted
    assert!(ja4.ja4_b.contains("002f"));
    assert!(ja4.ja4_b.contains("1301"));

    // Test that extensions exclude SNI (0x0000) and ALPN (0x0010)
    assert!(!ja4.ja4_c.contains("0000"));
    assert!(!ja4.ja4_c.contains("0010"));

    // Test that signature algorithms are included
    assert!(ja4.ja4_c.contains("0403"));

    // Test hash lengths (should be 12 characters) - use the new enum structure
    let parts: Vec<&str> = ja4.full.value().split('_').collect();
    assert!(parts.len() >= 3, "JA4 should have at least 3 parts separated by underscores");
    assert_eq!(parts[1].len(), 12, "Second JA4 hash part should be 12 characters");
    assert_eq!(parts[2].len(), 12, "Third JA4 hash part should be 12 characters");
}

#[test]
fn test_ja4_original_order() {
    let sig = create_test_signature();
    let ja4_sorted = sig.generate_ja4();
    let ja4_original = sig.generate_ja4_original();

    // JA4_original should differ from JA4 in both cipher and extension order
    assert_ne!(ja4_original.raw.value(), ja4_sorted.raw.value());
    assert_eq!(
        ja4_original.raw.value().split('_').next(),
        ja4_sorted.raw.value().split('_').next()
    ); // Same JA4_a

    // JA4_b should be different due to cipher order (original vs sorted)
    assert_ne!(
        ja4_original.raw.value().split('_').nth(1),
        ja4_sorted.raw.value().split('_').nth(1)
    ); // Different JA4_b

    // JA4_c should be different due to extension order and SNI/ALPN inclusion
    assert_ne!(
        ja4_original.raw.value().split('_').nth(2),
        ja4_sorted.raw.value().split('_').nth(2)
    );

    // JA4_original should include SNI (0000) and ALPN (0010)
    assert!(ja4_original.raw.value().contains("0000")); // SNI
    assert!(ja4_original.raw.value().contains("0010")); // ALPN

    // JA4 (sorted) should NOT include SNI and ALPN
    assert!(!ja4_sorted.raw.value().contains("0000")); // SNI
    assert!(!ja4_sorted.raw.value().contains("0010")); // ALPN
}

/// Adds GREASE (RFC 8701) to each list, as browsers do.
fn add_grease(sig: &mut ClientHello) {
    sig.cipher_suites.insert(0, 0x0a0a);
    sig.extensions.insert(0, 0x1a1a);
    sig.extensions.push(0xfafa);
    sig.signature_algorithms.insert(0, 0x2a2a);
}

#[test]
fn test_grease_does_not_change_the_ja4() {
    let mut sig = create_test_signature();
    let (ja4, original) = (sig.generate_ja4(), sig.generate_ja4_original());
    add_grease(&mut sig);

    assert_eq!(sig.generate_ja4().full.value(), ja4.full.value());
    assert_eq!(sig.generate_ja4().raw.value(), ja4.raw.value());
    assert_eq!(sig.generate_ja4_original().full.value(), original.full.value());
    assert_eq!(sig.generate_ja4_original().raw.value(), original.raw.value());
}

/// Browsers change the order of the extensions in each connection.
#[test]
fn test_order_does_not_change_the_ja4() {
    let mut sig = create_test_signature();
    let ja4 = sig.generate_ja4();
    sig.cipher_suites.reverse();
    sig.extensions.reverse();

    assert_eq!(sig.generate_ja4().full.value(), ja4.full.value());
    assert_eq!(sig.generate_ja4().raw.value(), ja4.raw.value());
}

/// Every rule and example of "ALPN Extension Value" in the JA4 specification.
#[test]
fn test_alpn_indicator() {
    let mut sig = create_test_signature();
    let cases: [(&[u8], &str); 18] = [
        (b"h2", "h2"),
        (b"http/1.1", "h1"),
        (b"H3", "H3"),
        (b"", "00"),
        // One character is the first and the last.
        (b"h", "hh"),
        (b"1", "11"),
        // The first or the last byte is not a letter or digit: hexadecimal of the value.
        (b"\xab", "ab"),
        (b"\x20", "20"),
        (b"\xab\xcd", "ad"),
        (b"\x20\x61", "21"),
        (b"\x30\xab", "3b"),
        (b"\x61\x20", "60"),
        (b"\x30\x31\xab\xcd", "3d"),
        (b"\x30\xab\xcd\x31", "01"),
        // Not in the examples: printable, but not a letter or digit.
        (b"h2-", "6d"),
        (b"-h2", "22"),
        (b"@A", "41"),
        (b"a{", "6b"),
    ];
    for (alpn, expected) in cases {
        sig.alpn = Some(alpn.to_vec());
        assert_eq!(sig.generate_ja4().ja4_a, format!("t13d1516{expected}"), "{alpn:?}");
    }
    sig.alpn = None;
    assert_eq!(sig.generate_ja4().ja4_a, "t13d151600");
}

#[test]
fn test_sni_indicator() {
    let mut sig = create_test_signature();
    assert!(sig.extensions.contains(&0x0000));
    assert!(sig.generate_ja4().ja4_a.contains('d'));

    // Hostname parse failure must not flip SNI: FoxIO keys on extension 0x0000
    sig.sni = None;
    assert!(sig.generate_ja4().ja4_a.contains('d'));

    sig.extensions.retain(|&ext| ext != 0x0000);
    assert!(sig.generate_ja4().ja4_a.contains('i'));
}

#[test]
fn test_no_signature_algorithms() {
    let mut sig = create_test_signature();
    sig.signature_algorithms.clear();

    let ja4 = sig.generate_ja4();

    // Should not end with underscore when no signature algorithms
    assert!(!ja4.ja4_c.ends_with('_'));
    assert!(!ja4.raw.value().contains("__"));
}

#[test]
fn test_tls_version_display() {
    assert_eq!(format!("{}", TlsVersion::V1_0), "10");
    assert_eq!(format!("{}", TlsVersion::V1_1), "11");
    assert_eq!(format!("{}", TlsVersion::V1_2), "12");
    assert_eq!(format!("{}", TlsVersion::V1_3), "13");
    assert_eq!(format!("{}", TlsVersion::Ssl3_0), "s3");
    assert_eq!(format!("{}", TlsVersion::Ssl2_0), "s2");
    assert_eq!(format!("{}", TlsVersion::Unknown(0x0305)), "00");

    assert_eq!(TlsVersion::V1_0.label(), "1.0");
    assert_eq!(TlsVersion::V1_1.label(), "1.1");
    assert_eq!(TlsVersion::V1_2.label(), "1.2");
    assert_eq!(TlsVersion::V1_3.label(), "1.3");
    assert_eq!(TlsVersion::Ssl3_0.label(), "ssl3");
    assert_eq!(TlsVersion::Ssl2_0.label(), "ssl2");
    assert_eq!(TlsVersion::Unknown(0x0305).label(), "00");
}

#[test]
fn test_ssl_version_in_ja4() {
    // Test that SSL 3.0 appears correctly in JA4 fingerprint
    let mut signature = create_test_signature();
    signature.version = TlsVersion::Ssl3_0;

    let ja4 = signature.generate_ja4();
    let ja4_string = ja4.full.value();

    // Should start with "ts3d" (t=TLS, s3=SSL3.0, d=SNI present)
    assert!(
        ja4_string.starts_with("ts3d"),
        "JA4 should start with 'ts3d' for SSL 3.0, got: {ja4_string}"
    );
}

#[test]
fn test_hash12_function() {
    let input = "test_string";
    let hash = hash12(input);
    assert_eq!(hash.len(), 12);

    // Same input should produce same hash
    assert_eq!(hash12(input), hash12(input));

    // Different input should produce different hash
    assert_ne!(hash12("different"), hash12(input));
}

#[test]
fn test_hash12_matches_foxio_vectors() {
    assert_eq!(hash12("551d0f,551d25,551d11"), "aae71e8db6d7");
    assert_eq!(hash12(""), "000000000000");
}

#[test]
fn test_empty_ciphers_and_extensions_hash_to_zeros() {
    let sig = ClientHello {
        version: TlsVersion::V1_3,
        cipher_suites: vec![],
        extensions: vec![],
        elliptic_curves: vec![],
        elliptic_curve_point_formats: vec![],
        signature_algorithms: vec![],
        sni: None,
        malformed: vec![],
        alpn: None,
    };

    let ja4 = sig.generate_ja4();
    assert_eq!(ja4.full.value(), "t13i000000_000000000000_000000000000");
}

#[test]
fn test_ja4_c_keeps_underscore_when_extensions_empty() {
    let sig = ClientHello {
        version: TlsVersion::V1_3,
        cipher_suites: vec![],
        extensions: vec![],
        elliptic_curves: vec![],
        elliptic_curve_point_formats: vec![],
        signature_algorithms: vec![0x0403],
        sni: None,
        malformed: vec![],
        alpn: None,
    };

    let ja4 = sig.generate_ja4();
    assert_eq!(ja4.ja4_c, "_0403");
}

#[test]
fn test_cipher_extension_count_limits() {
    let mut sig = create_test_signature();

    // Test with more than 99 ciphers
    sig.cipher_suites = (0..150).map(|i| i as u16).collect();
    let ja4 = sig.generate_ja4();

    // JA4_a format: protocol(1) + version(2) + sni(1) + cipher_count(2) + extension_count(2) + alpn_first(1) + alpn_last(1)
    // Example: "t13d9999h2" = t + 13 + d + 99 + 99 + h + 2
    let cipher_count = ja4.ja4_a.get(4..6); // positions 4-5 for cipher count
    assert_eq!(cipher_count, Some("99"));

    // Test with more than 99 extensions
    sig.extensions = (0..200).map(|i| i as u16).collect();
    let ja4 = sig.generate_ja4();

    // Should be limited to 99
    let ext_count = ja4.ja4_a.get(6..8); // positions 6-7 for extension count
    assert_eq!(ext_count, Some("99"));
}

#[test]
fn test_ja4_format_consistency() {
    let sig = create_test_signature();
    let ja4_sorted = sig.generate_ja4();
    let ja4_original = sig.generate_ja4_original();

    // JA4 hash should have exactly 2 underscores (ja4_a_ja4_b_hash_ja4_c_hash)
    assert_eq!(ja4_sorted.full.value().matches('_').count(), 2);
    assert_eq!(ja4_original.full.value().matches('_').count(), 2);

    // JA4 full format can have more underscores due to internal structure (extensions_sig_algs)
    // The main structure should be ja4_a_ja4_b_ja4_c where ja4_c might contain internal underscores
    let ja4_full_parts: Vec<&str> = ja4_sorted.raw.value().split('_').collect();
    let ja4_original_full_parts: Vec<&str> = ja4_original.raw.value().split('_').collect();

    // Should have at least 3 parts: ja4_a, ja4_b, and ja4_c (which might contain more underscores)
    assert!(ja4_full_parts.len() >= 3);
    assert!(ja4_original_full_parts.len() >= 3);

    // All parts should start with the same JA4_a
    assert!(ja4_sorted.full.value().starts_with(&ja4_sorted.ja4_a));
    assert!(ja4_sorted.raw.value().starts_with(&ja4_sorted.ja4_a));
    assert!(ja4_original.raw.value().starts_with(&ja4_original.ja4_a));
    assert!(ja4_original.full.value().starts_with(&ja4_original.ja4_a));

    // First parts should be identical (ja4_a)
    assert_eq!(ja4_full_parts[0], ja4_original_full_parts[0]);

    // JA4 vs JA4_original differences:
    // - JA4 uses sorted cipher suites, JA4_original uses original order
    // - JA4 excludes SNI/ALPN and sorts extensions, JA4_original includes SNI/ALPN in original order

    // Verify JA4 (sorted) excludes SNI/ALPN
    assert!(!ja4_sorted.raw.value().contains("0000")); // No SNI
    assert!(!ja4_sorted.raw.value().contains("0010")); // No ALPN

    // Verify JA4_original includes SNI/ALPN
    assert!(ja4_original.raw.value().contains("0000")); // Has SNI
    assert!(ja4_original.raw.value().contains("0010")); // Has ALPN
}

#[test]
fn test_known_ja4_comparison() {
    let sig = ClientHello {
        version: TlsVersion::V1_3,
        cipher_suites: vec![
            0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013, 0xc014,
            0x009c, 0x009d, 0x002f, 0x0035,
        ],
        extensions: vec![
            0x0000, 0x0017, 0x0018, 0xff01, 0x000a, 0x000b, 0x0023, 0x0010, 0x000d, 0x0012, 0x0033,
            0x002b, 0x002d, 0x0015, 0x001b, 0x001c,
        ],
        elliptic_curves: vec![0x001d, 0x0017, 0x0018, 0x0019],
        elliptic_curve_point_formats: vec![0x00],
        signature_algorithms: vec![0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601],
        sni: Some("example.com".to_string()),
        malformed: vec![],
        alpn: Some(b"h2".to_vec()),
    };

    let ja4_original = sig.generate_ja4_original();

    // Expected JA4_ro (original order with SNI/ALPN)
    let expected_ja4_ro = "t13d1516h2_1301,1302,1303,c02b,c02f,c02c,c030,cca9,cca8,c013,c014,009c,009d,002f,0035_0000,0017,0018,ff01,000a,000b,0023,0010,000d,0012,0033,002b,002d,0015,001b,001c_0403,0804,0401,0503,0805,0501,0806,0601";

    // This should now match exactly
    assert_eq!(ja4_original.raw.value(), expected_ja4_ro);
}

#[test]
fn test_captured_traffic_ja4() {
    // Test with captured traffic data from a real browser
    let sig = ClientHello {
        version: TlsVersion::V1_3,
        cipher_suites: vec![
            0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013, 0xc014,
            0x009c, 0x009d, 0x002f, 0x0035,
        ],
        // First packet: 0012,000d,000b,ff01,0000,0023,001b,44cd,fe0d,0033,0005,0010,000a,002d,0017,002b
        extensions: vec![
            0x0012, 0x000d, 0x000b, 0xff01, 0x0000, 0x0023, 0x001b, 0x44cd, 0xfe0d, 0x0033, 0x0005,
            0x0010, 0x000a, 0x002d, 0x0017, 0x002b,
        ],
        elliptic_curves: vec![0x001d, 0x0017, 0x0018, 0x0019],
        elliptic_curve_point_formats: vec![0x00],
        signature_algorithms: vec![0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601],
        sni: Some("example.com".to_string()),
        malformed: vec![],
        alpn: Some(b"h2".to_vec()),
    };

    let ja4_sorted = sig.generate_ja4();
    let ja4_original = sig.generate_ja4_original();

    // Verify the JA4_a part is correct
    assert_eq!(ja4_sorted.ja4_a, "t13d1516h2");
    assert_eq!(ja4_original.ja4_a, "t13d1516h2");

    // Verify JA4_ro uses original order and includes SNI/ALPN
    let expected_ja4_ro = "t13d1516h2_1301,1302,1303,c02b,c02f,c02c,c030,cca9,cca8,c013,c014,009c,009d,002f,0035_0012,000d,000b,ff01,0000,0023,001b,44cd,fe0d,0033,0005,0010,000a,002d,0017,002b_0403,0804,0401,0503,0805,0501,0806,0601";
    assert_eq!(ja4_original.raw.value(), expected_ja4_ro);

    // Verify JA4_r excludes SNI and ALPN and sorts extensions
    assert!(!ja4_sorted.raw.value().contains("0000")); // No SNI
    assert!(!ja4_sorted.raw.value().contains("0010")); // No ALPN

    // Verify JA4_ro includes SNI and ALPN in original order
    assert!(ja4_original.raw.value().contains("0000")); // Has SNI
    assert!(ja4_original.raw.value().contains("0010")); // Has ALPN
}

#[cfg(feature = "stable-v1")]
#[test]
fn test_s1_session_extensions_is_sorted() {
    let mut sorted = S1_SESSION_EXTENSIONS.to_vec();
    sorted.sort_unstable();
    sorted.dedup();
    assert_eq!(S1_SESSION_EXTENSIONS, sorted.as_slice());
}

#[cfg(feature = "stable-v1")]
#[test]
fn test_s1_session_extensions_cover_session_types() {
    for (id, name) in [
        (0x0015, "padding"),
        (0x0023, "session_ticket"),
        (0x0029, "pre_shared_key"),
        (0x002a, "early_data"),
    ] {
        assert!(
            S1_SESSION_EXTENSIONS.contains(&id),
            "{name} ({id:#06x}) must stay in S1_SESSION_EXTENSIONS"
        );
    }
    assert_eq!(
        S1_SESSION_EXTENSIONS.len(),
        4,
        "adding an ID to the s1 denylist is a breaking s1 bump"
    );
}

#[cfg(feature = "stable-v1")]
#[test]
fn test_s1_session_extensions_hold_unevidenced_types() {
    for (id, name) in [
        (0x002c, "cookie"),
        (0x002d, "psk_key_exchange_modes"),
        (0x0019, "cached_info"),
        (0x0020, "ticket_pinning"),
        (0x003a, "ticket_request"),
    ] {
        assert!(
            !S1_SESSION_EXTENSIONS.contains(&id),
            "{name} ({id:#06x}) needs a capture that splits a key before s1 drops it"
        );
    }
}

#[cfg(feature = "stable-v1")]
#[test]
fn test_s1_session_extensions_hold_no_capability_types() {
    for (id, name) in [
        (0x0000, "server_name"),
        (0x000d, "signature_algorithms"),
        (0x0010, "alpn"),
        (0x001b, "compress_certificate"),
        (0x002b, "supported_versions"),
        (0x0033, "key_share"),
        (0x44cd, "alps"),
        (0xfe0d, "ech"),
    ] {
        assert!(
            !S1_SESSION_EXTENSIONS.contains(&id),
            "{name} ({id:#06x}) is a capability type and must not be dropped by s1"
        );
    }
}

#[cfg(feature = "stable-v1")]
#[test]
fn test_ja4_s1_drops_session_types() {
    let sig = create_test_signature();
    let ja4 = sig.generate_ja4();
    let s1 = sig.generate_ja4_stable_v1();

    assert_ne!(s1.ja4_a, ja4.ja4_a);
    assert!(!s1.raw.value().contains("0015"));
    assert!(!s1.raw.value().contains("0023"));
    // psk_key_exchange_modes is a candidate, not on the list: still hashed
    assert!(s1.raw.value().contains("002d"));
    assert!(s1.raw.value().contains("000d"));
    assert!(s1.raw.value().contains("002b"));
    assert_ne!(s1.full.value(), ja4.full.value());
}

#[cfg(feature = "stable-v1")]
#[test]
fn test_ja4_s1_keeps_unknown_id() {
    let mut sig = create_test_signature();
    let baseline = sig.generate_ja4_stable_v1();

    sig.extensions.push(0xbeef);
    let with_unknown = sig.generate_ja4_stable_v1();

    assert_ne!(with_unknown.full.value(), baseline.full.value());
    assert!(with_unknown.raw.value().contains("beef"));
    assert_ne!(with_unknown.ja4_a, baseline.ja4_a);
}

#[cfg(feature = "stable-v1")]
#[test]
fn test_grease_does_not_change_the_ja4_s1() {
    let mut sig = create_test_signature();
    let baseline = sig.generate_ja4_stable_v1();

    add_grease(&mut sig);
    let with_grease = sig.generate_ja4_stable_v1();

    assert_eq!(with_grease.full.value(), baseline.full.value());
    assert_eq!(with_grease.raw.value(), baseline.raw.value());
}

#[cfg(feature = "stable-v1")]
#[test]
fn test_order_does_not_change_the_ja4_s1() {
    let mut sig = create_test_signature();
    let baseline = sig.generate_ja4_stable_v1();
    sig.cipher_suites.reverse();
    sig.extensions.reverse();

    assert_eq!(sig.generate_ja4_stable_v1().full.value(), baseline.full.value());
    assert_eq!(sig.generate_ja4_stable_v1().raw.value(), baseline.raw.value());
}

#[cfg(feature = "stable-v1")]
#[test]
fn test_ja4_s1_capability_id_counts() {
    let mut sig = create_test_signature();
    sig.extensions.retain(|&e| e != 0x001c);
    let without = sig.generate_ja4_stable_v1();

    sig.extensions.push(0x001c);
    let with = sig.generate_ja4_stable_v1();

    assert_ne!(with.full.value(), without.full.value());
    assert_ne!(with.ja4_a, without.ja4_a);
}

#[cfg(feature = "stable-v1")]
#[test]
fn test_ja4_s1_session_collapse() {
    let mut fresh = create_test_signature();
    fresh
        .extensions
        .retain(|&e| !matches!(e, 0x0015 | 0x0023 | 0x0029 | 0x002a));

    let mut resumed = fresh.clone();
    resumed.extensions.extend([0x0023, 0x0029, 0x002a, 0x0015]);

    let s1_fresh = fresh.generate_ja4_stable_v1();
    let s1_resumed = resumed.generate_ja4_stable_v1();
    assert_eq!(s1_fresh.full.value(), s1_resumed.full.value());
    assert_eq!(s1_fresh.raw.value(), s1_resumed.raw.value());
    assert_ne!(fresh.generate_ja4().full.value(), resumed.generate_ja4().full.value());
}

#[cfg(feature = "stable-v1")]
#[test]
fn test_ja4_s1_alpn_and_sni_still_distinguish() {
    let mut sig = create_test_signature();
    let h2 = sig.generate_ja4_stable_v1();

    sig.alpn = Some(b"http/1.1".to_vec());
    let h1 = sig.generate_ja4_stable_v1();
    assert_ne!(h2.ja4_a, h1.ja4_a);
    assert!(h2.ja4_a.contains("h2"));
    assert!(h1.ja4_a.contains("h1"));

    sig.alpn = Some(b"h2".to_vec());
    sig.extensions.retain(|&e| e != 0x0000);
    let no_sni = sig.generate_ja4_stable_v1();
    assert!(h2.ja4_a.contains('d'));
    assert!(no_sni.ja4_a.contains('i'));
}

#[cfg(feature = "stable-v1")]
#[test]
fn test_ja4_stable_uses_stable_enum_variants() {
    let sig = create_test_signature();
    let ja4_stable = sig.generate_ja4_stable_v1();

    assert_eq!(ja4_stable.full.variant_name(), "ja4_s1");
    assert_eq!(ja4_stable.raw.variant_name(), "ja4_rs1");

    let ja4 = sig.generate_ja4();
    assert_eq!(ja4.full.variant_name(), "ja4");
    assert_eq!(ja4.raw.variant_name(), "ja4_r");
}

#[cfg(feature = "stable-v1")]
#[test]
fn test_ja4_s1_matches_ja4_without_session_types() {
    let mut sig = create_test_signature();
    sig.extensions
        .retain(|e| !S1_SESSION_EXTENSIONS.contains(e));

    let ja4 = sig.generate_ja4();
    let s1 = sig.generate_ja4_stable_v1();

    assert_eq!(ja4.full.value(), s1.full.value());
    assert_eq!(ja4.raw.value(), s1.raw.value());
}

#[test]
fn test_ja4_to_string_is_the_whole_fingerprint() {
    let sig = create_test_signature();
    for ja4 in [sig.generate_ja4(), sig.generate_ja4_original()] {
        assert_eq!(ja4.to_string(), ja4.full.value());
        assert_eq!(ja4.raw.value(), format!("{}_{}_{}", ja4.ja4_a, ja4.ja4_b, ja4.ja4_c));
    }
}

#[cfg(feature = "stable-v1")]
fn via_prefilter(sig: &ClientHello, extra: &[u16]) -> Ja4 {
    let mut custom = sig.clone();
    custom
        .extensions
        .retain(|id| !extra.contains(id) && !S1_SESSION_EXTENSIONS.contains(id));
    custom.generate_ja4()
}

#[cfg(feature = "stable-v1")]
#[test]
fn test_ja4_s1_excluding_empty_is_canonical() {
    let sig = create_test_signature();
    let canonical = sig.generate_ja4_stable_v1();
    let with_empty = sig.generate_ja4_stable_v1_excluding(&[]);

    assert_eq!(with_empty.full.value(), canonical.full.value());
    assert_eq!(with_empty.raw.value(), canonical.raw.value());
    assert_eq!(with_empty.full.variant_name(), "ja4_s1");
    assert_eq!(with_empty.raw.variant_name(), "ja4_rs1");
}

#[cfg(feature = "stable-v1")]
#[test]
fn test_ja4_s1_excluding_drops_unknown_id() {
    let mut sig = create_test_signature();
    sig.extensions.push(0xbeef);
    let canonical = sig.generate_ja4_stable_v1();
    let excluded = sig.generate_ja4_stable_v1_excluding(&[0xbeef]);

    assert_ne!(excluded.full.value(), canonical.full.value());
    assert!(canonical.raw.value().contains("beef"));
    assert!(!excluded.raw.value().contains("beef"));
    assert_ne!(excluded.ja4_a, canonical.ja4_a);
}

#[cfg(feature = "stable-v1")]
#[test]
fn test_ja4_s1_excluding_canonical_id_is_noop() {
    let sig = create_test_signature();
    let canonical = sig.generate_ja4_stable_v1();
    let with_padding = sig.generate_ja4_stable_v1_excluding(&[0x0015]);

    assert_eq!(with_padding.full.value(), canonical.full.value());
    assert_eq!(with_padding.raw.value(), canonical.raw.value());
}

#[cfg(feature = "stable-v1")]
#[test]
fn test_ja4_s1_excluding_cannot_resurrect_session_type() {
    let sig = create_test_signature();
    assert!(sig.extensions.contains(&0x0015));
    let with_padding = sig.generate_ja4_stable_v1_excluding(&[0x0015]);

    assert!(!with_padding.raw.value().contains("0015"));
    assert_eq!(with_padding.full.value(), sig.generate_ja4_stable_v1().full.value());
}

#[cfg(feature = "stable-v1")]
#[test]
fn test_ja4_s1_excluding_ignores_order_and_duplicates() {
    let mut sig = create_test_signature();
    sig.extensions.extend([0xbeef, 0x0aaa]);
    let once = sig.generate_ja4_stable_v1_excluding(&[0xbeef, 0x0aaa]);
    let messy = sig.generate_ja4_stable_v1_excluding(&[0xbeef, 0x0aaa, 0xbeef]);

    assert_eq!(once.full.value(), messy.full.value());
    assert_eq!(once.raw.value(), messy.raw.value());
}

#[cfg(feature = "stable-v1")]
#[test]
fn test_ja4_s1_excluding_collapses_flipping_id() {
    let fresh = create_test_signature();
    let mut resumed = create_test_signature();
    resumed.extensions.push(0xbeef);

    assert_ne!(
        fresh.generate_ja4_stable_v1().full.value(),
        resumed.generate_ja4_stable_v1().full.value()
    );

    let excluded = [0xbeef];
    assert_eq!(
        fresh
            .generate_ja4_stable_v1_excluding(&excluded)
            .full
            .value(),
        resumed
            .generate_ja4_stable_v1_excluding(&excluded)
            .full
            .value()
    );
    assert_eq!(
        fresh
            .generate_ja4_stable_v1_excluding(&excluded)
            .full
            .value(),
        fresh.generate_ja4_stable_v1().full.value()
    );
}

#[cfg(feature = "stable-v1")]
#[test]
fn test_ja4_s1_excluding_matches_prefilter_ja4_value() {
    let mut sig = create_test_signature();
    sig.extensions.push(0xbeef);
    let excluded = [0xbeef];
    let with_excluded = sig.generate_ja4_stable_v1_excluding(&excluded);
    let emulated = via_prefilter(&sig, &excluded);

    assert_eq!(with_excluded.full.value(), emulated.full.value());
    assert_eq!(with_excluded.raw.value(), emulated.raw.value());
    assert_eq!(with_excluded.full.variant_name(), "ja4_s1");
    assert_eq!(emulated.full.variant_name(), "ja4");
}
