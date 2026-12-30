//! JA4 of unusual and broken ClientHellos.
//!
//! The expected JA4 come from the JA4 specification, computed from what each ClientHello is built
//! with, and are the ones that tshark 4.2.2 gives. Where tshark does not follow the specification,
//! the test says so.

use huginn_net_tls::tls_process::parse_tls_client_hello;
use huginn_net_tls::{
    ClientHello, HuginnNetTlsError, Malformed, ObservableTlsPackage, Parsed, TlsClientHelloReader,
    TlsClientOutput, TlsFlows, process_ipv4_packet, process_tls_ipv4, process_tls_ipv6,
};
use pnet::packet::ip::IpNextHeaderProtocols;
use pnet::packet::ipv4::{Ipv4Packet, MutableIpv4Packet};
use pnet::packet::ipv6::{Ipv6Packet, MutableIpv6Packet};
use pnet::packet::tcp::{MutableTcpPacket, TcpFlags};

const RECORD_HEADER: usize = 5;
const SEQUENCE: u32 = 1000;

/// `data` after its length, in one byte.
fn vec8(data: &[u8]) -> Vec<u8> {
    let len = u8::try_from(data.len()).unwrap_or_else(|e| panic!("too long: {e}"));
    [&[len], data].concat()
}

/// `data` after its length, in two bytes.
fn vec16(data: &[u8]) -> Vec<u8> {
    let len = u16::try_from(data.len()).unwrap_or_else(|e| panic!("too long: {e}"));
    [&len.to_be_bytes(), data].concat()
}

fn list(values: &[u16]) -> Vec<u8> {
    values.iter().flat_map(|v| v.to_be_bytes()).collect()
}

fn extension(kind: u16, content: &[u8]) -> Vec<u8> {
    [&kind.to_be_bytes()[..], &vec16(content)].concat()
}

fn server_name(name: &[u8]) -> Vec<u8> {
    extension(0, &vec16(&[&[0], &vec16(name)[..]].concat()))
}

fn alpn(names: &[&[u8]]) -> Vec<u8> {
    let names: Vec<u8> = names.iter().flat_map(|name| vec8(name)).collect();
    extension(16, &vec16(&names))
}

fn supported_groups() -> Vec<u8> {
    extension(10, &vec16(&list(&[29, 23])))
}

fn signature_algorithms() -> Vec<u8> {
    extension(13, &vec16(&list(&[0x0403, 0x0804, 0x0401])))
}

fn supported_versions() -> Vec<u8> {
    extension(43, &vec8(&list(&[0x0304, 0x0303])))
}

/// The parts of a ClientHello before its extensions.
struct Start<'a> {
    version: u16,
    session_id: &'a [u8],
    ciphers: &'a [u8],
    compression: &'a [u8],
}

/// 0x1301, 0x1302 and 0xc02b.
const CIPHERS: [u8; 6] = [0x13, 0x01, 0x13, 0x02, 0xc0, 0x2b];

const START: Start<'static> =
    Start { version: 0x0303, session_id: &[0; 32], ciphers: &CIPHERS, compression: &[0] };

impl Start<'_> {
    /// The record of the ClientHello, that ends in `end`: the extensions with their length.
    fn ending_in(&self, end: &[u8]) -> Vec<u8> {
        let body = [
            &self.version.to_be_bytes()[..],
            &[0; 32],
            &vec8(self.session_id),
            &vec16(self.ciphers),
            &vec8(self.compression),
            end,
        ]
        .concat();
        // The length of the message has three bytes, and here the first one is 0.
        let message = [&[0x01, 0x00][..], &vec16(&body)].concat();
        [&[0x16, 0x03, 0x01][..], &vec16(&message)].concat()
    }

    /// The record with the usual extensions.
    fn record(&self) -> Vec<u8> {
        self.ending_in(&vec16(&usual_extensions().concat()))
    }
}

fn usual_extensions() -> [Vec<u8>; 5] {
    [
        server_name(b"example.com"),
        supported_groups(),
        signature_algorithms(),
        alpn(&[b"h2"]),
        supported_versions(),
    ]
}

fn client_hello_ending_in(end: &[u8]) -> Vec<u8> {
    START.ending_in(end)
}

fn client_hello(extensions: &[Vec<u8>]) -> Vec<u8> {
    client_hello_ending_in(&vec16(&extensions.concat()))
}

/// The ClientHello with `third` between the usual extensions.
fn with_extension(third: Vec<u8>) -> Vec<u8> {
    client_hello(&[
        server_name(b"example.com"),
        supported_groups(),
        third,
        signature_algorithms(),
        alpn(&[b"h2", b"http/1.1"]),
        supported_versions(),
    ])
}

fn whole(record: &[u8]) -> ClientHello {
    match parse_tls_client_hello(record) {
        Ok(Parsed::Complete(signature)) => signature,
        other => panic!("ClientHello not read: {other:?}"),
    }
}

fn ja4(record: &[u8]) -> String {
    whole(record).generate_ja4().full.value().to_string()
}

/// The content of these extensions is not what their RFC says. JA4 only has their type.
#[test]
fn test_extension_with_broken_content_does_not_hide_the_others() {
    let cases: [(u16, &[u8], &str); 14] = [
        // renegotiation_info
        (0xff01, &[], "t13d0306h2_5559582ccdc4_702fbad08a02"),
        // extended_master_secret
        (23, &[0], "t13d0306h2_5559582ccdc4_719cb00056bf"),
        // encrypt_then_mac
        (22, &[0], "t13d0306h2_5559582ccdc4_c0a443e659af"),
        // next_protocol_negotiation
        (13172, b"\x02h2", "t13d0306h2_5559582ccdc4_e39e646cce24"),
        // max_fragment_length
        (1, &[], "t13d0306h2_5559582ccdc4_462f34c47f88"),
        // ec_point_formats
        (11, &[], "t13d0306h2_5559582ccdc4_0d385148b956"),
        // heartbeat
        (15, &[], "t13d0306h2_5559582ccdc4_550c428769ef"),
        // record_size_limit
        (28, &[], "t13d0306h2_5559582ccdc4_aa5795abeb32"),
        // early_data
        (42, &[0], "t13d0306h2_5559582ccdc4_84a1690e9691"),
        // psk_key_exchange_modes
        (45, &[], "t13d0306h2_5559582ccdc4_c959eabeb08b"),
        // oid_filters
        (48, &[], "t13d0306h2_5559582ccdc4_7c5a14eb950f"),
        // post_handshake_auth
        (49, &[0], "t13d0306h2_5559582ccdc4_264c9c665863"),
        // encrypted_server_name
        (0xffce, &[1, 2, 3], "t13d0306h2_5559582ccdc4_254b967406f0"),
        // status_request
        (5, &[], "t13d0306h2_5559582ccdc4_c1c25a9b5a92"),
    ];
    for (kind, content, expected) in cases {
        let record = with_extension(extension(kind, content));
        assert_eq!(ja4(&record), expected, "extension {kind}");
    }
}

fn malformed(position: usize, content: &[u8]) -> Malformed {
    Malformed { position, content: content.to_vec() }
}

/// The position is the one in `extensions`, which has no GREASE.
#[test]
fn test_position_of_malformed_extensions_does_not_count_grease() {
    let signature = whole(&client_hello(&[
        extension(0x0a0a, &[]),
        extension(0, &[1]),
        extension(0x1a1a, &[0]),
        extension(11, &[2, 0]),
    ]));
    assert_eq!(signature.extensions, [0, 11]);
    assert_eq!(signature.malformed, [malformed(0, &[1]), malformed(1, &[2, 0])]);
}

/// They keep their place in the JA4, and their content as sent.
#[test]
fn test_broken_supported_groups_are_not_hidden() {
    for content in [&[][..], &[0, 3, 0, 29, 0], &[0, 9, 0, 29]] {
        let record = client_hello(&[
            server_name(b"example.com"),
            extension(10, content),
            signature_algorithms(),
            alpn(&[b"h2"]),
            supported_versions(),
        ]);
        assert_eq!(ja4(&record), "t13d0305h2_5559582ccdc4_beb9f91c6f80", "{content:?}");
        let signature = whole(&record);
        assert!(signature.elliptic_curves.is_empty());
        assert_eq!(signature.malformed, [malformed(1, content)], "only the one that is broken");
        assert_eq!(signature.extensions, [0, 10, 13, 16, 43]);
        assert_eq!(signature.sni.as_deref(), Some("example.com"));
    }
}

/// GREASE is 0x?a?a with both digits equal (RFC 8701): 0x1a2a is an extension like any other.
#[test]
fn test_only_grease_is_left_out() {
    assert_eq!(
        ja4(&with_extension(extension(0x3a3a, &[0]))),
        "t13d0305h2_5559582ccdc4_beb9f91c6f80"
    );
    assert_eq!(
        ja4(&with_extension(extension(0x1a2a, &[0]))),
        "t13d0306h2_5559582ccdc4_b8b7bf050783"
    );
    let signature = whole(&with_extension(extension(0x3a3a, &[0])));
    assert_eq!(signature.extensions, [0, 10, 13, 16, 43]);
}

fn with_alpn(extension: Vec<u8>) -> Vec<u8> {
    client_hello(&[
        server_name(b"example.com"),
        supported_groups(),
        signature_algorithms(),
        extension,
        supported_versions(),
    ])
}

/// The rest of the cases are in `test_alpn_indicator`. For `h2-`, tshark gives `h-`.
#[test]
fn test_alpn_is_read_as_bytes() {
    let cases: [(&[&[u8]], &str); 7] = [
        (&[b"h2", b"http/1.1"], "t13d0305h2"),
        (&[b"h", b"h2"], "t13d0305hh"),
        (&[b"\xab\xcd", b"h2"], "t13d0305ad"),
        (&[b"\x0a\x0a", b"h2"], "t13d03050a"),
        (&[b"h2-"], "t13d03056d"),
        (&[b"", b"h2"], "t13d030500"),
        (&[], "t13d030500"),
    ];
    for (names, expected) in cases {
        let (b, c) = ("5559582ccdc4", "beb9f91c6f80");
        assert_eq!(ja4(&with_alpn(alpn(names))), format!("{expected}_{b}_{c}"), "{names:?}");
    }
}

/// What JA4 is made of cannot be read, so there is no fingerprint.
#[test]
fn test_broken_client_hello_is_an_error() {
    let sni = server_name(b"example.com");
    let whole = with_alpn(alpn(&[b"h2"]));
    let mut cut_block = vec![0, 200];
    cut_block.extend_from_slice(&sni);
    let mut longer_than_record = whole;
    longer_than_record[RECORD_HEADER + 3] ^= 1;
    let cases = [
        ("ALPN list cut", with_alpn(extension(16, b"\0\x09\x02h2"))),
        ("ALPN name cut", with_alpn(extension(16, b"\0\x03\x09h2"))),
        ("ALPN without a list", with_alpn(extension(16, &[]))),
        ("signature_algorithms cut", with_extension(extension(13, &[0, 8, 4, 3]))),
        ("signature_algorithms odd", with_extension(extension(13, &[0, 3, 4, 3, 4]))),
        ("supported_versions cut", with_extension(extension(43, &[8, 3, 4]))),
        ("supported_versions without its length", with_extension(extension(43, &[3, 4]))),
        ("supported_versions without a list", with_extension(extension(43, &[]))),
        ("last extension cut", client_hello(&[sni.clone(), vec![0, 43, 0, 9, 8]])),
        ("half an extension header", client_hello(&[sni, vec![0, 43]])),
        ("extensions cut", client_hello_ending_in(&cut_block)),
        ("message longer than its record", longer_than_record),
        ("record without data", vec![0x16, 0x03, 0x01, 0, 0]),
    ];
    for (name, record) in cases {
        match parse_tls_client_hello(&record) {
            Err(HuginnNetTlsError::Parse(_)) => {}
            other => panic!("{name}: {:?}", other),
        }
    }
}

/// RFC 9846 (4.3) forbids it. For the ones that JA4 uses there is no way to know which one counts.
/// The others are counted, each time.
#[test]
fn test_repeated_extension() {
    let usual = usual_extensions();
    for again in [signature_algorithms(), alpn(&[b"http/1.1"]), supported_versions()] {
        let record = client_hello(&[&usual[..], &[again]].concat());
        assert!(matches!(parse_tls_client_hello(&record), Err(HuginnNetTlsError::Parse(_))));
    }
    let record = client_hello(&[&usual[..], &[supported_groups()]].concat());
    assert_eq!(ja4(&record), "t13d0306h2_5559582ccdc4_21179845aa70");
}

/// A ClientHello without extensions is valid in TLS 1.2 (RFC 5246, 7.4.1.2). For the last part of
/// the JA4 tshark gives the hash of nothing.
#[test]
fn test_client_hello_without_extensions_is_read() {
    for end in [&[][..], &[0, 0]] {
        assert_eq!(ja4(&client_hello_ending_in(end)), "t12i030000_5559582ccdc4_000000000000");
    }
}

/// An IPv4 packet to port 443 (no link layer).
fn ipv4(payload: &[u8]) -> Vec<u8> {
    let total = 40usize.saturating_add(payload.len());
    let mut buffer = vec![0; total];
    write_tcp(&mut buffer[20..], payload);
    let mut ip =
        MutableIpv4Packet::new(&mut buffer).unwrap_or_else(|| panic!("too small for IPv4"));
    ip.set_version(4);
    ip.set_header_length(5);
    ip.set_total_length(u16::try_from(total).unwrap_or_else(|e| panic!("too long: {e}")));
    ip.set_next_level_protocol(IpNextHeaderProtocols::Tcp);
    buffer
}

/// The same in IPv6.
fn ipv6(payload: &[u8]) -> Vec<u8> {
    let len = 20usize.saturating_add(payload.len());
    let mut buffer = vec![0; len.saturating_add(40)];
    write_tcp(&mut buffer[40..], payload);
    let mut ip =
        MutableIpv6Packet::new(&mut buffer).unwrap_or_else(|| panic!("too small for IPv6"));
    ip.set_version(6);
    ip.set_payload_length(u16::try_from(len).unwrap_or_else(|e| panic!("too long: {e}")));
    ip.set_next_header(IpNextHeaderProtocols::Tcp);
    buffer
}

fn write_tcp(buffer: &mut [u8], payload: &[u8]) {
    let mut tcp = MutableTcpPacket::new(buffer).unwrap_or_else(|| panic!("too small for TCP"));
    tcp.set_source(50000);
    tcp.set_destination(443);
    tcp.set_sequence(SEQUENCE);
    tcp.set_data_offset(5);
    tcp.set_flags(TcpFlags::PSH | TcpFlags::ACK);
    tcp.set_payload(payload);
}

/// `payload` read as one packet, in IPv4 and in IPv6.
fn one_packet(payload: &[u8]) -> [Result<ObservableTlsPackage, HuginnNetTlsError>; 2] {
    let (v4, v6) = (ipv4(payload), ipv6(payload));
    let v4 = Ipv4Packet::new(&v4).unwrap_or_else(|| panic!("invalid IPv4 packet"));
    let v6 = Ipv6Packet::new(&v6).unwrap_or_else(|| panic!("invalid IPv6 packet"));
    [process_tls_ipv4(&v4), process_tls_ipv6(&v6)]
}

#[test]
fn test_one_packet_gives_the_client_hello_or_the_error() {
    let whole = with_alpn(alpn(&[b"h2"]));
    for result in one_packet(&whole) {
        let hello = result
            .unwrap_or_else(|e| panic!("not read: {e}"))
            .tls_client
            .unwrap_or_else(|| panic!("no ClientHello"));
        assert_eq!(hello.ja4.full.value(), ja4(&whole));
    }
    for result in one_packet(&with_alpn(extension(16, &[]))) {
        assert!(matches!(result, Err(HuginnNetTlsError::Parse(_))));
    }
    for result in one_packet(&whole[..100]) {
        assert!(matches!(result, Err(HuginnNetTlsError::Parse(_))));
    }
    // Not a ClientHello: nothing, and no error.
    for other in [&b""[..], b"GET / HTTP/1.1\r\n", &[0x16, 3, 3, 0, 4, 14, 0, 0, 0]] {
        for result in one_packet(other) {
            assert!(matches!(result, Ok(ObservableTlsPackage { tls_client: None })));
        }
    }
}

/// `payload` in a connection of the analyzer.
fn feed(
    flows: &mut TlsFlows,
    payload: &[u8],
) -> Result<Option<TlsClientOutput>, HuginnNetTlsError> {
    let packet = ipv4(payload);
    let ip = Ipv4Packet::new(&packet).unwrap_or_else(|| panic!("invalid IPv4 packet"));
    process_ipv4_packet(&ip, flows, &[])
}

/// The analyzer counts an error for each `Err`.
#[test]
fn test_broken_client_hello_is_one_error_of_its_connection() {
    let mut flows = TlsFlows::new(10);
    let broken = with_alpn(extension(16, &[]));
    assert!(matches!(feed(&mut flows, &broken), Err(HuginnNetTlsError::Parse(_))));
    // TCP sent it again.
    assert!(matches!(feed(&mut flows, &broken), Ok(None)));
}

/// The results have all that the ClientHello says, also what JA4 does not use.
#[test]
fn test_output_has_the_whole_client_hello() {
    let formats = extension(11, &[1, 0]);
    let record = client_hello(&[server_name(b"example.com"), formats, signature_algorithms()]);
    let output = feed(&mut TlsFlows::new(10), &record)
        .unwrap_or_else(|e| panic!("not read: {e}"))
        .unwrap_or_else(|| panic!("no ClientHello"));
    assert_eq!(output.sig.client_hello.elliptic_curve_point_formats, [0]);
    assert_eq!(output.sig.client_hello, whole(&record));
}

/// The bytes that are not UTF-8 are seen in the results.
#[test]
fn test_names_that_are_not_utf8_are_reported() {
    let record = client_hello(&[
        server_name(b"ex\xffmple"),
        supported_groups(),
        signature_algorithms(),
        alpn(&[b"h\xab"]),
        supported_versions(),
    ]);
    let output = feed(&mut TlsFlows::new(10), &record)
        .unwrap_or_else(|e| panic!("not read: {e}"))
        .unwrap_or_else(|| panic!("no ClientHello"));
    assert_eq!(output.sig.client_hello.sni.as_deref(), Some("ex\\xffmple"));
    assert_eq!(output.sig.client_hello.alpn.as_deref(), Some(&b"h\xab"[..]));
    #[cfg(feature = "json")]
    {
        let json = serde_json::to_value(&output).unwrap_or_else(|e| panic!("no JSON: {e}"));
        assert_eq!(json["sig"]["alpn"], "h\\xab");
    }
    assert_eq!(output.sig.ja4.full.value(), "t13d03056b_5559582ccdc4_beb9f91c6f80");

    let empty = client_hello(&[extension(0, &[]), signature_algorithms()]);
    let signature = whole(&empty);
    assert_eq!(signature.sni, None);
    assert_eq!(signature.malformed, [malformed(0, &[])]);
    assert!(signature.generate_ja4().ja4_a.starts_with("t12d"));
}

/// The JA4 of [`START`] with [`usual_extensions`].
const USUAL_JA4: &str = "t13d0305h2_5559582ccdc4_beb9f91c6f80";

/// The session id has up to 32 bytes, and there can be several compression methods (RFC 5246,
/// 7.4.1.2). A server refuses a list without any, but it is a fingerprint.
#[test]
fn test_session_id_and_compression_do_not_change_the_ja4() {
    assert_eq!(ja4(&START.record()), USUAL_JA4);
    for session_id in [&[][..], &[1], &[1; 32]] {
        assert_eq!(ja4(&Start { session_id, ..START }.record()), USUAL_JA4);
    }
    for compression in [&[][..], &[1, 0], &[7; 255]] {
        assert_eq!(ja4(&Start { compression, ..START }.record()), USUAL_JA4);
    }
    let too_long = Start { session_id: &[1; 33], ..START }.record();
    assert!(matches!(parse_tls_client_hello(&too_long), Err(HuginnNetTlsError::Parse(_))));
}

/// The 16 values of RFC 8701 are left out, and nothing else: signaling and experimental values, and
/// one that comes twice, count.
#[test]
fn test_ciphers() {
    let with = |more: &[u16]| {
        let ciphers = [&CIPHERS[..], &list(more)].concat();
        ja4(&Start { ciphers: &ciphers, ..START }.record())
    };
    for digit in 0..=0x0f {
        let grease = u16::from_be_bytes([digit << 4 | 0x0a; 2]);
        assert_eq!(with(&[grease]), USUAL_JA4, "{grease:04x}");
        let extensions = [&usual_extensions()[..], &[extension(grease, &[0; 3])]].concat();
        assert_eq!(ja4(&client_hello(&extensions)), USUAL_JA4, "{grease:04x}");
    }
    assert_eq!(with(&[0x00ff, 0x5600, 0xfe00, 0xfeff]), "t13d0705h2_9806b201dd57_beb9f91c6f80");
    assert_eq!(with(&[0x1301]), "t13d0405h2_676e1fde1327_beb9f91c6f80");
    assert_eq!(with(&[0x0a1a]), "t13d0405h2_50af39621c21_beb9f91c6f80");

    let odd = Start { ciphers: &CIPHERS[..5], ..START }.record();
    assert!(matches!(parse_tls_client_hello(&odd), Err(HuginnNetTlsError::Parse(_))));
}

/// JA4 has the type of these extensions, not what they list. `signature_algorithms_cert` is not
/// `signature_algorithms`.
#[test]
fn test_lists_that_are_not_in_the_ja4() {
    let with = |more: &[Vec<u8>]| ja4(&client_hello(&[&usual_extensions()[..], more].concat()));
    // key_share and psk_key_exchange_modes, without and with GREASE.
    let (shares, modes) = (list(&[29, 0]), vec8(&[1]));
    let (grease_shares, grease_modes) = (list(&[0x2a2a, 0, 29, 0]), vec8(&[0x0b, 1]));
    for (shares, modes) in [(shares, modes), (grease_shares, grease_modes)] {
        assert_eq!(
            with(&[extension(51, &vec16(&shares)), extension(45, &modes)]),
            "t13d0307h2_5559582ccdc4_f7aa34e29e82"
        );
    }
    assert_eq!(
        with(&[extension(50, &vec16(&list(&[0x1a1a, 0x0601])))]),
        "t13d0306h2_5559582ccdc4_3a5962c55ef6"
    );
}

/// The highest of `supported_versions`, even if it is lower than the version of the ClientHello,
/// which only counts without that extension (RFC 9846, 4.3.1). Unknown versions are `00`.
#[test]
fn test_version_of_the_ja4() {
    let version = |legacy: u16, supported: Option<&[u16]>| {
        let supported = supported.map(|versions| extension(43, &vec8(&list(versions))));
        let extensions = supported.unwrap_or_default();
        let ja4 = ja4(&Start { version: legacy, ..START }.ending_in(&vec16(&extensions)));
        ja4.chars().skip(1).take(2).collect::<String>()
    };
    for (legacy, expected) in [
        (0x0002, "s2"),
        (0x0300, "s3"),
        (0x0301, "10"),
        (0x0302, "11"),
        (0x0303, "12"),
        (0x0304, "13"),
        (0x0305, "00"),
    ] {
        assert_eq!(version(legacy, None), expected, "{legacy:04x}");
    }
    let cases: [(&[u16], &str); 6] = [
        (&[0x0303, 0x0304], "13"),
        (&[0x0304, 0x0303, 0x0302, 0x0301, 0x0300], "13"),
        (&[0x0301, 0x0302], "11"),
        (&[0xfafa, 0x0304], "13"),
        (&[0x8a8a, 0x0303], "12"),
        (&[0x0305, 0x0304], "00"),
    ];
    for (supported, expected) in cases {
        assert_eq!(version(0x0303, Some(supported)), expected, "{supported:04x?}");
    }
}

/// They can come in any order (RFC 9846, 4.3), and are at most `99` in the JA4.
#[test]
fn test_order_and_number_of_extensions() {
    let mut extensions = usual_extensions().to_vec();
    extensions.reverse();
    assert_eq!(ja4(&client_hello(&extensions)), USUAL_JA4);
    extensions.extend((1000..1115).map(|kind| extension(kind, &[])));
    assert_eq!(ja4(&client_hello(&extensions)), "t13d0399h2_5559582ccdc4_46aef60aef64");
}

/// The other names do not have the host (RFC 6066, 3), and a list that is cut off is reported as
/// sent. The JA4 only says that there is a `server_name`.
#[test]
fn test_sni_is_the_name_of_the_host() {
    let name = |kind: u8, name: &[u8]| [&[kind][..], &vec16(name)].concat();
    let (host, other) = (name(0, b"example.com"), name(7, b"other"));
    let cut = [&other[..], &host[..5]].concat();
    for (names, expected, broken) in [
        ([&other[..], &host].concat(), Some("example.com"), vec![]),
        ([&host[..], &other].concat(), Some("example.com"), vec![]),
        (other.clone(), None, vec![]),
        (cut.clone(), None, vec![malformed(0, &vec16(&cut))]),
    ] {
        let [_, extensions @ ..] = usual_extensions();
        let record = client_hello(&[&[extension(0, &vec16(&names))][..], &extensions[..]].concat());
        let signature = whole(&record);
        assert_eq!(signature.sni.as_deref(), expected, "{names:?}");
        assert_eq!(signature.malformed, broken, "{names:?}");
        assert_eq!(ja4(&record), USUAL_JA4);
    }
}

/// Other data can follow in the packet, and in the record (RFC 5246, 6.2.1).
#[test]
fn test_data_after_the_client_hello_does_not_change_the_ja4() {
    let record = START.record();
    let message = &record[RECORD_HEADER..];
    let two_messages = [message, &[11, 0, 0, 0]].concat();
    let change_cipher_spec = [0x14, 3, 3, 0, 1, 1];
    let early_data = [0x17, 3, 3, 0, 3, 1, 2, 3];
    for data in [
        [&[0x16, 3, 1][..], &vec16(&two_messages)].concat(),
        [&record[..], &change_cipher_spec, &early_data].concat(),
    ] {
        assert_eq!(Flow::new().ja4(&data), USUAL_JA4);
        assert_eq!(ja4(&data), USUAL_JA4);
    }
}

/// Clients must not send it (RFC 6176, 3), and it is not read.
#[test]
fn test_ssl_2_client_hello_is_not_read() {
    let mut hello = vec![0x80, 31, 1, 3, 1, 0, 6, 0, 0, 0, 16, 0, 0, 0x2f, 0, 0, 0x35];
    hello.extend_from_slice(&[0; 16]);
    assert!(matches!(Flow::new().feed(&hello), Ok(None)));
}

/// Any record version `03xx` is TLS (RFC 5246, E.1), and it does not change the JA4. tshark reads only
/// up to `0304`.
#[test]
fn test_every_record_version_is_read() {
    let mut record = with_alpn(alpn(&[b"h2"]));
    let expected = ja4(&record);
    for minor in 0..=u8::MAX {
        record[2] = minor;
        assert_eq!(Flow::new().ja4(&record), expected, "version 03{minor:02x}");
    }
    for major in [0, 2, 4, 0xff] {
        record[1] = major;
        assert!(matches!(Flow::new().feed(&record), Ok(None)), "version {major:02x}ff");
    }
}

/// The message of `record` in several records, cut at every place of `cuts`.
fn split_records(record: &[u8], cuts: &[usize]) -> Vec<Vec<u8>> {
    let message = &record[RECORD_HEADER..];
    let starts = [&[0], cuts].concat();
    let ends = [cuts, &[message.len()]].concat();
    starts
        .iter()
        .zip(ends)
        .map(|(&start, end)| [&[0x16, 0x03, 0x01][..], &vec16(&message[start..end])].concat())
        .collect()
}

/// RFC 9846, 5.1. tshark gives the same JA4 for one record and for two.
#[test]
fn test_client_hello_split_over_two_records_at_any_byte_is_read() {
    let whole = with_alpn(alpn(&[b"h2"]));
    let expected = ja4(&whole);
    for cut in 1..whole.len() - RECORD_HEADER {
        let records = split_records(&whole, &[cut]);
        assert_eq!(ja4(&records.concat()), expected, "cut at {cut}");

        // Each record in its packet: nothing until the last one.
        let mut flows = Flow::new();
        assert!(matches!(flows.feed(&records[0]), Ok(None)), "cut at {cut}");
        assert_eq!(flows.ja4(&records[1]), expected, "cut at {cut}");

        let mut reader = TlsClientHelloReader::new();
        assert!(matches!(reader.add_bytes(&records[0]), Ok(Parsed::Incomplete)), "cut at {cut}");
        match reader.add_bytes(&records[1]) {
            Ok(Parsed::Complete(signature)) => {
                assert_eq!(signature.generate_ja4().full.value(), expected);
            }
            other => panic!("cut at {cut}: {other:?}"),
        }
    }
}

/// The worst way to split it: one byte in each record, and packets that do not match the records.
#[test]
fn test_client_hello_in_records_of_one_byte_is_read() {
    let whole = with_alpn(alpn(&[b"h2"]));
    let cuts: Vec<usize> = (1..whole.len() - RECORD_HEADER).collect();
    let records = split_records(&whole, &cuts).concat();
    assert_eq!(ja4(&records), ja4(&whole));

    let mut flows = Flow::new();
    let (last, packets) = records
        .split_last_chunk::<7>()
        .map(|(packets, last)| (last, packets.chunks(7)))
        .unwrap_or_else(|| panic!("too short"));
    for packet in packets {
        assert!(matches!(flows.feed(packet), Ok(None)));
    }
    assert_eq!(flows.ja4(last), ja4(&whole));
}

/// Once the ClientHello has started, what cannot be its next part is an error.
#[test]
fn test_split_client_hello_that_does_not_go_on_is_an_error() {
    let records = split_records(&with_alpn(alpn(&[b"h2"])), &[50]);
    let alert = [0x15, 0x03, 0x01, 0, 2, 2, 40];
    let empty = [0x16, 0x03, 0x01, 0, 0];
    // A ClientHello that says it has 2^24 - 1 bytes.
    let huge = [0x16, 0x03, 0x01, 0, 5, 1, 0xff, 0xff, 0xff, 3];
    for broken in [
        [&records[0][..], &alert, &records[1]].concat(),
        [&records[0][..], &empty, &records[1]].concat(),
        huge.to_vec(),
    ] {
        assert!(matches!(Flow::new().feed(&broken), Err(HuginnNetTlsError::Parse(_))));
        assert!(matches!(parse_tls_client_hello(&broken), Err(HuginnNetTlsError::Parse(_))));
    }
}

/// A ClientHello whose records pass the limit of the connection (one record of 2^14 bytes) is an
/// error, not a silence.
#[test]
fn test_split_client_hello_over_the_limit_is_an_error() {
    let whole = with_extension(extension(21, &[0; 3000]));
    assert!(matches!(parse_tls_client_hello(&whole), Ok(Parsed::Complete(_))));
    let cuts: Vec<usize> = (1..whole.len() - RECORD_HEADER).collect();
    let records = split_records(&whole, &cuts).concat();
    let mut flows = Flow::new();
    let mut reader = TlsClientHelloReader::new();
    // The analyzer and the reader give up with the same packet.
    let given_up_at = |fails: &mut dyn FnMut(&[u8]) -> bool| {
        let mut sizes = records.chunks(1460).scan(0usize, |read, packet| {
            *read = read.saturating_add(packet.len());
            Some((*read, packet))
        });
        sizes.find_map(|(read, packet)| fails(packet).then_some(read))
    };
    assert_eq!(given_up_at(&mut |packet| flows.feed(packet).is_err()), Some(12 * 1460));
    assert_eq!(given_up_at(&mut |packet| reader.add_bytes(packet).is_err()), Some(12 * 1460));
}

/// One connection of the analyzer, without its SYN.
struct Flow {
    flows: TlsFlows,
    sequence: u32,
}

impl Flow {
    fn new() -> Self {
        Self { flows: TlsFlows::new(10), sequence: SEQUENCE }
    }

    /// The next packet of the client.
    fn feed(&mut self, payload: &[u8]) -> Result<Option<TlsClientOutput>, HuginnNetTlsError> {
        let mut packet = ipv4(payload);
        MutableTcpPacket::new(&mut packet[20..])
            .unwrap_or_else(|| panic!("too small for TCP"))
            .set_sequence(self.sequence);
        let len = u32::try_from(payload.len()).unwrap_or_else(|e| panic!("too long: {e}"));
        self.sequence = self.sequence.wrapping_add(len);
        let ip = Ipv4Packet::new(&packet).unwrap_or_else(|| panic!("invalid IPv4 packet"));
        process_ipv4_packet(&ip, &mut self.flows, &[])
    }

    fn ja4(&mut self, payload: &[u8]) -> String {
        let output = self
            .feed(payload)
            .unwrap_or_else(|e| panic!("not read: {e}"))
            .unwrap_or_else(|| panic!("no ClientHello"));
        output.sig.ja4.full.value().to_string()
    }
}

#[test]
fn test_point_formats() {
    for (content, expected) in [(&[1, 0][..], Some(vec![0])), (&[], None), (&[2, 0], None)] {
        let record = with_extension(extension(11, content));
        let signature = whole(&record);
        let contents: Vec<_> = signature.malformed.iter().map(|m| &m.content[..]).collect();
        assert_eq!(
            contents,
            if expected.is_some() {
                vec![]
            } else {
                vec![content]
            }
        );
        assert_eq!(signature.elliptic_curve_point_formats, expected.unwrap_or_default());
    }
}

/// A name that cannot be read is not shown as one that was not sent.
#[test]
fn test_unreadable_sni_is_shown() {
    let record = client_hello(&[extension(0, &[0, 9, 0]), signature_algorithms()]);
    let output = feed(&mut TlsFlows::new(10), &record)
        .unwrap_or_else(|e| panic!("not read: {e}"))
        .unwrap_or_else(|| panic!("no ClientHello"));
    assert_eq!(output.sig.client_hello.sni, None);
    assert_eq!(output.sig.client_hello.malformed, [malformed(0, &[0, 9, 0])]);
    assert!(output.to_string().contains("SNI:     unreadable\n"), "{output}");
    #[cfg(feature = "json")]
    {
        let json = serde_json::to_value(&output).unwrap_or_else(|e| panic!("no JSON: {e}"));
        assert_eq!(json["sig"]["sni"], serde_json::Value::Null);
        let expected = serde_json::json!([{ "extension": 0, "content": [0, 9, 0] }]);
        assert_eq!(json["sig"]["malformed"], expected);
    }
}
