//! JA4 of unusual and broken ClientHellos.
//!
//! The expected JA4 come from the JA4 specification, computed from what each ClientHello is built
//! with, and are the ones that tshark 4.2.2 gives. Where tshark does not follow the specification,
//! the test says so.

use huginn_net_tls::tls_process::parse_tls_client_hello;
use huginn_net_tls::{
    HuginnNetTlsError, ObservableTlsPackage, TlsClientOutput, TlsFlows, process_ipv4_packet,
    process_tls_ipv4, process_tls_ipv6,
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

/// A record with a ClientHello that ends in `end`: the extensions with their length.
fn client_hello_ending_in(end: &[u8]) -> Vec<u8> {
    let body = [
        &[0x03, 0x03][..],
        &[0; 32],
        &vec8(&[0; 32]),
        &vec16(&list(&[0x1301, 0x1302, 0xc02b])),
        &vec8(&[0]),
        end,
    ]
    .concat();
    // The length of the message has three bytes, and here the first one is 0.
    let message = [&[0x01, 0x00][..], &vec16(&body)].concat();
    [&[0x16, 0x03, 0x01][..], &vec16(&message)].concat()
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

fn ja4(record: &[u8]) -> String {
    let signature =
        parse_tls_client_hello(record).unwrap_or_else(|e| panic!("ClientHello not read: {e}"));
    signature.generate_ja4().full.value().to_string()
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

/// Without its list of groups, `supported_groups` is still one of the extensions.
#[test]
fn test_broken_supported_groups_keep_their_place() {
    for content in [&[][..], &[0, 3, 0, 29, 0], &[0, 9, 0, 29]] {
        let record = client_hello(&[
            server_name(b"example.com"),
            extension(10, content),
            signature_algorithms(),
            alpn(&[b"h2"]),
            supported_versions(),
        ]);
        assert_eq!(ja4(&record), "t13d0305h2_5559582ccdc4_beb9f91c6f80", "{content:?}");
        let signature = parse_tls_client_hello(&record).unwrap_or_else(|e| panic!("not read: {e}"));
        assert!(signature.elliptic_curves.is_empty());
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
    let signature = parse_tls_client_hello(&with_extension(extension(0x3a3a, &[0])))
        .unwrap_or_else(|e| panic!("not read: {e}"));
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

/// The rest of the cases are in the test of `first_last_alpn`. For `h2-`, tshark gives `h-`.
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
    let mut longer_than_record = whole.clone();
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
        ("record cut", whole[..whole.len() - 1].to_vec()),
        ("record without data", vec![0x16, 0x03, 0x01, 0, 0]),
    ];
    for (name, record) in cases {
        match parse_tls_client_hello(&record) {
            Err(HuginnNetTlsError::Parse(_)) => {}
            other => panic!("{name}: {:?}", other.map(|s| s.generate_ja4().full)),
        }
    }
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
    for broken in [&with_alpn(extension(16, &[]))[..], &whole[..100]] {
        for result in one_packet(broken) {
            assert!(matches!(result, Err(HuginnNetTlsError::Parse(_))));
        }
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
    assert_eq!(output.sig.sni.as_deref(), Some("ex\\xffmple"));
    assert_eq!(output.sig.alpn.as_deref(), Some("h\\xab"));
    assert_eq!(output.sig.ja4.full.value(), "t13d03056b_5559582ccdc4_beb9f91c6f80");

    let empty = client_hello(&[extension(0, &[]), signature_algorithms()]);
    let signature = parse_tls_client_hello(&empty).unwrap_or_else(|e| panic!("not read: {e}"));
    assert_eq!(signature.sni, None);
    assert!(signature.generate_ja4().ja4_a.starts_with("t12d"));
}
