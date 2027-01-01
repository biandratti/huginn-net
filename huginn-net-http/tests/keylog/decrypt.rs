//! What is read of a connection, and what happens when it is not valid.

use super::connection::{
    ALERT, APPLICATION, CHANGE_CIPHER_SPEC, Connection, DATA, EARLY, HANDSHAKE, IN_HANDSHAKE,
    REQUEST, Sealer, Side, TLS13, client_hello, hellos, key_log, message, packet, record,
    server_hello,
};
use huginn_net_http::DecryptError;
use huginn_net_http::HuginnNetHttpError::Decrypt;
use huginn_net_http::http_process::MAX_BUFFERED_BYTES;
use huginn_net_http::keylog::record::{CipherSuite, Record};
use huginn_net_http::keylog::schedule::next_secret;
use huginn_net_http::shared::stats::FlowCounts;
use huginn_net_http::{Parsed, TlsVersion, Transport};

const ACK: u8 = 0b1_0000;
const CERTIFICATE: u8 = 11;
const END_OF_EARLY_DATA: u8 = 5;
const FINISHED: u8 = 20;
const KEY_UPDATE: u8 = 24;
const HELLO_RETRY_REQUEST: [u8; 32] = [
    0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
    0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
];
const TWO: &[u8] = b"GET /two HTTP/1.1\r\nHost: a\r\n\r\n";

fn finished() -> Vec<u8> {
    message(FINISHED, &[0; 32])
}

/// After both hellos.
fn started() -> Connection {
    let mut connection = Connection::new();
    let (client, server) = hellos();
    connection.client(&client);
    connection.server(&server);
    connection
}

/// After the handshake of TLS 1.3, with the key of the requests.
fn established() -> (Connection, Sealer) {
    let mut connection = started();
    connection.client(&Sealer::tls13(&IN_HANDSHAKE).seal(HANDSHAKE, &finished()));
    (connection, Sealer::tls13(&APPLICATION))
}

#[track_caller]
fn assert_error(connection: &Connection, expected: DecryptError) {
    match connection.errors.as_slice() {
        [Decrypt(error)] => assert_eq!(*error, expected),
        other => panic!("one error was expected: {other:?}"),
    }
}

#[track_caller]
fn assert_read(connection: &Connection, uris: &[&str]) {
    assert!(connection.errors.is_empty(), "{:?}", connection.errors);
    assert_eq!(connection.uris(), uris);
}

/// The client of a whole connection: certificate in pieces, requests, padding and two key updates.
fn whole_client() -> Vec<u8> {
    let certificate = message(CERTIFICATE, &[9; 700]);
    let mut handshake = Sealer::tls13(&IN_HANDSHAKE);
    let mut application = Sealer::tls13(&APPLICATION);
    let mut data = hellos().0;
    data.extend(record(CHANGE_CIPHER_SPEC, &[1]));
    data.extend(handshake.seal(HANDSHAKE, &certificate[..2]));
    data.extend(handshake.seal(HANDSHAKE, &certificate[2..500]));
    let end = [&certificate[500..], &finished()].concat();
    data.extend(handshake.seal(HANDSHAKE, &end));
    data.extend(application.seal_padded(DATA, &REQUEST[..9], 50));
    data.extend(application.seal(DATA, &[]));
    data.extend(application.seal(DATA, &[&REQUEST[9..], TWO].concat()));
    data.extend(application.seal(HANDSHAKE, &message(KEY_UPDATE, &[0])));
    let suite =
        CipherSuite::new(TlsVersion::Tls13, 0x1301).unwrap_or_else(|e| panic!("suite: {e}"));
    let secret = next_secret(suite, &APPLICATION).unwrap_or_else(|e| panic!("secret: {e}"));
    data.extend(Sealer::tls13(&secret).seal(DATA, b"GET /three HTTP/1.1\r\nHost: a\r\n\r\n"));
    data
}

#[test]
fn the_result_does_not_depend_on_the_segments() {
    let data = whole_client();
    let hello_size = hellos().0.len();
    for size in [1, 2, 5, 7, 100, 1400, data.len()] {
        let mut connection = Connection::new();
        connection.send_in(Side::Client, &data[..hello_size], size);
        connection.send_in(Side::Server, &hellos().1, size);
        connection.send_in(Side::Client, &data[hello_size..], size);
        assert_read(&connection, &["/one", "/two", "/three"]);
        let expected = Transport::Tls { version: TlsVersion::Tls13, cipher_suite: 0x1301 };
        assert!(connection.requests.iter().all(|r| r.transport == expected));
    }
}

#[test]
fn segments_of_the_client_can_arrive_in_any_order() {
    let data = whole_client();
    let mut connection = Connection::new();
    connection.server(&hellos().1);
    let segments: Vec<_> = data
        .chunks(90)
        .map(|segment| {
            let sequence = connection.advance(Side::Client, segment.len());
            packet(Side::Client, sequence, ACK, segment)
        })
        .collect();
    for segment in segments.iter().rev().chain(&segments) {
        connection.send_packet(segment);
    }
    assert_read(&connection, &["/one", "/two", "/three"]);
}

#[test]
fn what_arrives_before_the_server_hello_is_read_with_the_next_packet() {
    let data = whole_client();
    let mut connection = Connection::new();
    connection.client(&data);
    assert_read(&connection, &[]);
    connection.server(&hellos().1);
    assert_read(&connection, &[]);
    let sequence = connection.advance(Side::Client, 0);
    connection.send_packet(&packet(Side::Client, sequence, ACK, &[]));
    assert_read(&connection, &["/one", "/two", "/three"]);
}

#[test]
fn a_connection_cut_at_any_byte_gives_only_whole_requests() {
    let data = whole_client();
    let hello_size = hellos().0.len();
    let mut last = 0;
    for end in hello_size..=data.len() {
        let mut connection = started();
        connection.client(&data[hello_size..end]);
        let uris = connection.uris();
        assert!(["/one", "/two", "/three"].starts_with(&uris), "{uris:?}");
        assert!(uris.len() >= last);
        last = uris.len();
        connection.finish(Side::Client);
        assert!(connection.errors.is_empty(), "{:?}", connection.errors);
    }
    assert_eq!(last, 3);
}

#[test]
fn any_changed_byte_of_an_encrypted_record_is_an_error() {
    let (_, mut application) = established();
    let sealed = application.seal(DATA, REQUEST);
    // The length is another case: the record does not end where it did.
    for position in (0..sealed.len()).filter(|position| !(3..5).contains(position)) {
        let mut broken = sealed.clone();
        broken[position] ^= 0x01;
        let (mut connection, _) = established();
        connection.client(&broken);
        assert!(connection.requests.is_empty(), "byte {position}");
        assert_eq!(connection.errors.len(), 1, "byte {position}");
        // Nothing else is read, and the error is not repeated.
        connection.client(&sealed);
        assert_eq!(connection.errors.len(), 1, "byte {position}");
    }
}

#[test]
fn a_request_half_read_is_counted() {
    let (mut connection, mut application) = established();
    connection.client(&application.seal(DATA, &REQUEST[..20]));
    connection.finish(Side::Client);
    assert_eq!(connection.counts().incomplete, 1);

    let (mut connection, mut application) = established();
    connection.client(&application.seal(DATA, REQUEST));
    connection.finish(Side::Client);
    assert_read(&connection, &["/one"]);
    assert_eq!(connection.counts().incomplete, 0);
}

#[test]
fn a_broken_request_does_not_hide_the_next_one() {
    let (mut connection, mut application) = established();
    connection.client(&application.seal(DATA, b"GET /zero HTTP/1.1\r\nHost\0: a\r\n\r\n"));
    connection.client(&application.seal(DATA, REQUEST));
    assert_eq!(connection.uris(), ["/one"]);
    assert_eq!(connection.errors.len(), 1);
}

#[test]
fn data_that_is_not_http_gives_nothing() {
    let (mut connection, mut application) = established();
    connection.client(&application.seal(DATA, &[0, 1, 2, 3]));
    assert_read(&connection, &[]);
    connection.client(&application.seal(ALERT, &[1, 0]));
    assert_read(&connection, &[]);
}

mod early_data {
    use super::*;

    const OFFERED: (u16, &[u8]) = (42, &[]);

    /// A secret that is not in the key log.
    const ANOTHER: [u8; 32] = [9; 32];

    #[track_caller]
    fn assert_undecrypted(mut connection: Connection) {
        assert_read(&connection, &[]);
        connection.end_capture();
        let expected = FlowCounts { undecrypted: 1, ..FlowCounts::default() };
        assert_eq!(connection.counts(), expected);
    }

    fn start(key_log: &str) -> Connection {
        let mut connection = Connection::with_key_log(key_log);
        connection.client(&record(HANDSHAKE, &client_hello(&[OFFERED])));
        connection
    }

    #[test]
    fn accepted() {
        let mut connection = start(&key_log());
        let mut early = Sealer::tls13(&EARLY);
        connection.client(&early.seal(DATA, REQUEST));
        connection.server(&hellos().1);
        connection.client(&early.seal(DATA, &TWO[..5]));
        // It is not known yet.
        assert_read(&connection, &[]);
        connection.client(&early.seal(HANDSHAKE, &message(END_OF_EARLY_DATA, &[])));
        assert_read(&connection, &["/one"]);
        connection.client(&Sealer::tls13(&IN_HANDSHAKE).seal(HANDSHAKE, &finished()));
        connection.client(&Sealer::tls13(&APPLICATION).seal(DATA, &TWO[5..]));
        assert_read(&connection, &["/one", "/two"]);
    }

    /// The client sends its request again, so it is read once. If the server chose another cipher, the
    /// early data does not open with its secret.
    #[test]
    fn rejected() {
        for secret in [EARLY, ANOTHER] {
            let mut connection = start(&key_log());
            let mut early = Sealer::tls13(&secret);
            connection.client(&early.seal(DATA, REQUEST));
            connection.client(&early.seal(DATA, TWO));
            connection.server(&hellos().1);
            connection.client(&Sealer::tls13(&IN_HANDSHAKE).seal(HANDSHAKE, &finished()));
            connection.client(&Sealer::tls13(&APPLICATION).seal(DATA, REQUEST));
            assert_read(&connection, &["/one"]);
            connection.end_capture();
            assert_eq!(connection.counts(), FlowCounts::default());
        }
    }

    /// If it is not known what the early data has, `/two` cannot be given as the first request.
    #[test]
    fn without_its_secret_nothing_is_read() {
        let without_early: String = key_log()
            .split_inclusive('\n')
            .filter(|line| !line.contains("EARLY"))
            .collect();
        let mut connection = start(&without_early);
        let mut early = Sealer::tls13(&EARLY);
        connection.client(&early.seal(DATA, REQUEST));
        connection.server(&hellos().1);
        connection.client(&early.seal(HANDSHAKE, &message(END_OF_EARLY_DATA, &[])));
        connection.client(&Sealer::tls13(&IN_HANDSHAKE).seal(HANDSHAKE, &finished()));
        connection.client(&Sealer::tls13(&APPLICATION).seal(DATA, TWO));
        assert_undecrypted(connection);
    }

    /// What does not open may be early data, so it is not an error. But it is counted.
    #[test]
    fn a_wrong_secret_is_counted() {
        let wrong = key_log().replace(&"02".repeat(32), &"09".repeat(32));
        assert_ne!(wrong, key_log());
        let mut connection = start(&wrong);
        connection.server(&hellos().1);
        connection.client(&Sealer::tls13(&IN_HANDSHAKE).seal(HANDSHAKE, &finished()));
        connection.client(&Sealer::tls13(&APPLICATION).seal(DATA, REQUEST));
        assert_undecrypted(connection);
    }

    /// Once one record opens with the early secret, all of the early data does.
    #[test]
    fn a_record_after_the_early_data_cannot_be_skipped() {
        let mut connection = start(&key_log());
        connection.server(&hellos().1);
        connection.client(&Sealer::tls13(&EARLY).seal(DATA, REQUEST));
        connection.client(&Sealer::tls13(&ANOTHER).seal(DATA, REQUEST));
        assert_error(&connection, DecryptError::WrongSecret);
    }

    /// With what is skipped at the limit, and above. Each record adds 22 bytes: the header, the content
    /// type and the tag.
    #[test]
    fn what_is_skipped_has_a_limit() {
        for (last, is_read) in [(0, true), (1, false)] {
            let mut connection = start(&key_log());
            connection.server(&hellos().1);
            let mut early = Sealer::tls13(&ANOTHER);
            let half = MAX_BUFFERED_BYTES / 2 - 22;
            connection.client(&early.seal(DATA, &vec![b'a'; half]));
            connection.client(&early.seal(DATA, &vec![b'a'; half + last]));
            connection.client(&Sealer::tls13(&IN_HANDSHAKE).seal(HANDSHAKE, &finished()));
            connection.client(&Sealer::tls13(&APPLICATION).seal(DATA, REQUEST));
            if is_read {
                assert_read(&connection, &["/one"]);
            } else {
                assert_undecrypted(connection);
            }
        }
    }

    /// Once the handshake goes on, nothing else can be skipped.
    #[test]
    fn rejected_ends_with_the_first_record_of_the_handshake() {
        let mut connection = start(&key_log());
        connection.server(&hellos().1);
        let mut handshake = Sealer::tls13(&IN_HANDSHAKE);
        connection.client(&handshake.seal(HANDSHAKE, &message(CERTIFICATE, &[0; 10])));
        connection.client(&Sealer::tls13(&EARLY).seal(DATA, REQUEST));
        assert_error(&connection, DecryptError::WrongSecret);
    }

    #[test]
    fn not_offered() {
        let mut connection = started();
        connection.client(&Sealer::tls13(&EARLY).seal(DATA, REQUEST));
        assert_error(&connection, DecryptError::WrongSecret);
    }

    /// With what is held one byte below the limit, at it, and above.
    #[test]
    fn too_large() {
        let held = |size: usize| {
            let mut connection = start(&key_log());
            connection.server(&hellos().1);
            let mut early = Sealer::tls13(&EARLY);
            for piece in vec![b'a'; size].chunks(1 << 14) {
                connection.client(&early.seal(DATA, piece));
            }
            connection
        };
        assert_read(&held(MAX_BUFFERED_BYTES - 1), &[]);
        assert_read(&held(MAX_BUFFERED_BYTES), &[]);
        assert_error(&held(MAX_BUFFERED_BYTES + 1), DecryptError::TooLarge);
    }
}

mod hellos {
    use super::*;

    #[test]
    fn in_several_records() {
        let split = |message: &[u8]| -> Vec<u8> {
            message
                .chunks(3)
                .flat_map(|part| record(HANDSHAKE, part))
                .collect()
        };
        let mut connection = Connection::new();
        connection.client(&split(&client_hello(&[])));
        connection.server(&split(&server_hello([8; 32], 0x1301, &[TLS13])));
        connection.client(&Sealer::tls13(&IN_HANDSHAKE).seal(HANDSHAKE, &finished()));
        connection.client(&Sealer::tls13(&APPLICATION).seal(DATA, REQUEST));
        assert_read(&connection, &["/one"]);
    }

    #[test]
    fn after_a_hello_retry_request() {
        let retry = record(HANDSHAKE, &server_hello(HELLO_RETRY_REQUEST, 0x1301, &[TLS13]));
        let mut connection = Connection::new();
        connection.client(&hellos().0);
        connection.server(&[retry, record(CHANGE_CIPHER_SPEC, &[1])].concat());
        connection.client(&[record(CHANGE_CIPHER_SPEC, &[1]), hellos().0].concat());
        connection.server(&hellos().1);
        connection.client(&Sealer::tls13(&IN_HANDSHAKE).seal(HANDSHAKE, &finished()));
        connection.client(&Sealer::tls13(&APPLICATION).seal(DATA, REQUEST));
        assert_read(&connection, &["/one"]);
    }

    fn answered_with(server: &[u8]) -> Connection {
        let mut connection = Connection::new();
        connection.client(&hellos().0);
        connection.server(server);
        connection
    }

    #[test]
    fn of_a_version_or_suite_that_is_not_read() {
        for (suite, extensions, error) in [
            (0x1304, [TLS13].as_slice(), DecryptError::UnsupportedCipherSuite(0x1304)),
            // Of the other version.
            (0xC02F, &[TLS13], DecryptError::UnsupportedCipherSuite(0xC02F)),
            (0x1301, &[], DecryptError::UnsupportedCipherSuite(0x1301)),
            (0x1301, &[(43, &[3, 5])], DecryptError::UnsupportedVersion(0x0305)),
            (0x1301, &[(43, &[3])], DecryptError::Malformed),
        ] {
            let hello = server_hello([8; 32], suite, extensions);
            assert_error(&answered_with(&record(HANDSHAKE, &hello)), error);
        }
        let mut tls11 = server_hello([8; 32], 0xC013, &[]);
        tls11[5] = 2;
        let connection = answered_with(&record(HANDSHAKE, &tls11));
        assert_error(&connection, DecryptError::UnsupportedVersion(0x0302));
    }

    #[test]
    fn broken() {
        for server in [
            record(DATA, b"data"),
            record(HANDSHAKE, &message(CERTIFICATE, &[0; 40])),
            record(HANDSHAKE, &message(2, &[0; 10])),
            b"HTTP/1.1 200 OK\r\n\r\n".to_vec(),
        ] {
            assert_error(&answered_with(&server), DecryptError::Malformed);
        }
    }

    #[test]
    fn larger_than_what_is_held() {
        let server = |size: usize| -> Vec<u8> {
            let message = message(2, &vec![0; MAX_BUFFERED_BYTES * 2]);
            message[..size]
                .chunks(1 << 14)
                .flat_map(|part| record(HANDSHAKE, part))
                .collect()
        };
        assert_read(&answered_with(&server(MAX_BUFFERED_BYTES)), &[]);
        assert_error(&answered_with(&server(MAX_BUFFERED_BYTES + 1)), DecryptError::TooLarge);
    }

    /// An error is only of interest in a connection of the key log.
    #[test]
    fn of_other_connections_give_no_error() {
        let mut connection = Connection::with_key_log("");
        connection.client(&hellos().0);
        connection.server(&record(DATA, b"data"));
        connection.client(&record(DATA, b"data"));
        assert_read(&connection, &[]);

        for first in [b"\x16\x03\x01\xFF\xFF".as_slice(), b"\x16\x02\x00\x00\x01", b"SSH-2.0-a\r\n"]
        {
            let mut connection = Connection::new();
            connection.client(first);
            connection.server(b"SSH-2.0-b\r\n");
            assert_read(&connection, &[]);
        }
    }

    /// The server speaks first in some protocols, and the connection may still be of HTTP.
    #[test]
    fn a_connection_without_tls_is_read_as_before() {
        let mut connection = Connection::new();
        connection.client(REQUEST);
        assert_read(&connection, &["/one"]);
        assert_eq!(connection.requests[0].transport, Transport::Cleartext);
    }
}

#[test]
fn without_all_the_secrets_of_its_version_there_is_nothing() {
    for missing in ["CLIENT_HANDSHAKE", "CLIENT_TRAFFIC"] {
        let key_log: String = key_log()
            .lines()
            .filter(|line| !line.starts_with(missing))
            .map(|line| format!("{line}\n"))
            .collect();
        let mut connection = Connection::with_key_log(&key_log);
        connection.client(&hellos().0);
        connection.server(&hellos().1);
        connection.client(&Sealer::tls13(&IN_HANDSHAKE).seal(HANDSHAKE, &finished()));
        connection.client(&Sealer::tls13(&APPLICATION).seal(DATA, REQUEST));
        assert_read(&connection, &[]);
        connection.end_capture();
        assert_eq!(connection.counts().undecrypted, 1, "{missing}");
    }
}

#[test]
fn a_record_that_was_not_captured_is_an_error() {
    let (mut connection, mut application) = established();
    let lost = application.seal(DATA, REQUEST);
    connection.advance(Side::Client, lost.len());
    for _ in 0..3 {
        connection.client(&application.seal(DATA, &[b'a'; 1 << 14]));
    }
    assert_error(&connection, DecryptError::Missing);
}

#[test]
fn a_server_hello_that_was_not_captured_is_an_error() {
    let mut connection = Connection::new();
    connection.client(&hellos().0);
    connection.advance(Side::Server, hellos().1.len());
    connection.server(&[0; MAX_BUFFERED_BYTES]);
    assert_read(&connection, &[]);
    connection.server(&[0; 1400]);
    assert_error(&connection, DecryptError::Missing);
}

#[test]
fn a_record_has_a_largest_size() {
    for (size, error) in [
        ((1 << 14) + 256, DecryptError::WrongSecret),
        ((1 << 14) + 257, DecryptError::Malformed),
    ] {
        let (mut connection, _) = established();
        connection.client(&record(DATA, &vec![0; size]));
        assert_error(&connection, error);
    }
    // Smaller than the tag.
    let (mut connection, _) = established();
    connection.client(&record(DATA, &[0; 15]));
    assert_error(&connection, DecryptError::Malformed);
}

/// So that nothing is held of a connection of another protocol.
#[test]
fn a_record_is_known_from_its_first_bytes() {
    for data in [b"GET / HTTP/1.1".as_slice(), b"G", &[HANDSHAKE, 2], &[19], &[24, 3, 3, 0, 1]] {
        assert_eq!(Record::read(data).err(), Some(DecryptError::Malformed), "{data:?}");
    }
    let whole = record(HANDSHAKE, b"abc");
    for end in 0..whole.len() {
        assert!(matches!(Record::read(&whole[..end]), Ok(Parsed::Incomplete)), "{end}");
    }
    assert!(matches!(Record::read(&whole), Ok(Parsed::Complete((8, _)))));
}

#[test]
fn a_record_with_only_zeros_is_an_error() {
    let (mut connection, mut application) = established();
    connection.client(&application.seal(0, &[]));
    assert_error(&connection, DecryptError::Malformed);
}

mod tls12 {
    use super::*;

    fn established() -> (Connection, Sealer) {
        let mut connection = Connection::new();
        connection.client(&hellos().0);
        connection.server(&record(HANDSHAKE, &server_hello([8; 32], 0xC030, &[])));
        connection.client(&record(HANDSHAKE, &message(16, &[0; 33])));
        connection.client(&record(CHANGE_CIPHER_SPEC, &[1]));
        let mut sealer = Sealer::tls12();
        connection.client(&sealer.seal(HANDSHAKE, &message(FINISHED, &[0; 12])));
        (connection, sealer)
    }

    #[test]
    fn requests() {
        let (mut connection, mut sealer) = established();
        connection.client(&sealer.seal(DATA, REQUEST));
        connection.client(&sealer.seal(ALERT, &[1, 90]));
        connection.client(&sealer.seal(DATA, TWO));
        assert_read(&connection, &["/one", "/two"]);
        let expected = Transport::Tls { version: TlsVersion::Tls12, cipher_suite: 0xC030 };
        assert_eq!(connection.requests[0].transport, expected);
    }

    #[test]
    fn a_second_handshake_is_an_error() {
        let (mut connection, mut sealer) = established();
        connection.client(&sealer.seal(DATA, REQUEST));
        connection.client(&sealer.seal(HANDSHAKE, &client_hello(&[])));
        assert_eq!(connection.uris(), ["/one"]);
        assert_error(&connection, DecryptError::Renegotiation);
    }

    #[test]
    fn data_before_the_finished_is_an_error() {
        let mut connection = Connection::new();
        connection.client(&hellos().0);
        connection.server(&record(HANDSHAKE, &server_hello([8; 32], 0xC030, &[])));
        connection.client(&record(DATA, REQUEST));
        assert_error(&connection, DecryptError::Malformed);
    }
}
