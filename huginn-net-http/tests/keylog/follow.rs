//! A key log that is written while the connection is captured.

use super::connection::{
    APPLICATION, Connection, DATA, HANDSHAKE, IN_HANDSHAKE, REQUEST, Sealer, Side, hellos, key_log,
    message, packet, record, server_hello,
};
use huginn_net_http::HuginnNetHttpError::{Decrypt, Io};
use huginn_net_http::http_process::MAX_BUFFERED_BYTES;
use huginn_net_http::shared::stats::FlowCounts;
use huginn_net_http::{DecryptError, KeyLog};
use std::fs;
use std::io::Write;
use std::path::PathBuf;

const SYN: u8 = 0b10;
const RST: u8 = 0b100;
const ACK: u8 = 0b1_0000;

/// A file of one test, which does not exist yet.
struct File(PathBuf);

impl File {
    fn new(name: &str) -> Self {
        let path = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("follow-{name}.keys"));
        // Of an earlier run.
        if path.exists() {
            fs::remove_file(&path).unwrap_or_else(|e| panic!("{name}: {e}"));
        }
        Self(path)
    }

    fn add(&self, text: &str) {
        let file = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.0);
        file.and_then(|mut file| file.write_all(text.as_bytes()))
            .unwrap_or_else(|e| panic!("{}: {e}", self.0.display()));
    }

    fn replace(&self, text: &str) {
        fs::write(&self.0, text).unwrap_or_else(|e| panic!("{}: {e}", self.0.display()));
    }

    fn follow(&self) -> KeyLog {
        KeyLog::follow(&self.0).unwrap_or_else(|e| panic!("{}: {e}", self.0.display()))
    }
}

fn acknowledge(connection: &mut Connection) {
    let sequence = connection.advance(Side::Client, 0);
    connection.send_packet(&packet(Side::Client, sequence, ACK, &[]));
}

fn send_hellos(connection: &mut Connection) {
    connection.client(&hellos().0);
    connection.server(&hellos().1);
}

fn send_request(connection: &mut Connection) {
    connection.client(&Sealer::tls13(&IN_HANDSHAKE).seal(HANDSHAKE, &message(20, &[0; 32])));
    connection.client(&Sealer::tls13(&APPLICATION).seal(DATA, REQUEST));
}

#[track_caller]
fn assert_read(connection: &Connection, uris: &[&str]) {
    assert!(connection.errors.is_empty(), "{:?}", connection.errors);
    assert_eq!(connection.uris(), uris);
}

/// Each half can come at any moment. The request is read with the next packet of the client.
#[test]
fn secrets_can_come_at_any_moment() {
    let steps: [fn(&mut Connection); 5] = [
        |_| {},
        |connection| connection.client(&hellos().0),
        |connection| connection.server(&hellos().1),
        send_request,
        acknowledge,
    ];
    let text = key_log();
    let (first, last) = text.split_at(text.len() / 2);
    for (first_at, last_at) in (0..steps.len()).flat_map(|a| (a..steps.len()).map(move |b| (a, b)))
    {
        let file = File::new("any-moment");
        let mut connection = Connection::with(file.follow());
        for (number, step) in steps.iter().enumerate() {
            step(&mut connection);
            if number == first_at {
                file.add(first);
            }
            if number == last_at {
                file.add(last);
            }
        }
        acknowledge(&mut connection);
        assert_read(&connection, &["/one"]);
        connection.finish(Side::Client);
        connection.end_capture();
        assert_eq!(connection.counts(), FlowCounts::default());
    }
}

/// The last packet that can still find them is the FIN.
#[test]
fn secrets_can_come_before_the_end_of_the_client() {
    let file = File::new("end");
    let mut connection = Connection::with(file.follow());
    send_hellos(&mut connection);
    send_request(&mut connection);
    file.add(&key_log());
    connection.finish(Side::Client);
    assert_read(&connection, &["/one"]);
}

#[test]
fn a_line_is_read_once_it_is_whole() {
    let file = File::new("half-line");
    let mut connection = Connection::with(file.follow());
    send_hellos(&mut connection);
    send_request(&mut connection);
    let text = key_log();
    for piece in text.as_bytes().chunks(7) {
        file.add(std::str::from_utf8(piece).unwrap_or_else(|e| panic!("{e}")));
        acknowledge(&mut connection);
    }
    assert_read(&connection, &["/one"]);
}

#[test]
fn a_smaller_file_is_read_from_its_start() {
    let file = File::new("replaced");
    file.add(&"# an old file\n".repeat(200));
    let mut connection = Connection::with(file.follow());
    send_hellos(&mut connection);
    send_request(&mut connection);
    assert_read(&connection, &[]);
    file.replace(&key_log());
    acknowledge(&mut connection);
    assert_read(&connection, &["/one"]);
}

#[test]
fn only_the_last_secrets_are_kept() {
    let file = File::new("many");
    let line = |number: usize| format!("CLIENT_RANDOM {number:064x} {}\n", "ab".repeat(48));
    let lines: Vec<String> = (0..10_000).map(line).collect();
    file.add(&lines.concat());
    assert_eq!(file.follow().len(), 10_000);
    file.add(&key_log());
    let keylog = file.follow();
    assert_eq!((keylog.len(), keylog.invalid_lines()), (10_000, 0));
    let mut connection = Connection::with(keylog);
    send_hellos(&mut connection);
    send_request(&mut connection);
    assert_read(&connection, &["/one"]);
}

#[test]
fn a_file_that_cannot_be_read_is_an_error() {
    // A directory. Its size is 0 on Windows, as the one of a device on Unix.
    assert!(KeyLog::follow(env!("CARGO_TARGET_TMPDIR")).is_err());
    #[cfg(unix)]
    assert!(KeyLog::follow("/dev/null").is_err());

    let file = File::new("directory");
    let mut connection = Connection::with(file.follow());
    fs::create_dir(&file.0).unwrap_or_else(|e| panic!("{e}"));
    send_hellos(&mut connection);
    send_request(&mut connection);
    fs::remove_dir(&file.0).unwrap_or_else(|e| panic!("{e}"));
    assert!(matches!(connection.errors.as_slice(), [Io(_)]), "{:?}", connection.errors);
}

/// What waits has a limit, and without secrets it is not an error.
#[test]
fn a_connection_does_not_wait_with_more_than_the_limit() {
    for (size, is_read) in [(MAX_BUFFERED_BYTES, true), (MAX_BUFFERED_BYTES + 1, false)] {
        let file = File::new("limit");
        let mut connection = Connection::with(file.follow());
        send_hellos(&mut connection);
        let mut application = Sealer::tls13(&APPLICATION);
        let mut sent = Sealer::tls13(&IN_HANDSHAKE).seal(HANDSHAKE, &message(20, &[0; 32]));
        sent.extend(application.seal(DATA, REQUEST));
        sent.extend(application.seal(DATA, &[b'a'; 1 << 14]));
        // The header, the content type and the tag add 22 bytes.
        let missing = size.saturating_sub(sent.len()).saturating_sub(22);
        sent.extend(application.seal(DATA, &vec![b'a'; missing]));
        assert_eq!(sent.len(), size);
        connection.client(&sent);
        file.add(&key_log());
        acknowledge(&mut connection);
        let uris: &[&str] = if is_read { &["/one"] } else { &[] };
        assert_read(&connection, uris);
        connection.end_capture();
        assert_eq!(connection.counts().undecrypted, u64::from(!is_read));
    }
}

/// An error of TLS is only given once it is known that the secrets are there.
#[test]
fn an_error_waits_for_the_secrets() {
    let cbc = || record(HANDSHAKE, &server_hello([8; 32], 0xC027, &[]));
    let file = File::new("error");
    let mut connection = Connection::with(file.follow());
    connection.client(&hellos().0);
    connection.server(&cbc());
    acknowledge(&mut connection);
    assert_read(&connection, &[]);
    file.add(&key_log());
    acknowledge(&mut connection);
    let [Decrypt(DecryptError::UnsupportedCipherSuite(0xC027))] = connection.errors.as_slice()
    else {
        panic!("{:?}", connection.errors);
    };
    connection.end_capture();
    assert_eq!(connection.counts().undecrypted, 0);

    let mut connection = Connection::with(File::new("no-error").follow());
    connection.client(&hellos().0);
    connection.server(&cbc());
    connection.end_capture();
    assert_read(&connection, &[]);
    assert_eq!(connection.counts().undecrypted, 1);
}

/// However it ends.
#[test]
fn a_connection_without_secrets_is_counted_once() {
    let ends: [fn(&mut Connection); 4] = [
        |connection| {
            connection.finish(Side::Client);
            connection.finish(Side::Server);
        },
        |connection| {
            let sequence = connection.advance(Side::Client, 0);
            connection.send_packet(&packet(Side::Client, sequence, RST, &[]));
        },
        // The same ports again.
        |connection| connection.send_packet(&packet(Side::Client, 77, SYN, &[])),
        // No more packets.
        |_| {},
    ];
    for (number, end) in ends.iter().enumerate() {
        let mut connection = Connection::with(File::new("without").follow());
        send_hellos(&mut connection);
        send_request(&mut connection);
        end(&mut connection);
        connection.end_capture();
        assert_read(&connection, &[]);
        let expected = FlowCounts { undecrypted: 1, ..FlowCounts::default() };
        assert_eq!(connection.counts(), expected, "end {number}");
    }
}

/// The TLS of others does not take the place of an HTTP request that is arriving.
#[test]
fn connections_without_secrets_do_not_evict_http() {
    let mut connection = Connection::with(File::new("others").follow());
    connection.client(&REQUEST[..10]);
    let hello = hellos().0;
    let after_hello = u32::try_from(hello.len()).unwrap_or_else(|e| panic!("{e}"));
    // More than the 10 that are followed.
    for port in 1..=30_u16 {
        for (sequence, flags, data) in [
            (0, SYN, [].as_slice()),
            (1, ACK, &hello),
            (after_hello.saturating_add(1), ACK, &[DATA, 3, 3, 0, 9, 1]),
        ] {
            let mut frame = packet(Side::Client, sequence, flags, data);
            let mut bytes = frame.data.to_vec();
            bytes[20..22].copy_from_slice(&port.to_be_bytes());
            frame.data = bytes.into();
            connection.send_packet(&frame);
        }
    }
    connection.client(&REQUEST[10..]);
    assert_read(&connection, &["/one"]);
    connection.end_capture();
    let expected = FlowCounts { undecrypted: 30, ..FlowCounts::default() };
    assert_eq!(connection.counts(), expected);
}
