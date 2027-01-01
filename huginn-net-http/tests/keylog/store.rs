//! The format of a key log (RFC 9850, 2).

use super::connection::{APPLICATION, DATA, IN_HANDSHAKE, REQUEST, Sealer, message};
use super::connection::{Connection, HANDSHAKE, hellos, key_log};
use huginn_net_http::KeyLog;

fn line(label: &str, random: usize, secret: usize) -> String {
    format!("{label} {} {}", "ab".repeat(random), "cd".repeat(secret))
}

/// Whether the secrets of `text` open a connection.
fn opens(text: &str) -> bool {
    let mut connection = Connection::with_key_log(text);
    connection.client(&hellos().0);
    connection.server(&hellos().1);
    connection.client(&Sealer::tls13(&IN_HANDSHAKE).seal(HANDSHAKE, &message(20, &[0; 32])));
    connection.client(&Sealer::tls13(&APPLICATION).seal(DATA, REQUEST));
    connection.uris() == ["/one"]
}

#[test]
fn every_line_ending_and_case_is_valid() {
    let text = key_log();
    for text in [
        text.clone(),
        text.replace('\n', "\r\n"),
        text.replace('\n', "\r"),
        text.to_uppercase(),
        text.trim_end().to_string(),
        format!("# comment with \u{e9}\n\n{text}#\n"),
    ] {
        assert!(opens(&text), "{text:?}");
        let keylog = KeyLog::parse(text.as_bytes());
        assert_eq!((keylog.len(), keylog.invalid_lines()), (1, 0));
    }
    assert!(!opens(""));
}

#[test]
fn labels_that_are_not_needed_are_ignored() {
    for label in ["SERVER_TRAFFIC_SECRET_0", "EXPORTER_SECRET", "ECH_SECRET", "NEW_LABEL"] {
        let keylog = KeyLog::parse(line(label, 32, 32).as_bytes());
        assert_eq!((keylog.len(), keylog.invalid_lines()), (0, 0), "{label}");
    }
}

#[test]
fn only_secrets_of_the_right_size_are_valid() {
    for (label, random, secret, is_valid) in [
        ("CLIENT_RANDOM", 32, 48, true),
        ("CLIENT_RANDOM", 32, 47, false),
        ("CLIENT_RANDOM", 32, 49, false),
        ("CLIENT_RANDOM", 32, 32, false),
        ("CLIENT_RANDOM", 31, 48, false),
        ("CLIENT_RANDOM", 33, 48, false),
        ("CLIENT_TRAFFIC_SECRET_0", 32, 32, true),
        ("CLIENT_TRAFFIC_SECRET_0", 32, 48, true),
        ("CLIENT_TRAFFIC_SECRET_0", 32, 31, false),
        ("CLIENT_HANDSHAKE_TRAFFIC_SECRET", 32, 33, false),
        ("CLIENT_EARLY_TRAFFIC_SECRET", 32, 47, false),
    ] {
        let keylog = KeyLog::parse(line(label, random, secret).as_bytes());
        let expected = if is_valid { (1, 0) } else { (0, 1) };
        assert_eq!((keylog.len(), keylog.invalid_lines()), expected, "{label} {random} {secret}");
    }
}

/// The last line of a file that is being written can be cut anywhere.
#[test]
fn a_cut_line_is_never_a_secret() {
    let text = line("CLIENT_RANDOM", 32, 48);
    for end in 0..text.len() {
        assert!(KeyLog::parse(&text.as_bytes()[..end]).is_empty(), "{end}");
    }
    for text in [format!("{text} "), text.replace(' ', "  "), text.replace("cd", "zz")] {
        let keylog = KeyLog::parse(text.as_bytes());
        assert_eq!((keylog.len(), keylog.invalid_lines()), (0, 1), "{text}");
    }
}

#[test]
fn debug_has_no_secrets() {
    let keylog = KeyLog::parse(line("CLIENT_RANDOM", 32, 48).as_bytes());
    assert_eq!(format!("{keylog:?}"), "KeyLog { connections: 1, invalid_lines: 0, .. }");
}

#[test]
fn a_file_that_does_not_exist_is_an_error() {
    assert!(KeyLog::from_file("no-such-file.keys").is_err());
}
