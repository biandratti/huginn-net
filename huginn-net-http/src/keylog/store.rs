//! The secrets of a key log file (RFC 9850).

use std::collections::HashMap;
use std::fmt;
use std::io;
use std::path::Path;
use zeroize::Zeroizing;

/// The random of a ClientHello, which names its connection in the key log.
pub(crate) type ClientRandom = [u8; 32];

/// A secret. In the heap, so that moving it leaves no copies, and wiped when dropped.
pub(crate) type Secret = Zeroizing<Vec<u8>>;

/// The secrets of a connection that open what its client sends.
#[derive(Default)]
pub(crate) struct Secrets {
    /// `CLIENT_RANDOM`, of TLS 1.2.
    pub(crate) master: Option<Secret>,
    /// `CLIENT_EARLY_TRAFFIC_SECRET`.
    pub(crate) early: Option<Secret>,
    /// `CLIENT_HANDSHAKE_TRAFFIC_SECRET`.
    pub(crate) handshake: Option<Secret>,
    /// `CLIENT_TRAFFIC_SECRET_0`.
    pub(crate) application: Option<Secret>,
}

/// What a line of the file has.
enum Line {
    Secret(ClientRandom, Label, Secret),
    /// A comment, an empty line, or a label that is not needed, such as the ones of the server.
    Ignored,
    Invalid,
}

enum Label {
    Master,
    Early,
    Handshake,
    Application,
}

/// The TLS secrets that a client wrote, to decrypt its connections.
///
/// Browsers, curl and others write them to the file of the environment variable `SSLKEYLOGFILE`,
/// in the format of RFC 9850. Who has this file can read those connections: use it only with test
/// data, never in production (RFC 9850, 1.1).
///
/// The secrets cannot be read back. They are not in `Debug`, and are wiped from memory when this is
/// dropped.
///
/// ```no_run
/// use huginn_net_http::{HuginnNetHttp, KeyLog};
/// use std::sync::mpsc;
///
/// fn main() -> Result<(), Box<dyn std::error::Error>> {
///     let keylog = KeyLog::from_file("keys.log")?;
///     let (tx, rx) = mpsc::channel();
///     HuginnNetHttp::new(1000)?
///         .with_keylog(keylog)
///         .analyze_file("capture.pcap", tx, None)?;
///     for result in rx {
///         for request in result.http_requests { println!("{request}"); }
///     }
///     Ok(())
/// }
/// ```
#[derive(Default)]
pub struct KeyLog {
    connections: HashMap<ClientRandom, Secrets>,
    invalid_lines: usize,
}

impl KeyLog {
    /// Reads a key log file, once: what is written to it later is not seen.
    ///
    /// # Errors
    /// If the file cannot be read. A line that is not valid is not an error: see
    /// [`Self::invalid_lines`].
    pub fn from_file(path: impl AsRef<Path>) -> io::Result<Self> {
        let text = Zeroizing::new(std::fs::read(path)?);
        Ok(Self::parse(&text))
    }

    /// Reads the text of a key log.
    #[must_use]
    pub fn parse(text: &[u8]) -> Self {
        let mut keylog = Self::default();
        // Lines end in CRLF, CR or LF (RFC 9850, 2). CRLF gives an empty line more, which is ignored.
        for line in text.split(|byte| matches!(byte, b'\r' | b'\n')) {
            match read_line(line) {
                Line::Secret(random, label, secret) => keylog.insert(random, label, secret),
                Line::Ignored => {}
                Line::Invalid => keylog.invalid_lines = keylog.invalid_lines.saturating_add(1),
            }
        }
        keylog
    }

    /// Connections with secrets.
    #[must_use]
    pub fn len(&self) -> usize {
        self.connections.len()
    }

    /// Whether there are no secrets.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.connections.is_empty()
    }

    /// Lines that are not valid, such as the last one of a file that is still being written. Their
    /// secrets are missing. Labels that are not known are valid.
    #[must_use]
    pub const fn invalid_lines(&self) -> usize {
        self.invalid_lines
    }

    /// The secrets of the connection with this random in its ClientHello.
    pub(crate) fn secrets(&self, random: &ClientRandom) -> Option<&Secrets> {
        self.connections.get(random)
    }

    fn insert(&mut self, random: ClientRandom, label: Label, secret: Secret) {
        let secrets = self.connections.entry(random).or_default();
        let place = match label {
            Label::Master => &mut secrets.master,
            Label::Early => &mut secrets.early,
            Label::Handshake => &mut secrets.handshake,
            Label::Application => &mut secrets.application,
        };
        *place = Some(secret);
    }
}

impl fmt::Debug for KeyLog {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeyLog")
            .field("connections", &self.len())
            .field("invalid_lines", &self.invalid_lines)
            .finish_non_exhaustive()
    }
}

/// `<label> <client random> <secret>`, the last two in hexadecimal.
fn read_line(line: &[u8]) -> Line {
    if line.is_empty() || line.starts_with(b"#") {
        return Line::Ignored;
    }
    let mut fields = line.split(|byte| *byte == b' ');
    let (Some(label), Some(random), Some(secret), None) =
        (fields.next(), fields.next(), fields.next(), fields.next())
    else {
        return Line::Invalid;
    };
    let label = match label {
        b"CLIENT_RANDOM" => Label::Master,
        b"CLIENT_EARLY_TRAFFIC_SECRET" => Label::Early,
        b"CLIENT_HANDSHAKE_TRAFFIC_SECRET" => Label::Handshake,
        b"CLIENT_TRAFFIC_SECRET_0" => Label::Application,
        _ => return Line::Ignored,
    };
    let (Some(random), Some(secret)) = (read_hex(random), read_hex(secret)) else {
        return Line::Invalid;
    };
    let Ok(random) = ClientRandom::try_from(random.as_slice()) else {
        return Line::Invalid;
    };
    // The master secret has 48 bytes (RFC 5246, 8.1), and the others the size of their hash.
    let is_valid = match label {
        Label::Master => secret.len() == 48,
        Label::Early | Label::Handshake | Label::Application => matches!(secret.len(), 32 | 48),
    };
    if is_valid {
        Line::Secret(random, label, secret)
    } else {
        Line::Invalid
    }
}

/// `None` if it is not hexadecimal, in lower or upper case.
fn read_hex(text: &[u8]) -> Option<Secret> {
    let digit = |byte: u8| char::from(byte).to_digit(16);
    // With its final size, so that it does not move and leave a copy.
    let mut bytes = Zeroizing::new(Vec::with_capacity(text.len() / 2));
    for pair in text.chunks(2) {
        let &[high, low] = pair else {
            return None;
        };
        // Two digits, so the rest is 0.
        let [.., byte] = (digit(high)? << 4 | digit(low)?).to_be_bytes();
        bytes.push(byte);
    }
    Some(bytes)
}
