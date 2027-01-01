//! The secrets of a key log file (RFC 9850).

use linked_hash_map::LinkedHashMap;
use std::fmt;
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use zeroize::Zeroizing;

/// The random of a ClientHello, which names its connection in the key log.
pub(crate) type ClientRandom = [u8; 32];

/// A secret. In the heap, so that moving it leaves no copies, and wiped when dropped.
pub(crate) type Secret = Zeroizing<Vec<u8>>;

/// The secrets of a connection that open what its client sends.
#[derive(Clone, Default)]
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
/// Experimental: this can change in a minor release.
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
#[derive(Clone)]
pub struct KeyLog(Source);

#[derive(Clone)]
enum Source {
    /// Read once. Shared, because it does not change.
    Whole(Arc<Store>),
    Followed(Followed),
}

/// Connections kept of a file that is followed. Their secrets are written during the handshake, so only
/// the last ones are of use.
const MAX_FOLLOWED: usize = 10_000;

/// A file that grows. Each clone goes on by itself, so that workers share no lock.
#[derive(Clone)]
struct Followed {
    path: PathBuf,
    store: Store,
    /// Bytes of its whole lines that were read.
    read: u64,
    /// Its size when it was last read. More than `read` if it ended in half a line.
    size: u64,
}

impl KeyLog {
    /// Reads a key log file, once: what is written to it later is not seen. For a capture file.
    ///
    /// # Errors
    /// If the file cannot be read. A line that is not valid is not an error: see
    /// [`Self::invalid_lines`].
    pub fn from_file(path: impl AsRef<Path>) -> io::Result<Self> {
        let text = Zeroizing::new(std::fs::read(path)?);
        Ok(Self::parse(&text))
    }

    /// Reads a key log file, and later what is added to it. For live capture.
    ///
    /// The file may not exist yet: many clients create it with their first connection. If it gets
    /// smaller, it is read again from its start. Only the secrets of the last 10,000 connections are kept.
    ///
    /// A client can write its secrets after its data is captured. Up to 32 KB of each connection wait for
    /// them, and are read with a later packet of the client, for up to 60 s since the connection started.
    ///
    /// # Errors
    /// If the file exists and cannot be read, or is not a regular file.
    pub fn follow(path: impl Into<PathBuf>) -> io::Result<Self> {
        let mut followed =
            Followed { path: path.into(), store: Store::default(), read: 0, size: 0 };
        followed.read_new()?;
        Ok(Self(Source::Followed(followed)))
    }

    /// Reads the text of a key log.
    #[must_use]
    pub fn parse(text: &[u8]) -> Self {
        let mut store = Store::default();
        store.read(text);
        Self(Source::Whole(Arc::new(store)))
    }

    /// Connections with secrets. With [`Self::follow`], the ones read by this value: an analyzer reads
    /// the file by itself.
    #[must_use]
    pub fn len(&self) -> usize {
        self.store().connections.len()
    }

    /// Whether there are no secrets.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.store().connections.is_empty()
    }

    /// Lines that are not valid. Their secrets are missing. Labels that are not known are valid.
    ///
    /// With [`Self::from_file`], also the last line of a file that is still being written.
    #[must_use]
    pub fn invalid_lines(&self) -> usize {
        self.store().invalid_lines
    }

    /// The secrets of the connection with this random in its ClientHello.
    pub(crate) fn secrets(&self, random: &ClientRandom) -> Option<&Secrets> {
        self.store().connections.get(random)
    }

    /// Whether secrets that are missing can still come.
    pub(crate) const fn can_grow(&self) -> bool {
        matches!(self.0, Source::Followed(_))
    }

    /// Reads what was added to the file. Returns whether there was something.
    ///
    /// # Errors
    /// If the file cannot be read.
    pub(crate) fn read_new(&mut self) -> io::Result<bool> {
        match &mut self.0 {
            Source::Whole(_) => Ok(false),
            Source::Followed(followed) => followed.read_new(),
        }
    }

    fn store(&self) -> &Store {
        match &self.0 {
            Source::Whole(store) => store,
            Source::Followed(followed) => &followed.store,
        }
    }
}

impl Followed {
    /// See [`KeyLog::read_new`]. Nothing is kept open, so the file can be created or replaced at any time.
    fn read_new(&mut self) -> io::Result<bool> {
        let size = match std::fs::metadata(&self.path) {
            Ok(metadata) if metadata.is_file() => metadata.len(),
            // The size of a directory or a device can be 0: it would look like an empty file.
            Ok(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "the key log is not a regular file",
                ));
            }
            // Not created yet, or removed: the next one is another file.
            Err(error) if error.kind() == io::ErrorKind::NotFound => 0,
            Err(error) => return Err(error),
        };
        if size == self.size {
            return Ok(false);
        }
        if size < self.size {
            self.read = 0;
        }
        self.size = size;
        let added = size.saturating_sub(self.read);
        if added == 0 {
            return Ok(false);
        }
        let mut file = File::open(&self.path)?;
        file.seek(SeekFrom::Start(self.read))?;
        // With its final size, so that it does not move and leave a copy of the secrets.
        let capacity = usize::try_from(added).map_err(io::Error::other)?;
        let mut text = Zeroizing::new(Vec::with_capacity(capacity));
        file.take(added).read_to_end(&mut text)?;
        // The rest of the last line may not be written yet.
        let unfinished = text
            .iter()
            .rev()
            .take_while(|byte| !is_line_end(**byte))
            .count();
        let finished = text.len().saturating_sub(unfinished);
        text.truncate(finished);
        if text.is_empty() {
            return Ok(false);
        }
        self.store.read(&text);
        self.read = self.read.saturating_add(text.len() as u64);
        while self.store.connections.len() > MAX_FOLLOWED {
            self.store.connections.pop_front();
        }
        Ok(true)
    }
}

/// What was read of a key log.
#[derive(Clone, Default)]
struct Store {
    /// The first one in the file is the first.
    connections: LinkedHashMap<ClientRandom, Secrets>,
    invalid_lines: usize,
}

impl Store {
    fn read(&mut self, text: &[u8]) {
        // CRLF gives an empty line more, which is ignored.
        for line in text.split(|byte| is_line_end(*byte)) {
            match read_line(line) {
                Line::Secret(random, label, secret) => self.insert(random, label, secret),
                Line::Ignored => {}
                Line::Invalid => self.invalid_lines = self.invalid_lines.saturating_add(1),
            }
        }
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

/// Lines end in CRLF, CR or LF (RFC 9850, 2).
const fn is_line_end(byte: u8) -> bool {
    matches!(byte, b'\r' | b'\n')
}

impl fmt::Debug for KeyLog {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeyLog")
            .field("connections", &self.len())
            .field("invalid_lines", &self.invalid_lines())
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
    // The names of TLS 1.2 (RFC 9850, 2.2) and TLS 1.3 (RFC 9850, 2.1).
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
