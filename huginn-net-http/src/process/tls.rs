//! The requests that a client sends over TLS, with the secrets of a key log.

use super::flow::{HttpProcessors, MAX_BUFFERED_BYTES};
use super::requests::{ReadRequests, RequestReader};
use crate::error::HuginnNetHttpError;
use crate::keylog::client::{ClientRecords, Opened};
use crate::keylog::record::Record;
use crate::keylog::{ClientHello, DecryptError, HelloReader, KeyLog, ServerHello};
use crate::shared::parse::Parsed;
use crate::shared::reassembly::StreamHead;

/// Reads a connection that may be TLS.
///
/// It is given up, without an error, if it is not TLS or the key log does not have its secrets. If the key
/// log can grow, what the client sends waits for them.
pub(super) struct TlsReader {
    secrets: SecretsState,
    /// What the client sent and is not read yet.
    client: StreamHead,
    client_hello: Hello<ClientHello>,
    /// What the server sent, until its ServerHello.
    server: StreamHead,
    server_hello: Hello<ServerHello>,
    /// Once both messages are read.
    records: Option<ClientRecords>,
    /// A decrypted record.
    plaintext: Vec<u8>,
    /// Where the next decrypted data is, as if it was sent without TLS from 0.
    sequence: u32,
    requests: RequestReader,
    /// Whether to read every request.
    all: bool,
}

/// Whether the key log has the secrets of a connection.
#[derive(Clone, Copy, PartialEq, Eq)]
enum SecretsState {
    /// There is no ClientHello yet: it may not be TLS.
    Unknown,
    /// They are not there, or they do not open what the client sends.
    Missing,
    Found,
}

/// The first message of one side.
enum Hello<T> {
    Arriving(HelloReader),
    Read(T),
    /// Why it cannot be read. It is an error once the key log has the secrets.
    Broken(DecryptError),
}

impl<T> Hello<T> {
    /// Reads it from the records of `stream`, if it is there.
    ///
    /// # Errors
    /// If the data is not that message.
    fn read(
        &mut self,
        stream: &mut StreamHead,
        parse: impl Fn(&HelloReader) -> Result<Parsed<T>, DecryptError>,
    ) -> Result<(), DecryptError> {
        let Self::Arriving(reader) = self else {
            return Ok(());
        };
        let mut done: usize = 0;
        while let Some(data) = stream.head().get(done..) {
            let Parsed::Complete((size, record)) = Record::read(data)? else {
                break;
            };
            done = done.saturating_add(size);
            reader.push(&record, MAX_BUFFERED_BYTES)?;
            if let Parsed::Complete(hello) = parse(reader)? {
                *self = Self::Read(hello);
                break;
            }
        }
        stream.consume(done);
        Ok(())
    }
}

impl TlsReader {
    /// For the connection whose SYN carried `syn_sequence`.
    pub(super) fn new(syn_sequence: u32, all: bool) -> Self {
        Self {
            secrets: SecretsState::Unknown,
            client: StreamHead::from_syn(syn_sequence),
            client_hello: Hello::Arriving(HelloReader::default()),
            server: StreamHead::new(),
            server_hello: Hello::Arriving(HelloReader::default()),
            records: None,
            plaintext: Vec::new(),
            sequence: 0,
            requests: RequestReader::new(StreamHead::starting_at(0), all),
            all,
        }
    }

    /// Whether there is nothing else to read.
    pub(super) fn is_done(&self) -> bool {
        self.client.is_done()
    }

    /// Whether it is TLS with secrets, and there is more to read.
    pub(super) fn is_reading(&self) -> bool {
        self.secrets == SecretsState::Found && !self.is_done()
    }

    /// Whether it is, or was, TLS whose secrets are not in the key log.
    pub(super) fn is_undecrypted(&self) -> bool {
        self.secrets == SecretsState::Missing
    }

    /// Reads nothing else, and frees what it held.
    pub(super) fn close(&mut self) {
        self.client.close();
        self.server.close();
        self.records = None;
        self.plaintext = Vec::new();
        self.requests.close();
    }

    /// The server sends nothing else. Without its ServerHello, nothing can be read.
    pub(super) fn close_server(&mut self) {
        if matches!(self.server_hello, Hello::Arriving(_)) {
            self.close();
        }
    }

    /// The SYN+ACK of the server.
    pub(super) fn begin_server(&mut self, syn_sequence: u32) {
        self.server.begin(syn_sequence);
    }

    /// Whether a request has started to arrive and is not complete.
    pub(super) fn is_half_read(&self, processors: &HttpProcessors) -> bool {
        self.requests.is_half_read(processors)
    }

    /// Reads a segment of the server. What the client sent before is read with its next packet: it has to
    /// acknowledge this one.
    pub(super) fn feed_server(
        &mut self,
        sequence: u32,
        payload: &[u8],
    ) -> Option<HuginnNetHttpError> {
        if self.is_done() || !matches!(self.server_hello, Hello::Arriving(_)) {
            return None;
        }
        let is_lost = self.server.is_too_far(sequence, MAX_BUFFERED_BYTES);
        self.server.push(sequence, payload, MAX_BUFFERED_BYTES);
        let read = self
            .server_hello
            .read(&mut self.server, HelloReader::server_hello);
        let error = match (read, &self.server_hello) {
            (Err(error), _) => error,
            (Ok(()), Hello::Arriving(_)) if is_lost || self.server.held() > MAX_BUFFERED_BYTES => {
                DecryptError::Missing
            }
            (Ok(()), Hello::Arriving(_)) => return None,
            (Ok(()), Hello::Read(_) | Hello::Broken(_)) => {
                self.server.close();
                return None;
            }
        };
        if self.secrets == SecretsState::Found {
            return self.fail(error.into());
        }
        self.server.close();
        self.server_hello = Hello::Broken(error);
        None
    }

    /// The requests that end in this segment of the client, which may be empty.
    pub(super) fn feed_client(
        &mut self,
        sequence: u32,
        payload: &[u8],
        processors: &HttpProcessors,
        keylog: &mut KeyLog,
    ) -> ReadRequests {
        let mut read = ReadRequests::default();
        if self.is_done() {
            return read;
        }
        let is_lost = !payload.is_empty() && self.client.is_too_far(sequence, MAX_BUFFERED_BYTES);
        self.client.push(sequence, payload, MAX_BUFFERED_BYTES);
        let error = match self.read_client(processors, keylog, &mut read) {
            Err(error) => self.fail(error),
            Ok(()) if self.is_done() => None,
            // A record was not captured, or the ServerHello.
            Ok(()) if is_lost || self.client.held() > MAX_BUFFERED_BYTES => {
                self.fail(DecryptError::Missing.into())
            }
            Ok(()) => None,
        };
        if let Some(error) = error {
            read.fail(error);
        }
        read
    }

    /// Gives the connection up. An error of its TLS is only of interest if the key log has its secrets.
    fn fail(&mut self, error: HuginnNetHttpError) -> Option<HuginnNetHttpError> {
        self.close();
        match error {
            HuginnNetHttpError::Decrypt(_) if self.secrets != SecretsState::Found => None,
            error => Some(error),
        }
    }

    /// Starts to decrypt, once both hellos and the secrets are there. Gives the connection up if the
    /// secrets cannot come.
    ///
    /// # Errors
    /// If it cannot be decrypted, or the key log cannot be read.
    fn start(&mut self, keylog: &mut KeyLog) -> Result<(), HuginnNetHttpError> {
        let Hello::Read(client) = &self.client_hello else {
            return Ok(());
        };
        loop {
            self.secrets = SecretsState::Missing;
            if let Some(secrets) = keylog.secrets(&client.random) {
                self.secrets = SecretsState::Found;
                match &self.server_hello {
                    Hello::Arriving(_) => return Ok(()),
                    Hello::Broken(error) => return Err((*error).into()),
                    Hello::Read(server) => {
                        self.records = ClientRecords::new(secrets, client, server)?;
                    }
                }
                if self.records.is_some() {
                    return Ok(());
                }
                // Not the ones of this version of TLS, or not all of them.
                self.secrets = SecretsState::Missing;
            }
            if !keylog.can_grow() {
                self.close();
                return Ok(());
            }
            // The client writes them after the ServerHello.
            if matches!(self.server_hello, Hello::Arriving(_)) || !keylog.read_new()? {
                return Ok(());
            }
        }
    }

    /// Reads the data of the client that has arrived.
    ///
    /// # Errors
    /// If nothing else can be read.
    fn read_client(
        &mut self,
        processors: &HttpProcessors,
        keylog: &mut KeyLog,
        read: &mut ReadRequests,
    ) -> Result<(), HuginnNetHttpError> {
        self.client_hello
            .read(&mut self.client, HelloReader::client_hello)?;
        if self.records.is_none() {
            self.start(keylog)?;
        }
        let Some(records) = &mut self.records else {
            return Ok(());
        };

        let mut done: usize = 0;
        let mut is_end = false;
        while let (Some(data), false) = (self.client.head().get(done..), is_end) {
            let Parsed::Complete((size, record)) = Record::read(data)? else {
                break;
            };
            done = done.saturating_add(size);
            let opened = records.open(&record, &mut self.plaintext, MAX_BUFFERED_BYTES)?;
            self.secrets = match opened {
                Opened::Skipped => SecretsState::Missing,
                Opened::Nothing | Opened::Data => SecretsState::Found,
            };
            match opened {
                Opened::Nothing | Opened::Skipped => {}
                Opened::Data => {
                    // As in a connection without TLS: a request that is broken does not hide the next.
                    if self.all && processors.is_request(&self.plaintext) {
                        self.requests.restart(self.sequence);
                    }
                    read.decrypted = Some(records.transport());
                    read.add(
                        self.requests
                            .feed(self.sequence, &self.plaintext, processors),
                    );
                    // Sequence numbers wrap, so the upper bits do not matter.
                    self.sequence = self.sequence.wrapping_add(self.plaintext.len() as u32);
                    is_end = self.requests.is_done() && !self.all;
                }
            }
        }
        if is_end {
            self.close();
        } else if done > 0 {
            self.client.consume(done);
        }
        Ok(())
    }
}
