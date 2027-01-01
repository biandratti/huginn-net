//! The requests that a client sends over TLS, with the secrets of a key log.

use super::flow::{HttpProcessors, MAX_BUFFERED_BYTES};
use super::requests::{ReadRequests, RequestReader};
use crate::error::HuginnNetHttpError;
use crate::keylog::client::{ClientRecords, Opened};
use crate::keylog::record::Record;
use crate::keylog::{ClientHello, DecryptError, HelloReader, KeyLog, ServerHello};
use crate::shared::parse::Parsed;
use crate::shared::reassembly::StreamHead;
use std::sync::Arc;

/// Reads a connection that may be TLS.
///
/// It is given up, without an error, if it is not TLS or the key log does not have its secrets: that is
/// known once the ClientHello arrives.
pub(super) struct TlsReader {
    keylog: Arc<KeyLog>,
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

/// The first message of one side.
enum Hello<T> {
    Arriving(HelloReader),
    Read(T),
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
    pub(super) fn new(keylog: Arc<KeyLog>, syn_sequence: u32, all: bool) -> Self {
        Self {
            keylog,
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
    pub(super) fn feed_server(&mut self, sequence: u32, payload: &[u8]) -> Option<DecryptError> {
        if self.is_done() || matches!(self.server_hello, Hello::Read(_)) {
            return None;
        }
        let is_lost = self.server.is_too_far(sequence, MAX_BUFFERED_BYTES);
        self.server.push(sequence, payload, MAX_BUFFERED_BYTES);
        let read = self
            .server_hello
            .read(&mut self.server, HelloReader::server_hello);
        match (read, &self.server_hello) {
            (Err(error), _) => self.fail(error),
            (Ok(()), Hello::Read(_)) => {
                self.server.close();
                None
            }
            (Ok(()), Hello::Arriving(_)) if is_lost || self.server.held() > MAX_BUFFERED_BYTES => {
                self.fail(DecryptError::Missing)
            }
            (Ok(()), Hello::Arriving(_)) => None,
        }
    }

    /// The requests that end in this segment of the client, which may be empty.
    pub(super) fn feed_client(
        &mut self,
        sequence: u32,
        payload: &[u8],
        processors: &HttpProcessors,
    ) -> ReadRequests {
        let mut read = ReadRequests::default();
        if self.is_done() {
            return read;
        }
        let is_lost = !payload.is_empty() && self.client.is_too_far(sequence, MAX_BUFFERED_BYTES);
        self.client.push(sequence, payload, MAX_BUFFERED_BYTES);
        let error = match self.read_client(processors, &mut read) {
            Err(error) => self.fail(error),
            Ok(()) if self.is_done() => None,
            // A record was not captured, or the ServerHello.
            Ok(()) if is_lost || self.client.held() > MAX_BUFFERED_BYTES => {
                self.fail(DecryptError::Missing)
            }
            Ok(()) => None,
        };
        if let Some(error) = error {
            read.fail(HuginnNetHttpError::Decrypt(error));
        }
        read
    }

    /// Gives the connection up. The error is only of interest if the key log has its secrets.
    fn fail(&mut self, error: DecryptError) -> Option<DecryptError> {
        let is_known = matches!(self.client_hello, Hello::Read(_));
        self.close();
        is_known.then_some(error)
    }

    /// Reads the data of the client that has arrived.
    ///
    /// # Errors
    /// If nothing else can be read.
    fn read_client(
        &mut self,
        processors: &HttpProcessors,
        read: &mut ReadRequests,
    ) -> Result<(), DecryptError> {
        if matches!(self.client_hello, Hello::Arriving(_)) {
            self.client_hello
                .read(&mut self.client, HelloReader::client_hello)?;
            if let Hello::Read(hello) = &self.client_hello {
                if self.keylog.secrets(&hello.random).is_none() {
                    self.close();
                    return Ok(());
                }
            }
        }
        if self.records.is_none() {
            let (Hello::Read(client), Hello::Read(server)) =
                (&self.client_hello, &self.server_hello)
            else {
                return Ok(());
            };
            self.records = match self.keylog.secrets(&client.random) {
                Some(secrets) => ClientRecords::new(secrets, client, server)?,
                None => None,
            };
        }
        let Some(records) = &mut self.records else {
            // The secrets of the key log are not the ones of this version of TLS.
            self.close();
            return Ok(());
        };

        let mut done: usize = 0;
        let mut is_end = false;
        while let (Some(data), false) = (self.client.head().get(done..), is_end) {
            let Parsed::Complete((size, record)) = Record::read(data)? else {
                break;
            };
            done = done.saturating_add(size);
            match records.open(&record, &mut self.plaintext, MAX_BUFFERED_BYTES)? {
                Opened::Nothing => {}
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
