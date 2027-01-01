//! Opens the records of a client, and follows the changes of its key.

use super::error::DecryptError;
use super::handshake::{
    ClientHello, END_OF_EARLY_DATA, FINISHED, KEY_UPDATE, MessageTracker, ServerHello,
};
use super::record::{
    ALERT, APPLICATION_DATA, CHANGE_CIPHER_SPEC, CipherSuite, Decryptor, HANDSHAKE, Record,
};
use super::schedule::{next_secret, tls12_keys, tls13_keys};
use super::store::{Secret, Secrets};
use crate::http::{TlsVersion, Transport};

/// What opening a record gave.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Opened {
    /// Data of the application, in the output.
    Data,
    /// Nothing for the application.
    Nothing,
    /// No secret opens it, and it may be early data that the server did not accept.
    Skipped,
}

/// The records of the client after its ClientHello.
pub(crate) struct ClientRecords {
    suite: CipherSuite,
    state: State,
}

enum State {
    Tls12(Tls12),
    Tls13(Box<Tls13>),
}

impl ClientRecords {
    /// `None` if `secrets` does not have all the ones that the client uses with this version.
    ///
    /// # Errors
    /// If a secret is not one of the cipher suite.
    pub(crate) fn new(
        secrets: &Secrets,
        client: &ClientHello,
        server: &ServerHello,
    ) -> Result<Option<Self>, DecryptError> {
        let suite = server.suite;
        let state = match suite.version() {
            TlsVersion::Tls12 => {
                let Some(master) = &secrets.master else {
                    return Ok(None);
                };
                let keys = tls12_keys(suite, master, &client.random, &server.random)?;
                let decryptor = Decryptor::new(suite, keys)?;
                State::Tls12(Tls12 { decryptor, stage: Stage12::Clear })
            }
            TlsVersion::Tls13 => {
                let (Some(handshake), Some(application)) =
                    (&secrets.handshake, &secrets.application)
                else {
                    return Ok(None);
                };
                let early = match (client.offers_early_data, &secrets.early) {
                    (false, _) => None,
                    (true, Some(early)) => early_decryptor(suite, early)?,
                    // A request could be lost, and the next one taken for the first.
                    (true, None) => return Ok(None),
                };
                State::Tls13(Box::new(Tls13 {
                    suite,
                    stage: Stage13::Handshake(Handshake {
                        early,
                        early_data: Vec::new(),
                        skipped: client.offers_early_data.then_some(0),
                        decryptor: Decryptor::new(suite, tls13_keys(suite, handshake)?)?,
                    }),
                    messages: MessageTracker::default(),
                    secret: application.clone(),
                    application: Decryptor::new(suite, tls13_keys(suite, application)?)?,
                }))
            }
        };
        Ok(Some(Self { suite, state }))
    }

    /// How the connection is encrypted.
    pub(crate) fn transport(&self) -> Transport {
        self.suite.transport()
    }

    /// Opens the next record into `output`. `limit` is the most early data that is held, or
    /// skipped.
    ///
    /// # Errors
    /// If the rest of the connection cannot be read.
    pub(crate) fn open(
        &mut self,
        record: &Record<'_>,
        output: &mut Vec<u8>,
        limit: usize,
    ) -> Result<Opened, DecryptError> {
        match &mut self.state {
            State::Tls12(state) => state.open(record, output),
            State::Tls13(state) => state.open(record, output, limit),
        }
    }
}

/// The server can choose another suite than the one of the early data, and then it does not accept it
/// (RFC 9846, 4.3.10).
fn early_decryptor(suite: CipherSuite, early: &Secret) -> Result<Option<Decryptor>, DecryptError> {
    match tls13_keys(suite, early) {
        Ok(keys) => Decryptor::new(suite, keys).map(Some),
        // The size of another hash.
        Err(DecryptError::WrongSecret) => Ok(None),
        Err(error) => Err(error),
    }
}

/// TLS 1.2 (RFC 5246, 7.3): the client encrypts from its ChangeCipherSpec, and its Finished comes next.
struct Tls12 {
    decryptor: Decryptor,
    stage: Stage12,
}

enum Stage12 {
    Clear,
    Finished,
    Application,
}

impl Tls12 {
    fn open(&mut self, record: &Record<'_>, output: &mut Vec<u8>) -> Result<Opened, DecryptError> {
        if matches!(self.stage, Stage12::Clear) {
            return match record.content_type() {
                CHANGE_CIPHER_SPEC => {
                    self.stage = Stage12::Finished;
                    Ok(Opened::Nothing)
                }
                HANDSHAKE | ALERT => Ok(Opened::Nothing),
                _ => Err(DecryptError::Malformed),
            };
        }
        match (self.decryptor.open(record, output)?, &self.stage) {
            (HANDSHAKE, Stage12::Finished) => {
                self.stage = Stage12::Application;
                Ok(Opened::Nothing)
            }
            (HANDSHAKE, _) => Err(DecryptError::Renegotiation),
            (APPLICATION_DATA, Stage12::Application) => Ok(Opened::Data),
            (ALERT, _) => Ok(Opened::Nothing),
            _ => Err(DecryptError::Malformed),
        }
    }
}

/// TLS 1.3 (RFC 9846, 2 and 2.3).
struct Tls13 {
    suite: CipherSuite,
    stage: Stage13,
    messages: MessageTracker,
    /// The secret of `application`, for the next one.
    secret: Secret,
    application: Decryptor,
}

enum Stage13 {
    /// Until the Finished of the client.
    Handshake(Handshake),
    Application,
}

struct Handshake {
    /// Until the early data ends. `None` too if its secret is of another suite.
    early: Option<Decryptor>,
    /// Held until it is known that the server accepted it: if not, the client sends it again.
    early_data: Vec<u8>,
    /// Bytes of the records that no secret opens. They may be early data of another suite, until one record
    /// opens: from there it is `None`, and nothing can be skipped.
    skipped: Option<usize>,
    decryptor: Decryptor,
}

impl Tls13 {
    fn open(
        &mut self,
        record: &Record<'_>,
        output: &mut Vec<u8>,
        limit: usize,
    ) -> Result<Opened, DecryptError> {
        match record.content_type() {
            APPLICATION_DATA => {}
            // Sent only for the devices on the path (RFC 9846, E.4).
            CHANGE_CIPHER_SPEC => return Ok(Opened::Nothing),
            // Without encryption: the second ClientHello, after a HelloRetryRequest.
            HANDSHAKE | ALERT if matches!(self.stage, Stage13::Handshake(_)) => {
                return Ok(Opened::Nothing);
            }
            _ => return Err(DecryptError::Malformed),
        }
        let Stage13::Handshake(handshake) = &mut self.stage else {
            return self.open_application(record, output);
        };
        let content_type = match handshake.open(record, output, limit)? {
            OpenedWith::Early(APPLICATION_DATA) => {
                if handshake.early_data.len().saturating_add(output.len()) > limit {
                    return Err(DecryptError::TooLarge);
                }
                handshake.early_data.append(output);
                return Ok(Opened::Nothing);
            }
            OpenedWith::Early(HANDSHAKE) => {
                if self.messages.read(output) != Some(END_OF_EARLY_DATA) {
                    return Err(DecryptError::Malformed);
                }
                // The server accepted it.
                *output = std::mem::take(&mut handshake.early_data);
                handshake.end_early_data();
                return Ok(Opened::Data);
            }
            OpenedWith::Early(content_type) => content_type,
            OpenedWith::Handshake(content_type) => {
                handshake.end_early_data();
                content_type
            }
            OpenedWith::Nothing => return Ok(Opened::Skipped),
        };
        match content_type {
            HANDSHAKE => {
                if self.messages.read(output) == Some(FINISHED) {
                    self.stage = Stage13::Application;
                }
                Ok(Opened::Nothing)
            }
            ALERT => Ok(Opened::Nothing),
            _ => Err(DecryptError::Malformed),
        }
    }

    fn open_application(
        &mut self,
        record: &Record<'_>,
        output: &mut Vec<u8>,
    ) -> Result<Opened, DecryptError> {
        match self.application.open(record, output)? {
            APPLICATION_DATA => Ok(Opened::Data),
            HANDSHAKE => {
                if self.messages.read(output) == Some(KEY_UPDATE) {
                    self.secret = next_secret(self.suite, &self.secret)?;
                    let keys = tls13_keys(self.suite, &self.secret)?;
                    self.application = Decryptor::new(self.suite, keys)?;
                }
                Ok(Opened::Nothing)
            }
            ALERT => Ok(Opened::Nothing),
            _ => Err(DecryptError::Malformed),
        }
    }
}

/// The key that opened a record, with the content type.
enum OpenedWith {
    Early(u8),
    Handshake(u8),
    /// None of them: early data to skip.
    Nothing,
}

impl Handshake {
    fn open(
        &mut self,
        record: &Record<'_>,
        output: &mut Vec<u8>,
        limit: usize,
    ) -> Result<OpenedWith, DecryptError> {
        if let Some(early) = &mut self.early {
            match early.open(record, output) {
                Ok(content_type) => {
                    self.skipped = None;
                    return Ok(OpenedWith::Early(content_type));
                }
                Err(DecryptError::WrongSecret) => {}
                Err(error) => return Err(error),
            }
        }
        match (self.decryptor.open(record, output), &mut self.skipped) {
            (Ok(content_type), _) => Ok(OpenedWith::Handshake(content_type)),
            // As a server does with the early data that it does not accept, also with a limit (RFC 9846,
            // 4.3.10).
            (Err(DecryptError::WrongSecret), Some(skipped)) => {
                *skipped = skipped
                    .saturating_add(record.header.len())
                    .saturating_add(record.payload.len());
                if *skipped > limit {
                    return Err(DecryptError::WrongSecret);
                }
                Ok(OpenedWith::Nothing)
            }
            (Err(error), _) => Err(error),
        }
    }

    fn end_early_data(&mut self) {
        self.early = None;
        self.early_data = Vec::new();
        self.skipped = None;
    }
}
