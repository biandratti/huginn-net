//! Connection tracking: reassembles the ClientHellos of each connection.

use super::FlowKey;
use super::tls::{
    MAX_CLIENT_HELLO, MAX_PLAINTEXT, has_tls_version, is_handshake_record, parse_tls_client_hello,
};
use crate::error::HuginnNetTlsError;
use crate::fingerprint::ClientHello;
use crate::shared::connections::Connections;
use crate::shared::parsed::Parsed;
use crate::shared::reassembly::{Head, StreamHead};
use std::time::Duration;
use tls_parser::{TlsHandshakeType, TlsRecordType, parse_tls_record_header};

/// Record type of a handshake message.
const HANDSHAKE: u8 = TlsRecordType::Handshake.0;

/// Handshake message type of a ClientHello.
const CLIENT_HELLO: u8 = TlsHandshakeType::ClientHello.0;

/// How long a connection is tracked since its SYN, and since its first data, without a FIN or RST. As
/// p0f (`CONN_MAX_AGE`).
const FLOW_TTL: Duration = Duration::from_secs(30);

/// The connections of one analyzer, or of one worker in parallel mode.
///
/// SYNs are kept apart from the connections with data. Every port sends SYNs, so in a single cache
/// a burst of them would evict a ClientHello that is half read.
pub struct TlsFlows {
    /// Connections without client data yet: the sequence number of the client's SYN.
    opened: Connections<FlowKey, u32>,
    /// Connections whose ClientHello is being read, or was. Those are kept until they close, to
    /// tell a second ClientHello from a copy of the first.
    reading: Connections<FlowKey, Client>,
    evicted: u64,
}

/// Client side of a connection with data.
struct Client {
    /// Sequence number of its SYN: the one before its first byte.
    syn_sequence: u32,
    /// The ClientHello being read. Done once it is read.
    hello: StreamHead,
    /// Sequence number of the packet that completed the last ClientHello.
    read_at: Option<u32>,
}

impl Client {
    const fn new(syn_sequence: u32) -> Self {
        Self { syn_sequence, hello: StreamHead::from_syn(syn_sequence), read_at: None }
    }

    /// Adds data. Returns each ClientHello once, or why it cannot be read.
    ///
    /// The server can ask for a second one (HelloRetryRequest). TCP sends a lost packet again with
    /// the same sequence number, so only a later one can bring it.
    fn feed(
        &mut self,
        sequence: u32,
        payload: &[u8],
    ) -> Option<Result<ClientHello, HuginnNetTlsError>> {
        if self
            .read_at
            .is_some_and(|read_at| self.hello.is_done() && is_after(sequence, read_at))
            && starts_client_hello(payload)
        {
            self.hello = StreamHead::new();
        }
        let client_hello = self
            .hello
            .feed(sequence, payload, MAX_CLIENT_HELLO, read_head)?;
        self.read_at = Some(sequence);
        Some(client_hello)
    }

    /// Whether the data is not TLS: done without any ClientHello.
    const fn is_given_up(&self) -> bool {
        self.hello.is_done() && self.read_at.is_none()
    }
}

impl TlsFlows {
    /// Tracks at most `max_connections` connections without data, and as many with data.
    #[must_use]
    pub fn new(max_connections: usize) -> Self {
        Self {
            opened: Connections::new(max_connections, FLOW_TTL),
            reading: Connections::new(max_connections, FLOW_TTL),
            evicted: 0,
        }
    }

    /// Connections evicted with results pending, since the last call.
    #[doc(hidden)]
    pub fn take_evicted(&mut self) -> u64 {
        std::mem::take(&mut self.evicted)
    }

    /// Connections tracked, with and without data.
    #[doc(hidden)]
    pub fn tracked(&mut self) -> usize {
        self.opened.count().saturating_add(self.reading.count())
    }

    /// Starts a connection, over again if the ports are reused, on the client's SYN. A copy of its SYN
    /// does not (RFC 9293, 3.10.7.4).
    pub(super) fn open(&mut self, key: FlowKey, syn_sequence: u32) {
        if self
            .reading
            .get_mut(&key)
            .is_some_and(|client| client.syn_sequence == syn_sequence)
        {
            return;
        }
        self.reading.remove(&key);
        // Not a loss: a ClientHello is read without its SYN too.
        let _ = self.opened.insert(key, syn_sequence);
    }

    /// Adds client data. Returns each ClientHello once, when it is complete, or why it cannot be
    /// read.
    ///
    /// Without a known SYN, only the start of a ClientHello starts a connection.
    pub(super) fn feed(
        &mut self,
        key: FlowKey,
        sequence: u32,
        payload: &[u8],
    ) -> Option<Result<ClientHello, HuginnNetTlsError>> {
        if let Some(client) = self.reading.get_mut(&key) {
            let client_hello = client.feed(sequence, payload);
            if client.is_given_up() {
                self.reading.remove(&key);
            }
            return client_hello;
        }
        let syn_sequence = match self.opened.remove(&key) {
            Some(syn_sequence) => syn_sequence,
            None if starts_client_hello(payload) => sequence.wrapping_sub(1),
            None => return None,
        };
        let mut client = Client::new(syn_sequence);
        let client_hello = client.feed(sequence, payload);
        // Given up at once if it is not TLS: never takes a place in `reading`.
        if !client.is_given_up() {
            let evicted = self.reading.insert(key, client);
            if evicted.is_some_and(|client| !client.hello.is_done()) {
                self.evicted = self.evicted.saturating_add(1);
            }
        }
        client_hello
    }

    /// Forgets the connection a FIN or RST belongs to, sent by either side.
    pub(super) fn close(&mut self, (src_ip, dst_ip, src_port, dst_port): FlowKey) {
        for key in [(src_ip, dst_ip, src_port, dst_port), (dst_ip, src_ip, dst_port, src_port)] {
            // A connection is in one of the two.
            if self.reading.remove(&key).is_none() {
                self.opened.remove(&key);
            }
        }
    }
}

/// Whether `sequence` comes after `other`. Sequence numbers wrap (RFC 9293, 3.4).
const fn is_after(sequence: u32, other: u32) -> bool {
    let distance = sequence.wrapping_sub(other);
    distance != 0 && distance < 1 << 31
}

/// `data` without the ChangeCipherSpec record, one byte with a 1, that a client may send right before
/// its second ClientHello (RFC 9846, E.4).
fn skip_change_cipher_spec(data: &[u8]) -> &[u8] {
    match parse_tls_record_header(data) {
        Ok(([1, next @ ..], header))
            if header.record_type == TlsRecordType::ChangeCipherSpec
                && header.len == 1
                && has_tls_version(&header) =>
        {
            next
        }
        _ => data,
    }
}

/// Whether `payload` starts a ClientHello record.
fn starts_client_hello(payload: &[u8]) -> bool {
    parse_tls_record_header(skip_change_cipher_spec(payload)).is_ok_and(|(body, header)| {
        is_handshake_record(&header) && body.first() == Some(&CLIENT_HELLO)
    })
}

/// Reads the ClientHello at the start of the client's data. Rejected if there is none.
fn read_head(data: &[u8]) -> Head<Result<ClientHello, HuginnNetTlsError>> {
    let hello = skip_change_cipher_spec(data);
    // Not TLS is seen in the first bytes, without waiting for a whole record.
    let is_other = match parse_tls_record_header(hello) {
        Ok((body, header)) => {
            !is_handshake_record(&header)
                || header.len > MAX_PLAINTEXT
                || body.first().is_some_and(|&kind| kind != CLIENT_HELLO)
        }
        Err(_) => hello.first().is_some_and(|&kind| kind != HANDSHAKE),
    };
    if is_other {
        return Head::Rejected;
    }
    match parse_tls_client_hello(hello) {
        Ok(Parsed::Complete(client_hello)) => Head::Parsed(Ok(client_hello)),
        Ok(Parsed::Incomplete) if data.len() > MAX_CLIENT_HELLO => {
            Head::Parsed(Err(HuginnNetTlsError::Parse("ClientHello too large".to_string())))
        }
        Ok(Parsed::Incomplete) => Head::Incomplete,
        Err(e) => Head::Parsed(Err(e)),
    }
}
