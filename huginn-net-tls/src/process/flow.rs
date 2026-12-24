//! Connection tracking: reassembles the ClientHellos of each connection.

use super::FlowKey;
use super::tls::{is_tls_traffic, parse_tls_client_hello};
use crate::fingerprint::Signature;
use crate::shared::reassembly::{Head, StreamHead};
use std::time::Duration;
use tracing::debug;
use ttl_cache::TtlCache;

/// Max plaintext record, header included (RFC 9846, 5.1). Also the per-flow buffer limit.
const MAX_CLIENT_HELLO_RECORD: usize = 16_389;

/// TLS record header length.
const RECORD_HEADER_LEN: usize = 5;

/// Handshake message type of a ClientHello.
const CLIENT_HELLO: u8 = 0x01;

/// Record a client may send right before its second ClientHello, in middlebox compatibility mode
/// (RFC 9846).
const CHANGE_CIPHER_SPEC: [u8; 6] = [0x14, 0x03, 0x03, 0x00, 0x01, 0x01];

/// How long a connection is tracked without a FIN or RST.
const FLOW_TTL: Duration = Duration::from_secs(20);

/// The connections of one analyzer, or of one worker in parallel mode.
///
/// SYNs are kept apart from the connections with data. Every port sends SYNs, so in a single cache
/// a burst of them would evict a ClientHello that is half read.
pub struct TlsFlows {
    /// Connections without client data yet: the sequence number of the client's SYN.
    opened: TtlCache<FlowKey, u32>,
    /// Connections whose ClientHello is being read, or was. Those are kept until they close, to
    /// tell a second ClientHello from a copy of the first.
    reading: TtlCache<FlowKey, Client>,
}

/// Client side of a connection with data.
struct Client {
    /// The ClientHello being read. Done once it is read.
    hello: StreamHead,
    /// Sequence number of the packet that completed the last ClientHello.
    read_at: Option<u32>,
}

impl Client {
    const fn new(hello: StreamHead) -> Self {
        Self { hello, read_at: None }
    }

    /// Adds data. Returns each ClientHello once.
    ///
    /// The server can ask for a second one (HelloRetryRequest). TCP sends a lost packet again with
    /// the same sequence number, so only a later one can bring it.
    fn feed(&mut self, sequence: u32, payload: &[u8]) -> Option<Signature> {
        if self
            .read_at
            .is_some_and(|read_at| self.hello.is_done() && is_after(sequence, read_at))
            && starts_client_hello(payload)
        {
            self.hello = StreamHead::new();
        }
        let signature =
            self.hello
                .feed(sequence, payload, MAX_CLIENT_HELLO_RECORD, read_client_hello)?;
        self.read_at = Some(sequence);
        Some(signature)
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
        Self { opened: TtlCache::new(max_connections), reading: TtlCache::new(max_connections) }
    }

    /// Connections tracked, with and without data.
    #[doc(hidden)]
    pub fn tracked(&mut self) -> usize {
        self.opened
            .iter()
            .count()
            .saturating_add(self.reading.iter().count())
    }

    /// Starts a connection, over again if the ports are reused, on the client's SYN.
    pub(super) fn open(&mut self, key: FlowKey, syn_sequence: u32) {
        self.reading.remove(&key);
        self.opened.insert(key, syn_sequence, FLOW_TTL);
    }

    /// Adds client data. Returns each ClientHello once, when it is complete.
    ///
    /// Without a known SYN, only the start of a ClientHello starts a connection.
    pub(super) fn feed(
        &mut self,
        key: FlowKey,
        sequence: u32,
        payload: &[u8],
    ) -> Option<Signature> {
        if let Some(client) = self.reading.get_mut(&key) {
            let signature = client.feed(sequence, payload);
            if client.is_given_up() {
                self.reading.remove(&key);
            }
            return signature;
        }
        let mut client = match self.opened.remove(&key) {
            Some(syn_sequence) => Client::new(StreamHead::from_syn(syn_sequence)),
            None if starts_client_hello(payload) => Client::new(StreamHead::new()),
            None => return None,
        };
        let signature = client.feed(sequence, payload);
        // Given up at once if it is not TLS: never takes a place in `reading`.
        if !client.is_given_up() {
            self.reading.insert(key, client, FLOW_TTL);
        }
        signature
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

/// `data` without the ChangeCipherSpec that may come before a second ClientHello.
fn skip_change_cipher_spec(data: &[u8]) -> &[u8] {
    data.strip_prefix(&CHANGE_CIPHER_SPEC).unwrap_or(data)
}

/// Whether `payload` starts a ClientHello record.
fn starts_client_hello(payload: &[u8]) -> bool {
    let payload = skip_change_cipher_spec(payload);
    is_tls_traffic(payload) && payload.get(RECORD_HEADER_LEN) == Some(&CLIENT_HELLO)
}

/// Reads the ClientHello at the start of the client's data.
fn read_client_hello(data: &[u8]) -> Head<Signature> {
    let data = skip_change_cipher_spec(data);
    let Some(header) = data.get(..RECORD_HEADER_LEN) else {
        return if data.first().is_some_and(|&b| b != 0x16) {
            Head::Rejected
        } else {
            Head::Incomplete
        };
    };
    if !is_tls_traffic(header) {
        return Head::Rejected;
    }
    let record_len = usize::from(u16::from_be_bytes([header[3], header[4]]));
    let needed = record_len.saturating_add(RECORD_HEADER_LEN);
    if needed > MAX_CLIENT_HELLO_RECORD
        || data
            .get(RECORD_HEADER_LEN)
            .is_some_and(|&kind| kind != CLIENT_HELLO)
    {
        return Head::Rejected;
    }
    let Some(record) = data.get(..needed) else {
        return Head::Incomplete;
    };
    match parse_tls_client_hello(record) {
        Ok(signature) => Head::Parsed(signature),
        Err(e) => {
            debug!("ClientHello not parsed, giving up the flow: {e}");
            Head::Rejected
        }
    }
}
