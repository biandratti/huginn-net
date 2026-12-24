//! Connection tracking: reassembles the client side of each connection until its ClientHello.

use super::FlowKey;
use super::tls::{is_tls_traffic, parse_tls_client_hello};
use crate::fingerprint::Signature;
use crate::shared::reassembly::{Head, StreamHead};
use std::time::Duration;
use tracing::debug;
use ttl_cache::TtlCache;

/// Max plaintext record, header included (RFC 8446, 5.1). Also the per-flow buffer limit.
const MAX_CLIENT_HELLO_RECORD: usize = 16_389;

/// TLS record header length.
const RECORD_HEADER_LEN: usize = 5;

/// Handshake message type of a ClientHello.
const CLIENT_HELLO: u8 = 0x01;

/// How long a connection is tracked without a FIN or RST.
const FLOW_TTL: Duration = Duration::from_secs(20);

/// The connections of one analyzer, or of one worker in parallel mode.
///
/// SYNs are kept apart from the connections with data. Every port sends SYNs, so in a single cache
/// a burst of them would evict a ClientHello that is half read.
pub struct TlsFlows {
    /// Connections without client data yet: the sequence number of the client's SYN.
    opened: TtlCache<FlowKey, u32>,
    /// Connections whose ClientHello is being read, or was. Those are kept until they close, so
    /// retransmissions are not reported again.
    reading: TtlCache<FlowKey, StreamHead>,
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

    /// Adds client data. Returns the ClientHello once, when it is complete.
    ///
    /// Without a known SYN, only the start of a ClientHello starts a connection.
    pub(super) fn feed(
        &mut self,
        key: FlowKey,
        sequence: u32,
        payload: &[u8],
    ) -> Option<Signature> {
        let read = |client: &mut StreamHead| {
            client.feed(sequence, payload, MAX_CLIENT_HELLO_RECORD, read_client_hello)
        };
        if let Some(client) = self.reading.get_mut(&key) {
            let was_done = client.is_done();
            let signature = read(client);
            if !was_done && client.is_done() && signature.is_none() {
                self.reading.remove(&key);
            }
            return signature;
        }
        let mut client = match self.opened.remove(&key) {
            Some(syn_sequence) => StreamHead::from_syn(syn_sequence),
            None if starts_client_hello(payload) => StreamHead::new(),
            None => return None,
        };
        let signature = read(&mut client);
        // Given up at once if it is not TLS: never takes a place in `reading`.
        if signature.is_some() || !client.is_done() {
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

/// Whether `payload` starts a ClientHello record.
fn starts_client_hello(payload: &[u8]) -> bool {
    is_tls_traffic(payload) && payload.get(RECORD_HEADER_LEN) == Some(&CLIENT_HELLO)
}

/// Reads the ClientHello at the start of the client's data.
fn read_client_hello(data: &[u8]) -> Head<Signature> {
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
