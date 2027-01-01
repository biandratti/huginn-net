use crate::error::HuginnNetHttpError;
#[cfg(any(feature = "p0f-request", feature = "akamai"))]
use crate::http::Transport;
#[cfg(any(feature = "p0f-request", feature = "akamai"))]
use crate::http::observable::ObservableHttpRequest;
#[cfg(feature = "p0f-response")]
use crate::http::observable::ObservableHttpResponse;
#[cfg(feature = "keylog")]
use crate::keylog::KeyLog;
use crate::parser::packet::IpPayload;
#[cfg(any(feature = "p0f-request", feature = "akamai"))]
use crate::process::requests::RequestReader;
#[cfg(feature = "keylog")]
use crate::process::tls::TlsReader;
use crate::shared::connections::Connections;
#[cfg(any(feature = "p0f-request", feature = "p0f-response", feature = "akamai"))]
use crate::shared::parse::Parsed;
#[cfg(any(feature = "p0f-request", feature = "p0f-response", feature = "akamai"))]
use crate::shared::reassembly::StreamHead;
#[cfg(feature = "p0f-response")]
use crate::shared::reassembly::{Head, Received};
use crate::shared::stats::FlowCounts;
#[cfg(any(feature = "p0f-request", feature = "p0f-response", feature = "akamai"))]
use pnet::packet::Packet;
use pnet::packet::ipv4::Ipv4Packet;
use pnet::packet::ipv6::Ipv6Packet;
use pnet::packet::tcp::TcpPacket;
use std::net::IpAddr;
use std::time::Duration;

/// Address and port of one side of a connection.
type Endpoint = (IpAddr, u16);

/// Both sides of a connection, the lower one first: the same for packets in both directions.
type ConnectionKey = (Endpoint, Endpoint);

/// Whether `data`, without a whole first line, may start a request. Both the method of HTTP/1 and the
/// preface of HTTP/2 start with a token character (RFC 9110, 5.6.2); TLS and other protocols do not.
#[cfg(any(feature = "p0f-request", feature = "akamai"))]
pub(super) fn may_start_request(data: &[u8]) -> bool {
    data.first()
        .is_none_or(|&byte| crate::http1::parser::is_tchar(byte))
        && (!data.contains(&b'\n') || crate::http2::HTTP2_CONNECTION_PREFACE.starts_with(data))
}

/// Size of the header of an HTTP/2 frame (RFC 9113, 4.1).
#[cfg(feature = "p0f-response")]
const FRAME_HEADER_LEN: usize = 9;

/// Whether `data`, without a whole first line or frame header, may start a response. HTTP/2 has no
/// text to look for, so any data shorter than a frame header may be one.
#[cfg(feature = "p0f-response")]
fn may_start_response(data: &[u8]) -> bool {
    data.len() < FRAME_HEADER_LEN || (data.starts_with(b"HTTP/") && !data.contains(&b'\n'))
}

/// HTTP/1 and HTTP/2 processors: each message goes to the one whose format it has.
/// Empty without features.
pub struct HttpProcessors {
    #[cfg(any(feature = "p0f-request", feature = "p0f-response", feature = "akamai"))]
    pub(super) http1: crate::http1::process::Http1Processor,
    #[cfg(any(feature = "p0f-request", feature = "p0f-response", feature = "akamai"))]
    pub(super) http2: crate::http2::process::Http2Processor,
}

impl HttpProcessors {
    /// Both processors, with their default parsers.
    pub fn new() -> Self {
        Self {
            #[cfg(any(feature = "p0f-request", feature = "p0f-response", feature = "akamai"))]
            http1: crate::http1::process::Http1Processor::new(),
            #[cfg(any(feature = "p0f-request", feature = "p0f-response", feature = "akamai"))]
            http2: crate::http2::process::Http2Processor::new(),
        }
    }

    /// The HTTP/1 or HTTP/2 request at the start of `data`.
    ///
    /// # Errors
    /// [`HuginnNetHttpError::NotHttp`] if it is not one, or another error if it is broken.
    #[cfg(any(feature = "p0f-request", feature = "akamai"))]
    #[inline]
    pub fn parse_request(
        &self,
        data: &[u8],
    ) -> Result<Parsed<ObservableHttpRequest>, HuginnNetHttpError> {
        if self.http1.can_process_request(data) {
            self.http1.process_request(data)
        } else if self.http2.can_process_request(data) {
            self.http2.process_request(data)
        } else if may_start_request(data) {
            Ok(Parsed::Incomplete)
        } else {
            Err(HuginnNetHttpError::NotHttp)
        }
    }

    /// Whether the data starts an HTTP request, for certain.
    #[cfg(any(feature = "p0f-request", feature = "akamai"))]
    pub(super) fn is_request(&self, data: &[u8]) -> bool {
        self.http1.can_process_request(data) || self.http2.can_process_request(data)
    }

    /// The HTTP/1 or HTTP/2 response at the start of `data`.
    ///
    /// # Errors
    /// [`HuginnNetHttpError::NotHttp`] if it is not one, or another error if it is broken.
    #[cfg(feature = "p0f-response")]
    #[inline]
    pub fn parse_response(
        &self,
        data: &[u8],
    ) -> Result<Parsed<ObservableHttpResponse>, HuginnNetHttpError> {
        if self.http1.can_process_response(data) {
            self.http1.process_response(data)
        } else if self.http2.can_process_response(data) {
            self.http2.process_response(data)
        } else if may_start_response(data) {
            Ok(Parsed::Incomplete)
        } else {
            Err(HuginnNetHttpError::NotHttp)
        }
    }

    /// Whether the data, without a whole response, starts one, for certain.
    #[cfg(feature = "p0f-response")]
    fn has_started_response(&self, data: &[u8]) -> bool {
        self.http1.can_process_response(data) || self.http2.has_started_response(data)
    }

    /// Whether the data starts an HTTP response, for certain. Data of other protocols can look like
    /// an HTTP/2 frame.
    #[cfg(feature = "p0f-response")]
    fn is_response(&self, data: &[u8]) -> bool {
        self.http1.can_process_response(data) || self.http2.starts_server_connection(data)
    }
}

impl Default for HttpProcessors {
    fn default() -> Self {
        Self::new()
    }
}

/// What one packet completes.
pub struct ObservableHttpPackage {
    /// The first request of its connection, or every one that ends in the packet. See
    /// [`HttpFlows::with_all_requests`].
    #[cfg(any(feature = "p0f-request", feature = "akamai"))]
    pub http_requests: Vec<ObservableHttpRequest>,
    /// How `http_requests` were read.
    #[cfg(any(feature = "p0f-request", feature = "akamai"))]
    pub transport: Transport,
    /// The first response of its connection.
    #[cfg(feature = "p0f-response")]
    pub http_response: Option<ObservableHttpResponse>,
    /// Why a request or response of the packet cannot be read. The first, if there are several.
    pub error: Option<HuginnNetHttpError>,
}

impl ObservableHttpPackage {
    /// Nothing.
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            #[cfg(any(feature = "p0f-request", feature = "akamai"))]
            http_requests: Vec::new(),
            #[cfg(any(feature = "p0f-request", feature = "akamai"))]
            transport: Transport::Cleartext,
            #[cfg(feature = "p0f-response")]
            http_response: None,
            error: None,
        }
    }
}

/// Max bytes buffered per direction. A longer HTTP head is an error.
///
/// The number is our choice, to bound the memory of a connection: HTTP has no limit for a header
/// section (RFC 9110, 5.4). It is as much as nginx takes by default (`large_client_header_buffers 4
/// 8k`). p0f keeps 8 KB (`MAX_FLOW_DATA`).
#[cfg(any(feature = "p0f-request", feature = "p0f-response", feature = "akamai"))]
#[doc(hidden)]
pub const MAX_BUFFERED_BYTES: usize = 32 * 1024;

/// Reads the first response. A broken one, or one that is not complete when nothing else will be read,
/// is an error, unless the data may not be HTTP.
#[cfg(feature = "p0f-response")]
fn read_response(
    received: Received<'_>,
    processors: &HttpProcessors,
) -> Head<Result<ObservableHttpResponse, HuginnNetHttpError>> {
    let Received { data, is_full } = received;
    let error = match processors.parse_response(data) {
        Ok(Parsed::Complete(head)) => return Head::Parsed(Ok(head)),
        Ok(Parsed::Incomplete) if !is_full => return Head::Incomplete,
        Ok(Parsed::Incomplete) if data.len() > MAX_BUFFERED_BYTES => {
            HuginnNetHttpError::Parse("HTTP head too large".to_string())
        }
        Ok(Parsed::Incomplete) => {
            HuginnNetHttpError::Parse("Part of an HTTP response is missing".to_string())
        }
        Err(error) => error,
    };
    if processors.is_response(data) {
        Head::Parsed(Err(error))
    } else {
        Head::Rejected
    }
}

/// A TCP connection tracked for HTTP.
struct TcpFlow {
    /// The client: the side that sent the SYN, or the request that it starts with.
    #[cfg(any(feature = "p0f-request", feature = "p0f-response", feature = "akamai"))]
    opener: Endpoint,
    /// Sequence number of its SYN, if it was seen.
    #[cfg(any(feature = "p0f-request", feature = "p0f-response", feature = "akamai"))]
    syn_sequence: Option<u32>,
    #[cfg(any(feature = "p0f-request", feature = "akamai"))]
    client: RequestReader,
    /// The same data as `client`, if there is a key log: only one of them can read it, and the other one
    /// gives up with the first bytes.
    #[cfg(feature = "keylog")]
    tls: Option<Box<TlsReader>>,
    #[cfg(feature = "p0f-response")]
    server: StreamHead,
}

#[cfg(any(feature = "p0f-request", feature = "p0f-response", feature = "akamai"))]
impl TcpFlow {
    /// Whether it is TLS, and the key log does not have its secrets.
    #[cfg(feature = "keylog")]
    fn is_undecrypted(&self) -> bool {
        self.tls.as_ref().is_some_and(|tls| tls.is_undecrypted())
    }

    fn is_done(&self) -> bool {
        #[cfg(feature = "keylog")]
        if self.tls.as_ref().is_some_and(|tls| !tls.is_done()) {
            return false;
        }
        #[cfg(all(
            any(feature = "p0f-request", feature = "akamai"),
            feature = "p0f-response"
        ))]
        {
            self.client.is_done() && self.server.is_done()
        }
        #[cfg(all(
            any(feature = "p0f-request", feature = "akamai"),
            not(feature = "p0f-response")
        ))]
        {
            self.client.is_done()
        }
        #[cfg(all(
            not(any(feature = "p0f-request", feature = "akamai")),
            feature = "p0f-response"
        ))]
        {
            self.server.is_done()
        }
    }

    /// Requests and responses half read.
    fn half_read(&self, processors: &HttpProcessors) -> u64 {
        [
            #[cfg(any(feature = "p0f-request", feature = "akamai"))]
            self.client.is_half_read(processors),
            #[cfg(feature = "keylog")]
            self.tls
                .as_ref()
                .is_some_and(|tls| tls.is_half_read(processors)),
            #[cfg(feature = "p0f-response")]
            processors.has_started_response(self.server.head()),
        ]
        .into_iter()
        .map(u64::from)
        .sum()
    }

    /// A FIN ends only the sender's side; the other side may still send. Returns what it leaves half
    /// read.
    fn close(&mut self, from_client: bool, processors: &HttpProcessors) -> u64 {
        let before = self.half_read(processors);
        #[cfg(any(feature = "p0f-request", feature = "akamai"))]
        if from_client {
            self.client.close();
        }
        #[cfg(feature = "p0f-response")]
        if !from_client {
            self.server.close();
        }
        #[cfg(feature = "keylog")]
        if let Some(tls) = &mut self.tls {
            if from_client {
                tls.close();
            } else {
                tls.close_server();
            }
        }
        before.saturating_sub(self.half_read(processors))
    }
}

/// The connections of one analyzer, or of one worker in parallel mode.
///
/// Connections where no HTTP was seen are kept apart. Every port opens connections, so in a single
/// cache a burst of them would evict a request that is half read or waits for its response.
pub struct HttpFlows {
    /// Only opened, or with data that is not HTTP so far.
    waiting: Connections<ConnectionKey, TcpFlow>,
    /// With a request or response read, or being read.
    reading: Connections<ConnectionKey, TcpFlow>,
    counts: FlowCounts,
    #[cfg(any(feature = "p0f-request", feature = "akamai"))]
    all_requests: bool,
    #[cfg(feature = "keylog")]
    keylog: Option<KeyLog>,
}

impl HttpFlows {
    /// Tracks at most `max_connections` connections without HTTP, and as many with it.
    #[must_use]
    pub fn new(max_connections: usize) -> Self {
        Self {
            waiting: Connections::new(max_connections, FLOW_TTL),
            reading: Connections::new(max_connections, FLOW_TTL),
            counts: FlowCounts::default(),
            #[cfg(any(feature = "p0f-request", feature = "akamai"))]
            all_requests: false,
            #[cfg(feature = "keylog")]
            keylog: None,
        }
    }

    /// Decrypts the TLS connections that are in `keylog`, from their SYN.
    #[cfg(feature = "keylog")]
    #[cfg_attr(docsrs, doc(cfg(feature = "keylog")))]
    #[must_use]
    pub fn with_keylog(mut self, keylog: KeyLog) -> Self {
        self.keylog = Some(keylog);
        self
    }

    /// Reads every request of a connection, not only the first. Also of the connections already open
    /// when the capture starts, from their next HTTP/1 request.
    #[cfg(any(feature = "p0f-request", feature = "akamai"))]
    #[must_use]
    pub fn with_all_requests(mut self) -> Self {
        self.all_requests = true;
        self
    }

    /// What following the connections adds to the metrics, since the last call.
    #[doc(hidden)]
    pub fn take_counts(&mut self) -> FlowCounts {
        std::mem::take(&mut self.counts)
    }

    /// Ends every connection: there are no more packets.
    #[cfg(any(feature = "p0f-request", feature = "p0f-response", feature = "akamai"))]
    #[doc(hidden)]
    pub fn finish(&mut self, processors: &HttpProcessors) {
        for flow in self.reading.drain().chain(self.waiting.drain()) {
            count_ended(&mut self.counts, &flow, processors);
        }
    }

    /// Without features there is nothing to read.
    #[cfg(not(any(feature = "p0f-request", feature = "p0f-response", feature = "akamai")))]
    #[doc(hidden)]
    pub fn finish(&mut self, _: &HttpProcessors) {}

    /// Connections tracked, with and without HTTP.
    #[doc(hidden)]
    pub fn tracked(&self) -> usize {
        self.waiting.count().saturating_add(self.reading.count())
    }
}

/// A connection is in one of the two caches.
#[cfg(any(feature = "p0f-request", feature = "p0f-response", feature = "akamai"))]
impl HttpFlows {
    /// Starts a connection, over again if the ports are reused. A copy of its SYN does not (RFC 9293,
    /// 3.10.7.4).
    fn open(&mut self, key: ConnectionKey, flow: TcpFlow, processors: &HttpProcessors) {
        if self.get_mut(&key).is_some_and(|open| {
            open.opener == flow.opener && open.syn_sequence == flow.syn_sequence
        }) {
            return;
        }
        self.remove(&key, processors);
        let evicted = self.waiting.insert(key, flow, |flow| {
            count_ended(&mut self.counts, &flow, processors);
        });
        self.count_evicted(evicted);
    }

    fn get_mut(&mut self, key: &ConnectionKey) -> Option<&mut TcpFlow> {
        find(&mut self.reading, &mut self.waiting, key)
    }

    /// Marks a connection as carrying HTTP.
    fn read(&mut self, key: ConnectionKey, processors: &HttpProcessors) {
        if let Some(flow) = self.waiting.remove(&key) {
            let evicted = self.reading.insert(key, flow, |flow| {
                count_ended(&mut self.counts, &flow, processors);
            });
            self.count_evicted(evicted);
        }
    }

    /// Every connection kept has a request or response pending, or may send more requests. Except the
    /// ones without secrets, which would not give a result.
    fn count_evicted(&mut self, evicted: Option<TcpFlow>) {
        match evicted {
            #[cfg(feature = "keylog")]
            Some(flow) if flow.is_undecrypted() => {
                self.counts.undecrypted = self.counts.undecrypted.saturating_add(1);
            }
            Some(_) => self.counts.evicted = self.counts.evicted.saturating_add(1),
            None => {}
        }
    }

    fn remove(&mut self, key: &ConnectionKey, processors: &HttpProcessors) {
        // It is in one of them.
        for flow in [self.reading.remove(key), self.waiting.remove(key)]
            .into_iter()
            .flatten()
        {
            count_ended(&mut self.counts, &flow, processors);
        }
    }
}

#[cfg(any(feature = "p0f-request", feature = "p0f-response", feature = "akamai"))]
type Flows = Connections<ConnectionKey, TcpFlow>;

/// The connection, which is in one of the two.
#[cfg(any(feature = "p0f-request", feature = "p0f-response", feature = "akamai"))]
fn find<'a>(
    reading: &'a mut Flows,
    waiting: &'a mut Flows,
    key: &ConnectionKey,
) -> Option<&'a mut TcpFlow> {
    match reading.get_mut(key) {
        Some(flow) => Some(flow),
        None => waiting.get_mut(key),
    }
}

/// Counts what was not read of a connection that ended.
#[cfg(any(feature = "p0f-request", feature = "p0f-response", feature = "akamai"))]
fn count_ended(counts: &mut FlowCounts, flow: &TcpFlow, processors: &HttpProcessors) {
    counts.incomplete = counts.incomplete.saturating_add(flow.half_read(processors));
    #[cfg(feature = "keylog")]
    if flow.is_undecrypted() {
        counts.undecrypted = counts.undecrypted.saturating_add(1);
    }
}

/// A TCP packet with the addresses of its IP packet.
pub(super) struct Segment<'a> {
    tcp: TcpPacket<'a>,
    pub(super) source: Endpoint,
    pub(super) destination: Endpoint,
}

impl<'a> Segment<'a> {
    /// # Errors
    /// If there is no whole TCP header.
    pub(super) fn ipv4(packet: &'a Ipv4Packet<'_>) -> Result<Self, HuginnNetHttpError> {
        let addresses = (packet.get_source().into(), packet.get_destination().into());
        Self::new("IPv4", packet.into(), addresses)
    }

    /// # Errors
    /// If there is no whole TCP header.
    pub(super) fn ipv6(packet: &'a Ipv6Packet<'_>) -> Result<Self, HuginnNetHttpError> {
        let addresses = (packet.get_source().into(), packet.get_destination().into());
        Self::new("IPv6", packet.into(), addresses)
    }

    fn new(
        ip: &str,
        payload: IpPayload<'a>,
        (source, destination): (IpAddr, IpAddr),
    ) -> Result<Self, HuginnNetHttpError> {
        if !payload.is_tcp() {
            return Err(HuginnNetHttpError::UnsupportedProtocol(ip.to_string()));
        }
        // Only the first fragment has the TCP header.
        if payload.is_later_fragment {
            return Err(HuginnNetHttpError::Parse(format!("{ip} fragment without a TCP header")));
        }
        let tcp = payload
            .tcp()
            .ok_or_else(|| HuginnNetHttpError::Parse("Invalid TCP packet".to_string()))?;
        Ok(Self {
            source: (source, tcp.get_source()),
            destination: (destination, tcp.get_destination()),
            tcp,
        })
    }
}

/// Reads the HTTP data of an IPv4 packet.
///
/// # Errors
/// If the packet has no whole TCP header. An error of the HTTP data is in
/// [`ObservableHttpPackage::error`].
#[inline]
pub fn process_http_ipv4(
    packet: &Ipv4Packet<'_>,
    http_flows: &mut HttpFlows,
    processors: &HttpProcessors,
) -> Result<ObservableHttpPackage, HuginnNetHttpError> {
    process_segment(&Segment::ipv4(packet)?, http_flows, processors)
}

/// Reads the HTTP data of an IPv6 packet.
///
/// # Errors
/// If the packet has no whole TCP header. An error of the HTTP data is in
/// [`ObservableHttpPackage::error`].
#[inline]
pub fn process_http_ipv6(
    packet: &Ipv6Packet<'_>,
    http_flows: &mut HttpFlows,
    processors: &HttpProcessors,
) -> Result<ObservableHttpPackage, HuginnNetHttpError> {
    process_segment(&Segment::ipv6(packet)?, http_flows, processors)
}

/// How long a connection is tracked since its SYN, and since its first data. With every request, since
/// the last packet of its client. The number is our choice: HTTP does not say how long a client may
/// wait before a request.
const FLOW_TTL: Duration = Duration::from_secs(60);

/// Without features there is no HTTP head to read.
#[cfg(not(any(feature = "p0f-request", feature = "p0f-response", feature = "akamai")))]
pub(super) fn process_segment(
    segment: &Segment<'_>,
    _: &mut HttpFlows,
    _: &HttpProcessors,
) -> Result<ObservableHttpPackage, HuginnNetHttpError> {
    let _ = &segment.tcp;
    Ok(ObservableHttpPackage::empty())
}

#[cfg(any(feature = "p0f-request", feature = "p0f-response", feature = "akamai"))]
pub(super) fn process_segment(
    segment: &Segment<'_>,
    http_flows: &mut HttpFlows,
    processors: &HttpProcessors,
) -> Result<ObservableHttpPackage, HuginnNetHttpError> {
    use pnet::packet::tcp::TcpFlags;

    let Segment { tcp, source, destination } = segment;
    let key = if source <= destination {
        (*source, *destination)
    } else {
        (*destination, *source)
    };
    let flags = tcp.get_flags();
    let syn = flags & TcpFlags::SYN != 0;
    let payload = tcp.payload();
    let mut observable_http_package = ObservableHttpPackage::empty();

    // Only a client SYN starts a flow, so client and server are never swapped.
    // A new SYN on the same ports starts it over.
    if syn && flags & TcpFlags::ACK == 0 {
        let flow = TcpFlow {
            opener: *source,
            syn_sequence: Some(tcp.get_sequence()),
            #[cfg(any(feature = "p0f-request", feature = "akamai"))]
            client: RequestReader::new(
                StreamHead::from_syn(tcp.get_sequence()),
                http_flows.all_requests,
            ),
            #[cfg(feature = "keylog")]
            tls: http_flows
                .keylog
                .is_some()
                .then(|| Box::new(TlsReader::new(tcp.get_sequence(), http_flows.all_requests))),
            #[cfg(feature = "p0f-response")]
            server: StreamHead::new(),
        };
        http_flows.open(key, flow, processors);
    }

    // With every request, one is also enough: its sender is the client.
    #[cfg(any(feature = "p0f-request", feature = "akamai"))]
    if http_flows.all_requests && !syn && processors.is_request(payload) {
        match http_flows.get_mut(&key) {
            // Its reading ended, for example because a packet was not captured.
            Some(flow) if flow.opener == *source => flow.client.restart(tcp.get_sequence()),
            Some(_) => {}
            None => {
                let flow = TcpFlow {
                    opener: *source,
                    syn_sequence: None,
                    client: RequestReader::new(StreamHead::starting_at(tcp.get_sequence()), true),
                    #[cfg(feature = "keylog")]
                    tls: None,
                    // Where the client expects the next data of the server.
                    #[cfg(feature = "p0f-response")]
                    server: StreamHead::starting_at(tcp.get_acknowledgement()),
                };
                http_flows.open(key, flow, processors);
            }
        }
    }

    let Some(flow) = find(&mut http_flows.reading, &mut http_flows.waiting, &key) else {
        return Ok(observable_http_package);
    };
    let from_client = flow.opener == *source;

    #[cfg(feature = "p0f-response")]
    if syn && !from_client {
        flow.server.begin(tcp.get_sequence());
    }
    #[cfg(feature = "keylog")]
    if let (true, false, Some(tls)) = (syn, from_client, &mut flow.tls) {
        tls.begin_server(tcp.get_sequence());
    }

    // Whether this packet's data is, or may still become, a request or response.
    let mut is_http = false;
    // SYN consumes one sequence number (TCP Fast Open data starts after it).
    let sequence = tcp.get_sequence().wrapping_add(u32::from(syn));
    if payload.is_empty() {
        // Nothing to read.
    } else if from_client {
        #[cfg(any(feature = "p0f-request", feature = "akamai"))]
        {
            let read = flow.client.feed(sequence, payload, processors);
            is_http = read.error.is_some() || !read.requests.is_empty() || !flow.client.is_done();
            observable_http_package.http_requests = read.requests;
            observable_http_package.error = read.error;
        }
    } else {
        #[cfg(feature = "p0f-response")]
        {
            let response = flow
                .server
                .feed(sequence, payload, MAX_BUFFERED_BYTES, |received| {
                    read_response(received, processors)
                });
            is_http = response.is_some() || !flow.server.is_done();
            match response.transpose() {
                Ok(response) => observable_http_package.http_response = response,
                Err(error) => observable_http_package.error = Some(error),
            }
        }
    }

    #[cfg(feature = "keylog")]
    if let (Some(tls), Some(keylog)) = (&mut flow.tls, &mut http_flows.keylog) {
        if from_client {
            let read = tls.feed_client(sequence, payload, processors, keylog);
            // Without secrets it stays with the connections that may not be HTTP.
            is_http |= read.error.is_some() || !read.requests.is_empty() || tls.is_reading();
            if let Some(transport) = read.decrypted {
                observable_http_package.transport = transport;
                observable_http_package.http_requests = read.requests;
            }
            if read.error.is_some() {
                observable_http_package.error = read.error;
            }
        } else if let Some(error) = tls.feed_server(sequence, payload) {
            is_http = true;
            observable_http_package.error = Some(error);
        }
    }

    let is_fin = flags & TcpFlags::FIN != 0;
    let mut half_read = 0;
    if is_fin {
        half_read = flow.close(from_client, processors);
    }
    let is_done = flow.is_done();
    http_flows.counts.incomplete = http_flows.counts.incomplete.saturating_add(half_read);
    // With every request, the client may send more, and their responses are not the first one.
    #[cfg(any(feature = "p0f-request", feature = "akamai"))]
    let is_followed = http_flows.all_requests
        && !is_fin
        && (is_http || http_flows.reading.get_mut(&key).is_some());
    #[cfg(not(any(feature = "p0f-request", feature = "akamai")))]
    let is_followed = false;
    if flags & TcpFlags::RST != 0 || (is_done && !is_followed) {
        http_flows.remove(&key, processors);
    } else if is_http {
        http_flows.read(key, processors);
    }
    #[cfg(any(feature = "p0f-request", feature = "akamai"))]
    if from_client && http_flows.all_requests {
        http_flows.reading.renew(&key);
    }

    Ok(observable_http_package)
}
