use crate::error::HuginnNetHttpError;
#[cfg(feature = "p0f-request")]
use crate::http::observable::ObservableHttpRequest;
#[cfg(feature = "p0f-response")]
use crate::http::observable::ObservableHttpResponse;
use crate::parser::packet::IpPayload;
use crate::shared::connections::Connections;
#[cfg(any(feature = "p0f-request", feature = "p0f-response"))]
use crate::shared::reassembly::{Head, StreamHead};
#[cfg(any(feature = "p0f-request", feature = "p0f-response"))]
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

/// Minimum payload size we attempt to parse. Below this we treat the data as
/// incomplete and wait for more TCP segments; avoids paying the trait-dispatch
/// cost on fragments that obviously can't contain an HTTP request or response.
#[cfg(feature = "p0f-request")]
const MIN_HTTP_PAYLOAD_LEN: usize = 4;

/// Cheap pre-filter: does this payload plausibly start an HTTP request (or HTTP/2
/// connection preface)? Both start with a method, so the first byte must be a token
/// character (RFC 9110 section 5.6.2); binary protocols such as TLS fail here.
///
/// Also rejects fragments smaller than `MIN_HTTP_PAYLOAD_LEN`, so callers don't
/// need to do their own length guard; the function is self-validating.
#[cfg(feature = "p0f-request")]
fn looks_like_http_request(data: &[u8]) -> bool {
    if data.len() < MIN_HTTP_PAYLOAD_LEN {
        return false;
    }
    crate::http1::parser::is_tchar(data[0])
}

/// Cheap pre-filter: does this payload plausibly start an HTTP response?
/// HTTP/1.x responses start with `"HTTP"`; HTTP/2 responses have no magic prefix, so the first
/// 9 bytes must look like a frame header.
#[cfg(feature = "p0f-response")]
fn looks_like_http_response(data: &[u8]) -> bool {
    data.starts_with(b"HTTP") || crate::http2::process::looks_like_http2_response(data)
}

/// HTTP/1 and HTTP/2 processors: each message goes to the one whose format it has.
/// Empty when neither `p0f-request` nor `p0f-response` is enabled.
pub struct HttpProcessors {
    #[cfg(any(feature = "p0f-request", feature = "p0f-response"))]
    http1: crate::http1::process::Http1Processor,
    #[cfg(any(feature = "p0f-request", feature = "p0f-response"))]
    http2: crate::http2::process::Http2Processor,
}

impl HttpProcessors {
    pub fn new() -> Self {
        Self {
            #[cfg(any(feature = "p0f-request", feature = "p0f-response"))]
            http1: crate::http1::process::Http1Processor::new(),
            #[cfg(any(feature = "p0f-request", feature = "p0f-response"))]
            http2: crate::http2::process::Http2Processor::new(),
        }
    }

    /// Parse HTTP request data using the appropriate parser. `None` if it is not a request, or not a
    /// complete one yet.
    ///
    /// # Errors
    /// If the request is broken.
    #[cfg(feature = "p0f-request")]
    #[inline]
    pub fn parse_request(
        &self,
        data: &[u8],
    ) -> Result<Option<ObservableHttpRequest>, HuginnNetHttpError> {
        // Fast-reject payloads that cannot start an HTTP/1 request or the HTTP/2 preface.
        if !looks_like_http_request(data) {
            Ok(None)
        } else if self.http1.can_process_request(data) {
            self.http1.process_request(data)
        } else if self.http2.can_process_request(data) {
            self.http2.process_request(data)
        } else {
            Ok(None)
        }
    }

    /// Whether the data starts an HTTP request, for certain.
    #[cfg(feature = "p0f-request")]
    fn is_request(&self, data: &[u8]) -> bool {
        self.http1.can_process_request(data) || self.http2.can_process_request(data)
    }

    /// Parse HTTP response data using the appropriate parser. `None` if it is not a response, or not
    /// a complete one yet.
    ///
    /// # Errors
    /// If the response is broken.
    #[cfg(feature = "p0f-response")]
    #[inline]
    pub fn parse_response(
        &self,
        data: &[u8],
    ) -> Result<Option<ObservableHttpResponse>, HuginnNetHttpError> {
        // Fast-reject payloads that are neither an HTTP/1 status line nor an HTTP/2 frame.
        if !looks_like_http_response(data) {
            Ok(None)
        } else if self.http1.can_process_response(data) {
            self.http1.process_response(data)
        } else if self.http2.can_process_response(data) {
            self.http2.process_response(data)
        } else {
            Ok(None)
        }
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

pub struct ObservableHttpPackage {
    #[cfg(feature = "p0f-request")]
    pub http_request: Option<ObservableHttpRequest>,
    #[cfg(feature = "p0f-response")]
    pub http_response: Option<ObservableHttpResponse>,
}

impl ObservableHttpPackage {
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            #[cfg(feature = "p0f-request")]
            http_request: None,
            #[cfg(feature = "p0f-response")]
            http_response: None,
        }
    }
}

/// Max bytes buffered per direction. A longer HTTP head is an error.
///
/// The number is our choice, to bound the memory of a connection: HTTP has no limit for a header
/// section (RFC 9110, 5.4). It is as much as nginx takes by default (`large_client_header_buffers 4
/// 8k`). p0f keeps 8 KB (`MAX_FLOW_DATA`).
#[cfg(any(feature = "p0f-request", feature = "p0f-response"))]
#[doc(hidden)]
pub const MAX_BUFFERED_BYTES: usize = 32 * 1024;

/// Reads the head at the start of one side. A broken one, or one over [`MAX_BUFFERED_BYTES`], is an
/// error, unless the data may not be HTTP.
#[cfg(any(feature = "p0f-request", feature = "p0f-response"))]
fn read_head<T>(
    data: &[u8],
    is_not_http: fn(&[u8]) -> bool,
    is_http: impl FnOnce(&[u8]) -> bool,
    parse: impl FnOnce(&[u8]) -> Result<Option<T>, HuginnNetHttpError>,
) -> Head<Result<T, HuginnNetHttpError>> {
    if is_not_http(data) {
        return Head::Rejected;
    }
    let error = match parse(data) {
        Ok(Some(head)) => return Head::Parsed(Ok(head)),
        Ok(None) if data.len() <= MAX_BUFFERED_BYTES => return Head::Incomplete,
        Ok(None) => HuginnNetHttpError::Parse("HTTP head too large".to_string()),
        Err(error) => error,
    };
    if is_http(data) {
        Head::Parsed(Err(error))
    } else {
        Head::Rejected
    }
}

#[cfg(feature = "p0f-request")]
fn is_not_http_request(data: &[u8]) -> bool {
    data.len() >= MIN_HTTP_PAYLOAD_LEN && !looks_like_http_request(data)
}

#[cfg(feature = "p0f-response")]
fn is_not_http_response(data: &[u8]) -> bool {
    data.len() >= 9 && !looks_like_http_response(data)
}

/// A TCP connection tracked for HTTP, from the client's SYN.
struct TcpFlow {
    /// The side that sent the SYN.
    #[cfg(any(feature = "p0f-request", feature = "p0f-response"))]
    opener: Endpoint,
    /// Sequence number of that SYN.
    #[cfg(any(feature = "p0f-request", feature = "p0f-response"))]
    syn_sequence: u32,
    #[cfg(feature = "p0f-request")]
    client: StreamHead,
    #[cfg(feature = "p0f-response")]
    server: StreamHead,
}

#[cfg(any(feature = "p0f-request", feature = "p0f-response"))]
impl TcpFlow {
    fn is_done(&self) -> bool {
        #[cfg(all(feature = "p0f-request", feature = "p0f-response"))]
        {
            self.client.is_done() && self.server.is_done()
        }
        #[cfg(all(feature = "p0f-request", not(feature = "p0f-response")))]
        {
            self.client.is_done()
        }
        #[cfg(all(not(feature = "p0f-request"), feature = "p0f-response"))]
        {
            self.server.is_done()
        }
    }

    /// A FIN ends only the sender's side; the other side may still send.
    fn close(&mut self, from_client: bool) {
        #[cfg(feature = "p0f-request")]
        if from_client {
            self.client.close();
        }
        #[cfg(feature = "p0f-response")]
        if !from_client {
            self.server.close();
        }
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
    evicted: u64,
}

impl HttpFlows {
    /// Tracks at most `max_connections` connections without HTTP, and as many with it.
    #[must_use]
    pub fn new(max_connections: usize) -> Self {
        Self {
            waiting: Connections::new(max_connections, FLOW_TTL),
            reading: Connections::new(max_connections, FLOW_TTL),
            evicted: 0,
        }
    }

    /// Connections evicted with results pending, since the last call.
    #[doc(hidden)]
    pub fn take_evicted(&mut self) -> u64 {
        std::mem::take(&mut self.evicted)
    }

    /// Connections tracked, with and without HTTP.
    #[doc(hidden)]
    pub fn tracked(&mut self) -> usize {
        self.waiting.count().saturating_add(self.reading.count())
    }
}

/// A connection is in one of the two caches.
#[cfg(any(feature = "p0f-request", feature = "p0f-response"))]
impl HttpFlows {
    /// Starts a connection, over again if the ports are reused. A copy of its SYN does not (RFC 9293,
    /// 3.10.7.4).
    fn open(&mut self, key: ConnectionKey, flow: TcpFlow) {
        if self.get_mut(&key).is_some_and(|open| {
            open.opener == flow.opener && open.syn_sequence == flow.syn_sequence
        }) {
            return;
        }
        self.reading.remove(&key);
        let evicted = self.waiting.insert(key, flow);
        self.count_evicted(evicted);
    }

    fn get_mut(&mut self, key: &ConnectionKey) -> Option<&mut TcpFlow> {
        match self.reading.get_mut(key) {
            Some(flow) => Some(flow),
            None => self.waiting.get_mut(key),
        }
    }

    /// Marks a connection as carrying HTTP.
    fn read(&mut self, key: ConnectionKey) {
        if let Some(flow) = self.waiting.remove(&key) {
            let evicted = self.reading.insert(key, flow);
            self.count_evicted(evicted);
        }
    }

    /// Every connection kept has a request or response pending.
    fn count_evicted(&mut self, evicted: Option<TcpFlow>) {
        if evicted.is_some() {
            self.evicted = self.evicted.saturating_add(1);
        }
    }

    fn remove(&mut self, key: &ConnectionKey) {
        if self.reading.remove(key).is_none() {
            self.waiting.remove(key);
        }
    }
}

#[inline]
pub fn process_http_ipv4(
    packet: &Ipv4Packet<'_>,
    http_flows: &mut HttpFlows,
    processors: &HttpProcessors,
) -> Result<ObservableHttpPackage, HuginnNetHttpError> {
    let payload = IpPayload::from(packet);
    if !payload.is_tcp() {
        return Err(HuginnNetHttpError::UnsupportedProtocol("IPv4".to_string()));
    }
    // Only the first fragment has the TCP header.
    if payload.is_later_fragment {
        return Err(HuginnNetHttpError::Parse("IPv4 fragment without a TCP header".to_string()));
    }
    let tcp = payload
        .tcp()
        .ok_or_else(|| HuginnNetHttpError::Parse("Invalid TCP packet".to_string()))?;
    process_tcp_packet(
        http_flows,
        tcp,
        IpAddr::V4(packet.get_source()),
        IpAddr::V4(packet.get_destination()),
        processors,
    )
}

#[inline]
pub fn process_http_ipv6(
    packet: &Ipv6Packet<'_>,
    http_flows: &mut HttpFlows,
    processors: &HttpProcessors,
) -> Result<ObservableHttpPackage, HuginnNetHttpError> {
    let payload = IpPayload::from(packet);
    if !payload.is_tcp() {
        return Err(HuginnNetHttpError::UnsupportedProtocol("IPv6".to_string()));
    }
    if payload.is_later_fragment {
        return Err(HuginnNetHttpError::Parse("IPv6 fragment without a TCP header".to_string()));
    }
    let tcp = payload
        .tcp()
        .ok_or_else(|| HuginnNetHttpError::Parse("Invalid TCP packet".to_string()))?;
    process_tcp_packet(
        http_flows,
        tcp,
        IpAddr::V6(packet.get_source()),
        IpAddr::V6(packet.get_destination()),
        processors,
    )
}

/// How long a connection is tracked since its SYN, and since its first data. The number is our choice:
/// HTTP does not say how long a client may wait before its request.
const FLOW_TTL: Duration = Duration::from_secs(60);

/// Without `p0f-request` or `p0f-response` there is no HTTP head to read.
#[cfg(not(any(feature = "p0f-request", feature = "p0f-response")))]
fn process_tcp_packet(
    _: &mut HttpFlows,
    _: TcpPacket<'_>,
    _: IpAddr,
    _: IpAddr,
    _: &HttpProcessors,
) -> Result<ObservableHttpPackage, HuginnNetHttpError> {
    Ok(ObservableHttpPackage::empty())
}

#[cfg(any(feature = "p0f-request", feature = "p0f-response"))]
fn process_tcp_packet(
    http_flows: &mut HttpFlows,
    tcp: TcpPacket<'_>,
    src_ip: IpAddr,
    dst_ip: IpAddr,
    processors: &HttpProcessors,
) -> Result<ObservableHttpPackage, HuginnNetHttpError> {
    use pnet::packet::tcp::TcpFlags;

    let source: Endpoint = (src_ip, tcp.get_source());
    let destination: Endpoint = (dst_ip, tcp.get_destination());
    let key = if source <= destination {
        (source, destination)
    } else {
        (destination, source)
    };
    let flags = tcp.get_flags();
    let syn = flags & TcpFlags::SYN != 0;
    let mut observable_http_package = ObservableHttpPackage::empty();

    // Only a client SYN starts a flow, so client and server are never swapped.
    // A new SYN on the same ports starts it over.
    if syn && flags & TcpFlags::ACK == 0 {
        let flow = TcpFlow {
            opener: source,
            syn_sequence: tcp.get_sequence(),
            #[cfg(feature = "p0f-request")]
            client: StreamHead::from_syn(tcp.get_sequence()),
            #[cfg(feature = "p0f-response")]
            server: StreamHead::new(),
        };
        http_flows.open(key, flow);
    }

    let Some(flow) = http_flows.get_mut(&key) else {
        return Ok(observable_http_package);
    };
    let from_client = flow.opener == source;

    #[cfg(feature = "p0f-response")]
    if syn && !from_client {
        flow.server.begin(tcp.get_sequence());
    }

    // Whether this packet's data is, or may still become, a request or response.
    let mut is_http = false;
    let mut error = None;
    let payload = tcp.payload();
    if !payload.is_empty() {
        // SYN consumes one sequence number (TCP Fast Open data starts after it).
        let sequence = tcp.get_sequence().wrapping_add(u32::from(syn));
        if from_client {
            #[cfg(feature = "p0f-request")]
            {
                let request = flow
                    .client
                    .feed(sequence, payload, MAX_BUFFERED_BYTES, |data| {
                        read_head(
                            data,
                            is_not_http_request,
                            |d| processors.is_request(d),
                            |d| processors.parse_request(d),
                        )
                    });
                is_http = request.is_some() || !flow.client.is_done();
                observable_http_package.http_request = request.transpose().unwrap_or_else(|e| {
                    error = Some(e);
                    None
                });
            }
        } else {
            #[cfg(feature = "p0f-response")]
            {
                let response = flow
                    .server
                    .feed(sequence, payload, MAX_BUFFERED_BYTES, |data| {
                        read_head(
                            data,
                            is_not_http_response,
                            |d| processors.is_response(d),
                            |d| processors.parse_response(d),
                        )
                    });
                is_http = response.is_some() || !flow.server.is_done();
                observable_http_package.http_response = response.transpose().unwrap_or_else(|e| {
                    error = Some(e);
                    None
                });
            }
        }
    }

    if flags & TcpFlags::FIN != 0 {
        flow.close(from_client);
    }
    if flow.is_done() || flags & TcpFlags::RST != 0 {
        http_flows.remove(&key);
    } else if is_http {
        http_flows.read(key);
    }

    // Only now: the FIN or RST of the packet counts too.
    error.map_or(Ok(observable_http_package), Err)
}
