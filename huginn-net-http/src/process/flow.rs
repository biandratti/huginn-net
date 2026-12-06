use crate::error::HuginnNetHttpError;
use crate::http::common::HttpProcessor;
use crate::http::observable::{ObservableHttpRequest, ObservableHttpResponse};
use crate::http1::process as http1_process;
use crate::http2::process as http2_process;
use pnet::packet::Packet;
use pnet::packet::ip::IpNextHeaderProtocols;
use pnet::packet::ipv4::Ipv4Packet;
use pnet::packet::ipv6::Ipv6Packet;
use pnet::packet::tcp::TcpPacket;
use std::net::IpAddr;
#[cfg(any(feature = "p0f-request", feature = "p0f-response"))]
use std::time::Duration;
#[cfg(any(feature = "p0f-request", feature = "p0f-response"))]
use tracing::debug;
use ttl_cache::TtlCache;

/// FlowKey: (Client IP, Server IP, Client Port, Server Port)
pub type FlowKey = (IpAddr, IpAddr, u16, u16);

use crate::http::common::HttpParser;

/// Valid first bytes for an HTTP request payload.
///
/// Union of first letters of:
/// - HTTP/1.x methods (RFC 7231): `GET, POST, PUT, DELETE, HEAD, OPTIONS, TRACE, CONNECT, PATCH`
/// - WebDAV (RFC 4918): `PROPFIND, PROPPATCH, MKCOL, COPY, MOVE, LOCK, UNLOCK`
/// - WebDAV Versioning (RFC 3253): `REPORT`
/// - HTTP/2 connection preface (RFC 7540): `"PRI * HTTP/2.0..."` (starts with `P`)
///
/// Same fast-reject strategy used by nDPI's `http_fs = "CDGHLMOPRU"` table in
/// `src/lib/protocols/http.c` (we additionally include `T` for `TRACE`).
#[cfg(feature = "p0f-request")]
const HTTP_REQUEST_FIRST_BYTES: &[u8] = b"CDGHLMOPRTU";

/// Maximum legal frame length for an HTTP/2 frame using the default `SETTINGS_MAX_FRAME_SIZE`
/// (RFC 7540 §6.5.2). Used to discriminate HTTP/2 frames from random binary noise.
#[cfg(feature = "p0f-response")]
const HTTP2_MAX_FRAME_LEN: u32 = 16384;

/// Minimum payload size we attempt to parse. Below this we treat the data as
/// incomplete and wait for more TCP segments; avoids paying the trait-dispatch
/// cost on fragments that obviously can't contain an HTTP request or response.
#[cfg(feature = "p0f-request")]
const MIN_HTTP_PAYLOAD_LEN: usize = 4;

/// Cheap pre-filter: does this payload plausibly start an HTTP request (or HTTP/2
/// connection preface)? Rejects binary protocols (TLS, SSH, etc.) on flows tracked
/// by `huginn-net-http` before reaching the trait-dispatched parser path.
///
/// Also rejects fragments smaller than `MIN_HTTP_PAYLOAD_LEN`, so callers don't
/// need to do their own length guard; the function is self-validating.
#[cfg(feature = "p0f-request")]
fn looks_like_http_request(data: &[u8]) -> bool {
    if data.len() < MIN_HTTP_PAYLOAD_LEN {
        return false;
    }
    HTTP_REQUEST_FIRST_BYTES.contains(&data[0])
}

/// Cheap pre-filter: does this payload plausibly start an HTTP response?
/// - HTTP/1.x responses always start with the literal `"HTTP"` (then `/1.0` or `/1.1`).
/// - HTTP/2 responses are sequences of frames with no magic prefix, so we accept any
///   payload whose first 9 bytes look like a valid frame header (reasonable length and
///   a known frame type byte). Same structural test used by
///   `crate::http2::process::looks_like_http2_response`.
#[cfg(feature = "p0f-response")]
fn looks_like_http_response(data: &[u8]) -> bool {
    if data.starts_with(b"HTTP") {
        return true;
    }
    if data.len() < 9 {
        return false;
    }
    let frame_length = u32::from_be_bytes([0, data[0], data[1], data[2]]);
    if frame_length > HTTP2_MAX_FRAME_LEN {
        return false;
    }
    matches!(data[3], 0..=10)
}

/// HTTP parser that automatically detects and processes different HTTP versions
pub struct HttpProcessors {
    parsers: Vec<Box<dyn HttpParser + Send>>,
}

impl HttpProcessors {
    pub fn new() -> Self {
        Self {
            parsers: vec![Box::new(Http1ParserAdapter::new()), Box::new(Http2ParserAdapter::new())],
        }
    }

    /// Parse HTTP request data using the appropriate parser
    #[cfg(feature = "p0f-request")]
    #[inline]
    pub fn parse_request(&self, data: &[u8]) -> Option<ObservableHttpRequest> {
        // Fast-reject: skip the trait-dispatched parser loop for payloads that
        // obviously can't start an HTTP request or HTTP/2 preface.
        if !looks_like_http_request(data) {
            return None;
        }
        for parser in &self.parsers {
            if parser.can_parse(data) {
                if let Some(result) = parser.parse_request(data) {
                    return Some(result);
                }
            }
        }
        None
    }

    /// Parse HTTP response data using the appropriate parser
    #[cfg(feature = "p0f-response")]
    #[inline]
    pub fn parse_response(&self, data: &[u8]) -> Option<ObservableHttpResponse> {
        // Fast-reject: skip the parser loop for payloads that don't look like an
        // HTTP/1.x response line or a valid HTTP/2 frame header.
        if !looks_like_http_response(data) {
            return None;
        }
        for parser in &self.parsers {
            if parser.can_parse(data) {
                if let Some(result) = parser.parse_response(data) {
                    return Some(result);
                }
            }
        }
        None
    }

    /// Get all supported HTTP versions
    pub fn supported_versions(&self) -> Vec<crate::http::Version> {
        self.parsers.iter().map(|p| p.supported_version()).collect()
    }
}

/// Adapter that bridges HTTP/1.x processor to the unified HttpParser interface
struct Http1ParserAdapter {
    processor: http1_process::Http1Processor,
}

impl Http1ParserAdapter {
    fn new() -> Self {
        Self { processor: http1_process::Http1Processor::new() }
    }
}

impl HttpParser for Http1ParserAdapter {
    fn supported_version(&self) -> crate::http::Version {
        crate::http::Version::V11
    }

    fn can_parse(&self, data: &[u8]) -> bool {
        self.processor.can_process_request(data) || self.processor.can_process_response(data)
    }

    fn name(&self) -> &'static str {
        "HTTP/1.x"
    }

    fn parse_request(&self, data: &[u8]) -> Option<ObservableHttpRequest> {
        self.processor.process_request(data).ok().flatten()
    }

    fn parse_response(&self, data: &[u8]) -> Option<ObservableHttpResponse> {
        self.processor.process_response(data).ok().flatten()
    }
}

/// Adapter that bridges HTTP/2 processor to the unified HttpParser interface
struct Http2ParserAdapter {
    processor: http2_process::Http2Processor,
}

impl Http2ParserAdapter {
    fn new() -> Self {
        Self { processor: http2_process::Http2Processor::new() }
    }
}

impl HttpParser for Http2ParserAdapter {
    fn supported_version(&self) -> crate::http::Version {
        crate::http::Version::V20
    }

    fn can_parse(&self, data: &[u8]) -> bool {
        self.processor.can_process_request(data) || self.processor.can_process_response(data)
    }

    fn name(&self) -> &'static str {
        "HTTP/2"
    }

    fn parse_request(&self, data: &[u8]) -> Option<ObservableHttpRequest> {
        self.processor.process_request(data).ok().flatten()
    }

    fn parse_response(&self, data: &[u8]) -> Option<ObservableHttpResponse> {
        self.processor.process_response(data).ok().flatten()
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

/// Most payload bytes buffered per direction while waiting for a complete HTTP request or
/// response head. A direction that passes it without parsing is given up: this bounds the memory
/// of a flow and the reassembly work done for it (an HTTP head is rarely larger).
#[cfg(any(feature = "p0f-request", feature = "p0f-response"))]
#[doc(hidden)]
pub const MAX_BUFFERED_BYTES: usize = 32 * 1024;

#[cfg(any(feature = "p0f-request", feature = "p0f-response"))]
struct TcpData {
    /// Offset from the first payload byte of the side when its start is known, else the raw
    /// sequence number.
    position: u32,
    data: Vec<u8>,
}

/// One direction of a flow: its payload segments, until its HTTP head is parsed or given up.
#[cfg(any(feature = "p0f-request", feature = "p0f-response"))]
struct Side {
    /// Sequence number of the side's first payload byte (its SYN's sequence number plus one),
    /// once the SYN of that side was seen.
    start: Option<u32>,
    /// Ordered by position, one segment per position.
    segments: Vec<TcpData>,
    bytes: usize,
    /// Parsed, or given up: later payload is ignored.
    done: bool,
}

#[cfg(any(feature = "p0f-request", feature = "p0f-response"))]
impl Side {
    const fn new() -> Self {
        Self { start: None, segments: Vec::new(), bytes: 0, done: false }
    }

    /// Records the side's SYN (or SYN+ACK) sequence number, if nothing is buffered yet. Positions
    /// are then offsets from it, which keeps the order right across a sequence-number wrap.
    fn begin(&mut self, syn_sequence: u32) {
        if self.segments.is_empty() {
            self.start = Some(syn_sequence.wrapping_add(1));
        }
    }

    /// Adds `payload` and tries `parse` on the reassembled data. The side is done once it parses,
    /// once its data `is_not_http`, or once it holds more than [`MAX_BUFFERED_BYTES`]. A
    /// retransmitted segment (same position) is ignored. When the start is known, nothing is
    /// judged before the segment at the start has arrived (segments can come out of order).
    fn feed<T>(
        &mut self,
        sequence: u32,
        payload: &[u8],
        is_not_http: fn(&[u8]) -> bool,
        parse: impl FnOnce(&[u8]) -> Option<T>,
    ) -> Option<T> {
        if self.done {
            return None;
        }
        let position = self
            .start
            .map_or(sequence, |start| sequence.wrapping_sub(start));
        let at = self.segments.partition_point(|s| s.position < position);
        if self
            .segments
            .get(at)
            .is_some_and(|s| s.position == position)
        {
            return None;
        }
        self.segments
            .insert(at, TcpData { position, data: payload.to_vec() });
        self.bytes = self.bytes.saturating_add(payload.len());
        if self.bytes > MAX_BUFFERED_BYTES {
            debug!("HTTP head not complete after {} bytes, giving up this side", self.bytes);
            self.close();
            return None;
        }
        if self.start.is_some() && self.segments.first().is_some_and(|s| s.position != 0) {
            return None;
        }
        let mut data = Vec::with_capacity(self.bytes);
        for segment in &self.segments {
            data.extend_from_slice(&segment.data);
        }
        if is_not_http(&data) {
            self.close();
            return None;
        }
        let parsed = parse(&data);
        if parsed.is_some() {
            self.close();
        }
        parsed
    }

    /// Marks the side done and frees its buffer.
    fn close(&mut self) {
        self.done = true;
        self.segments = Vec::new();
        self.bytes = 0;
    }
}

/// Does `data`, long enough to tell, not start an HTTP request?
#[cfg(feature = "p0f-request")]
fn is_not_http_request(data: &[u8]) -> bool {
    data.len() >= MIN_HTTP_PAYLOAD_LEN && !looks_like_http_request(data)
}

/// Does `data`, long enough to tell, not start an HTTP response?
#[cfg(feature = "p0f-response")]
fn is_not_http_response(data: &[u8]) -> bool {
    data.len() >= 9 && !looks_like_http_response(data)
}

/// A TCP connection tracked for HTTP, from its client's SYN until both enabled sides are done,
/// the connection closes, or its entry expires.
#[cfg_attr(
    not(any(feature = "p0f-request", feature = "p0f-response")),
    allow(dead_code)
)]
pub struct TcpFlow {
    #[cfg(feature = "p0f-request")]
    client: Side,
    #[cfg(feature = "p0f-response")]
    server: Side,
}

#[cfg(any(feature = "p0f-request", feature = "p0f-response"))]
impl TcpFlow {
    const fn new() -> Self {
        Self {
            #[cfg(feature = "p0f-request")]
            client: Side::new(),
            #[cfg(feature = "p0f-response")]
            server: Side::new(),
        }
    }

    fn is_done(&self) -> bool {
        #[cfg(all(feature = "p0f-request", feature = "p0f-response"))]
        {
            self.client.done && self.server.done
        }
        #[cfg(all(feature = "p0f-request", not(feature = "p0f-response")))]
        {
            self.client.done
        }
        #[cfg(all(not(feature = "p0f-request"), feature = "p0f-response"))]
        {
            self.server.done
        }
    }
}

#[inline]
pub fn process_http_ipv4(
    packet: &Ipv4Packet<'_>,
    http_flows: &mut TtlCache<FlowKey, TcpFlow>,
    processors: &HttpProcessors,
) -> Result<ObservableHttpPackage, HuginnNetHttpError> {
    if packet.get_next_level_protocol() != IpNextHeaderProtocols::Tcp {
        return Err(HuginnNetHttpError::UnsupportedProtocol("IPv4".to_string()));
    }
    if let Some(tcp) = TcpPacket::new(packet.payload()) {
        process_tcp_packet(
            http_flows,
            tcp,
            IpAddr::V4(packet.get_source()),
            IpAddr::V4(packet.get_destination()),
            processors,
        )
    } else {
        Ok(ObservableHttpPackage::empty())
    }
}

#[inline]
pub fn process_http_ipv6(
    packet: &Ipv6Packet<'_>,
    http_flows: &mut TtlCache<FlowKey, TcpFlow>,
    processors: &HttpProcessors,
) -> Result<ObservableHttpPackage, HuginnNetHttpError> {
    if packet.get_next_header() != IpNextHeaderProtocols::Tcp {
        return Err(HuginnNetHttpError::UnsupportedProtocol("IPv6".to_string()));
    }
    if let Some(tcp) = TcpPacket::new(packet.payload()) {
        process_tcp_packet(
            http_flows,
            tcp,
            IpAddr::V6(packet.get_source()),
            IpAddr::V6(packet.get_destination()),
            processors,
        )
    } else {
        Ok(ObservableHttpPackage::empty())
    }
}

/// How long a flow is tracked without completing.
#[cfg(any(feature = "p0f-request", feature = "p0f-response"))]
const FLOW_TTL: Duration = Duration::from_secs(60);

#[cfg_attr(
    not(any(feature = "p0f-request", feature = "p0f-response")),
    allow(unused_variables)
)]
fn process_tcp_packet(
    http_flows: &mut TtlCache<FlowKey, TcpFlow>,
    tcp: TcpPacket<'_>,
    src_ip: IpAddr,
    dst_ip: IpAddr,
    processors: &HttpProcessors,
) -> Result<ObservableHttpPackage, HuginnNetHttpError> {
    #[cfg(not(any(feature = "p0f-request", feature = "p0f-response")))]
    {
        Ok(ObservableHttpPackage::empty())
    }

    #[cfg(any(feature = "p0f-request", feature = "p0f-response"))]
    {
        use pnet::packet::tcp::TcpFlags;

        let src_port: u16 = tcp.get_source();
        let dst_port: u16 = tcp.get_destination();
        let flags = tcp.get_flags();
        let mut observable_http_package = ObservableHttpPackage::empty();

        // A flow starts only at the client's SYN (not a SYN+ACK), so client and server are
        // never swapped; a new SYN on the same ports starts the flow over. Its payload, if any
        // (TCP Fast Open), is processed below like any client data.
        let client_key: FlowKey = (src_ip, dst_ip, src_port, dst_port);
        let syn = flags & TcpFlags::SYN != 0;
        if syn && flags & TcpFlags::ACK == 0 {
            #[cfg_attr(not(feature = "p0f-request"), allow(unused_mut))]
            let mut flow = TcpFlow::new();
            #[cfg(feature = "p0f-request")]
            flow.client.begin(tcp.get_sequence());
            http_flows.insert(client_key, flow, FLOW_TTL);
        }

        let from_client = http_flows.contains_key(&client_key);
        let key: FlowKey = if from_client {
            client_key
        } else {
            (dst_ip, src_ip, dst_port, src_port)
        };
        let Some(flow) = http_flows.get_mut(&key) else {
            return Ok(observable_http_package);
        };

        #[cfg(feature = "p0f-response")]
        if syn && !from_client {
            flow.server.begin(tcp.get_sequence());
        }

        let payload = tcp.payload();
        if !payload.is_empty() {
            // The SYN flag takes one sequence number: data on a SYN (TCP Fast Open) starts after.
            let sequence = tcp.get_sequence().wrapping_add(u32::from(syn));
            if from_client {
                #[cfg(feature = "p0f-request")]
                {
                    observable_http_package.http_request =
                        flow.client
                            .feed(sequence, payload, is_not_http_request, |data| {
                                processors.parse_request(data)
                            });
                }
            } else {
                #[cfg(feature = "p0f-response")]
                {
                    observable_http_package.http_response =
                        flow.server
                            .feed(sequence, payload, is_not_http_response, |data| {
                                processors.parse_response(data)
                            });
                }
            }
        }

        if flow.is_done() || flags & (TcpFlags::FIN | TcpFlags::RST) != 0 {
            http_flows.remove(&key);
        }

        Ok(observable_http_package)
    }
}
