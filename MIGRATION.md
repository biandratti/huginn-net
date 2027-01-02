# Migration Guide

---

## v2.2.x → v3.0.0

**Crates:** [`huginn-net-tcp`](huginn-net-tcp), [`huginn-net-http`](huginn-net-http),
[`huginn-net-tls`](huginn-net-tls), [`huginn-net`](huginn-net).

### Constructors

```rust
// before
let mut analyzer = HuginnNetTcp::new(1000);

// after
let mut analyzer = HuginnNetTcp::new(1000)?;
```

Same in `HuginnNetHttp` and `HuginnNetTls`: `InvalidConfig` if `max_connections` is zero.

`HuginnNet` takes the rest in `with_*` methods, as the other three:

```rust
// before
let db = Database::load_default()?;
let config = AnalysisConfig { tls_enabled: false, ..Default::default() };
let mut analyzer = HuginnNet::new(Some(&db), 1000, Some(config))?;

// after
let db = Arc::new(Database::load_default()?);
let config = AnalysisConfig { tls_enabled: false, ..Default::default() };
let mut analyzer = HuginnNet::new(1000)?
    .with_database(db)
    .with_config(config)?;
```

| Before | After |
|---|---|
| `HuginnNet<'a>` | `HuginnNet`. It no longer borrows the database: `thread::spawn` is enough, without `thread::scope` |
| `HuginnNet::new(None, 1000, None)`, an error | valid: without a database the results say `Disabled` |
| `AnalysisConfig::matcher_enabled: false` | removed: leave out `with_database` |
| The fields `tcp_matcher` and `http_matcher` of `HuginnNet` | removed |
| `HuginnNet::new_observable(1000, config)` | `HuginnNet::new(1000)?.with_config(config)?` |
| An `AnalysisConfig` with every protocol off | `NoProtocol`, from `with_config` |

### Capture files

```rust
// before
analyzer.analyze_pcap(path, sender, None)?;

// after: pcap and pcapng
analyzer.analyze_file(path, sender, None)?;
```

`path` is now any `AsRef<Path>`. Write `&path` instead of `&path.to_string_lossy()`.

### Filters

`PortFilter::any_port()` and its field `match_any` are now `both_directions`.

An `IpFilter` or `SubnetFilter` without addresses blocks nothing. It used to block everything in
`Allow` mode: do not start the analyzer if that is what you want.

### Parallel mode

```rust
// before
let mut analyzer = HuginnNetTcp::new(1000).with_parallel(4, 1000, 32, 10);
analyzer.init_pool(sender.clone())?;
analyzer.analyze_pcap(path, sender, None)?;

// after
let mut analyzer = HuginnNetTcp::new(1000)?.with_parallel(4)?;
analyzer.analyze_file(path, sender, None)?;
```

- Only the number of workers is left: `InvalidConfig` if it is zero. `queue_size`, `batch_size` and
  `timeout_ms` are gone. A full queue no longer drops packets: the reader waits.
- Remove `init_pool` and `worker_pool()`: each `analyze_*` call starts and stops its workers.
- `WorkerPool`, `DispatchResult` and the `parallel` module are no longer public.

Same in `HuginnNetHttp` and `HuginnNetTls`. `HuginnNet` has `with_parallel` too.

### Metrics

```rust
// before: parallel mode only
let stats: Option<PoolStats> = analyzer.stats();

// after: both modes; take the handle before the run, read it from any thread
let stats = analyzer.stats();
analyzer.analyze_file(path, sender, None)?;
let snapshot: AnalyzerStats = stats.snapshot(); // one WorkerStats per worker in snapshot.workers
```

| Before | After |
|---|---|
| `PoolStats` | removed: the totals are in `AnalyzerStats`, and the workers in its field `workers` |
| `PoolStats::total_dispatched` | `processed` |
| `PoolStats::total_dropped` | `dropped: Option<u64>`: packets that the system dropped before they were read. `None` if it does not say it: only Linux does |
| `WorkerStats::queue_size` | removed |
| `WorkerStats::dropped` | `dropped`, as above. In HTTP it also had the packets that failed: they are `errors` |

- Call `stats()` after `with_parallel`, which starts the counters over.
- The structs are `#[non_exhaustive]`: read them, do not build them.
- `HuginnNet::stats()` returns one `AnalyzerStats` per enabled protocol.

### Errors

The error types have the same variants for the same problems:

| Variant | What failed |
|---|---|
| `Parse(reason)` | the packet, or what it carries, cannot be read |
| `UnsupportedProtocol(name)` | the packet is not TCP |
| `InvalidConfig(reason)` | the analyzer or its filters cannot be built like this |
| `Io(error)` | the interface, the capture file, or the start of a thread |
| `WorkerPanic(workers)` | a bug in parallel mode or in your matcher. |

| Before | After |
|---|---|
| `Misconfiguration` of the TCP, HTTP and TLS errors | `InvalidConfig` or `Io` |
| `Parse` for an interface or a file that cannot be read | `Io` |
| `String` from `allow` and `allow_list` of `IpFilter` and `SubnetFilter` | `InvalidConfig::IpAddress(text)`, `InvalidConfig::Subnet(text)` |
| `HuginnNetTcpError::UnexpectedPackage` | `Parse` |
| `HuginnNetTlsError::Unknown` | removed, never returned |
| `HuginnNetError::MissConfiguration` | `InvalidConfig`, `Io`, `Database` or `NoProtocol` |
| `HuginnNetError::{UnexpectedPackage, InvalidTcpFlags, UnsupportedEthernetType, Unknown}` | removed. What fails in one protocol is in `ObservablePackage::errors`, with the error of its crate |

### Data that has not fully arrived

Every parser gives the same answers, in HTTP, TLS and Akamai:

| Answer | Meaning |
|---|---|
| `Ok(Parsed::Complete(value))` | all of it has arrived |
| `Ok(Parsed::Incomplete)` | read more and call again |
| `Err(NotHttp)` (from `HttpProcessors`), `Err(NotClientHello)` | another protocol |
| another `Err` | broken |

### Result channel

Only results with content are sent. `HuginnNetTcp`, `HuginnNetHttp` and `HuginnNet` used to send
one result per packet, mostly empty: drop the `is_empty()` checks, and count packets with
`stats()`.

### MTU of servers

The MTU of the server is reported too, from its SYN+ACK, so there is one field per side, as for the
uptime:

| Before | After |
|---|---|
| `mtu` (`tcp_mtu` in `HuginnNet`) | `client_mtu` (`tcp_client_mtu`), and `server_mtu` (`tcp_server_mtu`) for the server |
| `UptimeRole` | `HostRole`, also in `MTUOutput::role` |
| `[TCP MTU] ...` as text | `[TCP MTU - Client] ...` or `[TCP MTU - Server] ...` |

### Uptime

- Reported once per connection and side, no longer in every packet: keep it if you read it later.
- `freq` is the frequency measured, no longer rounded: for example `942.86` instead of `1000.0`.

### A `p0f.fp` of your own

Only if you load one, instead of the one of the crate. A line that cannot be read is now an error with
its number, as in p0f: it was skipped with a warning, or read as something else. Correct those lines.
For example:

- a section or a field with a typo: `[tcp:requst]`, `sgi = ...`
- a class that is not in `classes`, or a line out of place, such as `ua_os` outside `[http:request]`
- a signature that p0f does not accept either: the option `?300`, options after `eol`, `df` in IPv6, a
  TTL such as `54+?`, a header without a name

### One capture per call

Each `analyze_*` call starts with empty flow state. A connection split across two calls (for
example rotated capture files) is not reported: feed them through one call.

### Lower-level API

Only if you call these directly:

| Before | After |
|---|---|
| `packet_hash::hash_source_ip(packet)` (TCP), `packet_hash::hash_flow(packet, workers)` (HTTP, TLS) | `packet_hash::hash_connection(packet, link) -> Option<usize>`: a hash, take it modulo the workers |
| `HuginnNet::analyze_tcp(packet)`, `ObservablePackage::extract(packet, ..)` | `CapturedPacket { data: packet, link, received }` instead of the bytes: `link` as in the next row, `received` is the `SystemTime` when it was captured |
| `parse_packet(packet)`, `raw_filter::apply(packet, &filter)` | one more argument after the packet, the `LinkType` of its capture: `LinkType::Ethernet`, `RawIp`, `Null`, `LinuxSll` or `LinuxSll2`. `LinkType::from_datalink(datalink)`, with the `DataLink` of `pcap-file`, gives it |
| `IpOptions::calculate_ipv6_length(packet)` | removed: use `IpPayload::from(packet).extensions` |
| `mtu::extract_from_ipv4(tcp, header_len, mss)`, `mtu::extract_from_ipv6(tcp, header_len, mss)` | `mtu::mtu_from_mss(IpVersion::V4, mss)`, `mtu::mtu_from_mss(IpVersion::V6, mss)`; check yourself that the packet is a SYN or SYN+ACK |
| `tcp_process::is_packet_from_client(flags, src_port, dst_port)` | removed: the ports do not tell the client. In a handshake use `tcp_process::from_client(flags)` |
| `huginn_net_tcp`: `process_ipv4_packet`, `process_ipv6_packet`, `tcp_process::process_tcp_ipv4`, `process_tcp_ipv6`; `huginn_net`: `process::process_ipv4`, `process_ipv6` | one more argument after the packet, the `SystemTime` when it was captured |
| `TcpTimestamp::now(ts_val)`, `TcpTimestamp::new(ts_val, recv_time_ms)` | `TcpTimestamp { ts_val, received }`, with the `SystemTime` when the packet was captured |
| `UptimeTracker`, `Connection`, `ConnectionKey`, `FrequencyState`, `check_ts_tcp`, `calculate_uptime_improved`; `process::flow_state` | removed: `process_ipv4_packet` and `process_ipv6_packet` give the uptime, and `ConnectionTracker` keeps what it needs |
| `huginn_net_tcp::process::ObservablePackage` | removed: no function returned it. `process_ipv4_packet` gives the `TcpAnalysisResult` |
| `huginn_net::quality_match!`, `huginn_net::simple_quality_match!`, module `huginn_net::matcher` | removed: use a `match` on your `Option` with the matcher |
| `parse_options_raw(buf)` leaving a cut off option out of `olayout` | the option is there, the last one, as in p0f |
| `ParsedTcpOptions::malformed: bool` | `Vec<Malformed>`, the options that are not valid: use `!malformed.is_empty()`. An option that declares a wrong length is there too |
| `Ttl::Value(ttl)` and `Ttl::Bad(0)` in `ittl` of an observed packet | match `Ttl::Guess(ttl)` when there is no distance (`65+?`), and `Ttl::Distance(ttl, hops)` up to 35 hops, not 30. `ttl::observed_ttl(&ittl)` gives the TTL of any of them |
| a TCP signature as text with `*` when the packet has no MSS or window scale option, such as `mss*44,*` | `0`, as in p0f: `mss*44,0`. `mss` and `wscale` of `P0fTcp` are still `None` |
| `ParsedTcpOptions` | `TcpOptions` |
| struct literals of `ParsedTcpOptions` | add `timestamp` and `quirks` |
| `huginn_net_tcp::observable::TcpObservation` | `P0fTcp` |
| `huginn_net_http::observable::HttpRequestObservation`, `HttpResponseObservation` | `P0fHttpRequest`, `P0fHttpResponse` |
| the field `matching` of `ObservableTcp`, `ObservableHttpRequest` and `ObservableHttpResponse` | `p0f`: `result.sig.matching` is `result.sig.p0f` |
| struct literals of `TcpObservation` | add `timestamp`, the sender's timestamp of the packet |
| `filter::config::{FilterConfig, PortFilter, ..}` | `filter::{FilterConfig, PortFilter, ..}`, or from the crate root |
| `packet_parser::detect_datalink_format(packet)`, `DatalinkFormat` | removed: the bytes of a packet do not tell its link type. Use `LinkType` |
| `huginn_net::packet_parser::IpPacket::Ipv4(&[u8])` / `Ipv6(&[u8])` | `Ipv4(Ipv4Packet)` / `Ipv6(Ipv6Packet)`, as in the protocol crates; the bytes are `.packet()` |
| `huginn_net_tls::Signature` | `ClientHello`, with the same JA4 methods |
| `TlsClientHelloReader::get_signature()`, `signature_parsed()` | `parsed()`, `is_complete()` |
| `extract_tls_signature_from_client_hello(contents)` | `parse_tls_client_hello_contents(contents)` |
| `huginn_net_tls::Signature.alpn: Option<String>` | `Option<Vec<u8>>`, the bytes as sent |
| `version`, `sni`, `alpn`, `cipher_suites`, `extensions`, `signature_algorithms`, `elliptic_curves` of `ObservableTlsClient` | in its `client_hello`: `tls.sig.sni` is `tls.sig.client_hello.sni`. `alpn` is the bytes as sent: for text, `alpn.as_deref().map(String::from_utf8_lossy)`. The JSON is the same |
| `huginn_net_tls::Ja4Payload` | `Ja4`, with the same fields. `ja4.to_string()` gives the text of `ja4.full` |
| `huginn_net_tls::first_last_alpn(alpn)` | removed: they are the last two characters of `signature.generate_ja4().ja4_a` |
| `process_tls_ipv4`, `process_tls_ipv6`, `process_tls_tcp` returning `Ok` without a `tls_client` when the ClientHello or the TCP header is broken, or the ClientHello does not end in the packet | they return `Err`. `Ok` without a `tls_client` only if the packet has no ClientHello |
| `process_http_ipv4`, `process_http_ipv6` returning `Ok` without results when the TCP header is cut off | they return `Err` |
| `process_http_ipv4`, `process_http_ipv6`, and `process_ipv4_packet`, `process_ipv6_packet` of `huginn_net_http`, returning `Err` when a request or response is broken | the first two: `Ok`, with the error in `ObservableHttpPackage::error`. The other two: `Ok((result, error))`, where `error` is an `Option`. `Err` only if the packet has no whole TCP header |
| `Http2Request.path: String` | `Option<String>`: a `CONNECT` has none |
| struct literals of `ObservableHttpPackage` | add the `error` field: `None` if there is none |
| `huginn_net_tcp::tcp::WindowSize::Mss(u8)`, `Mtu(u8)` | `Mss(u16)`, `Mtu(u16)` |
| struct literals of `HttpRequestOutput` and `ObservableHttpPackage` | add the `transport` field: `Transport::Cleartext` if it was not decrypted |
| `http_request: Option<_>` in `HttpAnalysisResult`, `FingerprintResult` and `ObservableHttpPackage` (also in JSON) | `http_requests: Vec<_>`: `for request in result.http_requests`. At most one, unless you turn on `with_all_requests()` |
| `packet_parser::IpPacket::None` for an IP packet whose header is cut off | `IpPacket::CutOff` |
| `Http1Request::content_length`, `Http1Response::content_length`: `Option<usize>` | `Option<String>`, as sent |
| `parse_tls_client_hello`, `extract_tls_signature_from_client_hello` returning `Ok` when the ALPN, `signature_algorithms`, `supported_versions` or the list of extensions cannot be read, or one of those extensions is repeated | they return `Err`: the JA4 would be wrong |
| `huginn_net_tls::process_ipv4_packet` / `process_ipv6_packet` with `TtlCache<FlowKey, TlsClientHelloReader>` | `TlsFlows::new(max_connections)` |
| `huginn_net_http`: `process_ipv4_packet`, `process_ipv6_packet`, `process_http_ipv4`, `process_http_ipv6` with `TtlCache<FlowKey, TcpFlow>`; types `FlowKey`, `TcpFlow` | `HttpFlows::new(max_connections)`; the types are removed |
| `huginn_net`: `ObservablePackage::extract`, `process::process_ipv4` / `process_ipv6` | `&mut huginn_net_http::HttpFlows` instead of `TtlCache<FlowKey, TcpFlow>`, and one more argument after the HTTP processors: `&mut huginn_net_tls::TlsFlows` |
| `huginn_net`: `Err` from those functions when TCP, HTTP or TLS failed on the packet | `Ok`, with the error in `ObservablePackage::errors` and the results of the other protocols. `Err` only if the packet is not TCP or its headers are unreadable |
| `has_complete_data` (processors), `http1_process::has_complete_headers`, `http2_process::has_complete_data` | removed: `process_request` / `process_response` return `Ok(Parsed::Incomplete)` |
| `http1_process::looks_like_http1_response` | removed: `Http1Processor::can_process_response` |
| `Http2Parser<'a>`, e.g. `Http2Parser<'static>` | `Http2Parser` |
| `Http2Config { max_frame_size, max_streams, enable_hpack, strict_parsing }` | `Http2Config { max_frame_size, max_header_list_size }` (or `..Http2Config::default()`): the removed fields had no effect; `max_header_list_size` (default 65536) bounds the decoded header list |
| `Http1Config { preserve_header_order, .. }` | remove the field: header order is always kept |
| `Http1Config { max_headers, max_request_line_length, max_header_length, .. }` | remove the fields: the parser has no limits. If you call it with data you do not control, bound the data |
| `Http1ParseError::{HeaderTooLong, TooManyHeaders, IncompleteData}` | removed, never returned: drop those match arms |
| `HttpProcessors::parse_request(data)` / `parse_response(data)` returning `Option` | `Result<Parsed<_>, HuginnNetHttpError>`: `Err(NotHttp)` if it is not HTTP, another `Err` if the message is broken |
| `Ok(Some(value))` / `Ok(None)` from `parse_request`, `parse_response`, `process_request`, `process_response`, `parse_http1_request`, `parse_http1_response`, `parse_http2_request`, `TlsClientHelloReader::add_bytes`, `Http2FingerprintExtractor::add_bytes` | `Ok(Parsed::Complete(value))` / `Ok(Parsed::Incomplete)` |
| `Http2Parser::parse_request` / `parse_response` returning `Ok(None)` for a frame over `max_frame_size` | they return `Err(FrameTooLarge(size))` |
| `add_bytes` of those two, called again after the fingerprint or an error: `Ok(None)` | the same fingerprint, or an error until `reset()` |
| `TlsClientHelloReader::add_bytes` returning `Ok(None)` for data that is not a ClientHello | `Err(NotClientHello)` |
| `parse_tls_client_hello(data)` returning `Ok(signature)`, and `Err(Parse)` if more data is needed | `Ok(Parsed::Complete(parsed))`, `Ok(Parsed::Incomplete)` |
| `parse_tls_client_hello`, `TlsClientHelloReader::add_bytes` returning the `Signature`, and `signature.generate_ja4()` | they return `ParsedTls`: `parsed.ja4`, `parsed.ja4_original`, `parsed.ja4_stable_v1`, and `parsed.client_hello` for the rest |
| `parse_tls_client_hello_ja4(data)` returning `Option<String>` | `Result<Parsed<String>, HuginnNetTlsError>` |
| `Http2ParseError::{IncompleteFrame, InvalidFrameHeader, InvalidFrameLength, InvalidStreamId, InvalidPseudoHeader, InvalidUtf8, UnsupportedFeature}` | removed, never returned: drop those match arms |
| exhaustive `match` on `Http2ParseError` | add arms for `HeaderListTooLarge(limit)`, `InvalidStatusCode(status)` and `MalformedHeaderBlock(reason)` |
| exhaustive `match` on `HuginnNetHttpError` | add arms for `NotHttp`, `NoRequestHeaders` and `MalformedFrame(reason)` |
| `AkamaiFingerprint` | `Akamai`. The functions keep their names |
| `AkamaiFingerprint.window_update: u32`, `0` when the client sent no WINDOW_UPDATE | `Option<u32>`, `None` when it sent none. `Akamai::new` takes the `Option` too |
| `AkamaiFingerprint.fingerprint`, `AkamaiFingerprint::generate_fingerprint_string(..)` | `akamai_http.to_string()`, which printed a report of several lines |
| `AkamaiFingerprint.hash`, `AkamaiFingerprint::hash_fingerprint(s)` | removed, and the `akamai` feature no longer pulls in `sha2`. If you need a short key, hash `akamai_http.to_string()` yourself: it was the first 16 bytes of its SHA-256, in hex |
| struct literals of `AkamaiFingerprint` | remove the `hash` and `fingerprint` fields, or build it with `Akamai::new(..)` |
| `extract_akamai_fingerprint(&frames)` / `extract_akamai_fingerprint_from_bytes(data)` returning `Ok(fingerprint)`, with an empty pseudo-header order when the first request had not arrived | `Ok(Parsed::Complete(parsed))`, `Ok(Parsed::Incomplete)` |
| `extract_akamai_fingerprint`, `extract_akamai_fingerprint_from_bytes`, `Http2FingerprintExtractor::add_bytes` returning the fingerprint | they return `ParsedAkamai`: the fingerprint is `parsed.akamai` |
| `Http2FingerprintExtractor`, `http2_fingerprint_extractor` | `AkamaiReader`, `akamai_reader` |
| `Http2FingerprintExtractor::get_fingerprint()` | `parsed()`: `reader.parsed().map(\|parsed\| &parsed.akamai)` |
| `Http2FingerprintExtractor::fingerprint_extracted()` | `is_complete()` |
| `Http2FingerprintExtractor::add_bytes` returning the fingerprint on the call that brings SETTINGS | on the call that completes the first request HEADERS: keep feeding bytes until then. `NoSettingsFrame`, and `NoRequestHeaders` if there is no request within its limit of bytes, are errors |
| `convert_headers_to_http_format`, `build_absent_headers_from_new_parser` | removed: `parse_http1_request` returns `horder` and `habsent` in `p0f` |
| `HttpParser` and `HttpProcessor` traits (`use huginn_net_http::HttpProcessor`) | removed: `Http1Processor` / `Http2Processor` have the same methods without the trait import; `name()` and `supported_version()` are gone |
| `Http1ParseError::InvalidMethod` | removed: any RFC 9110 token is a method; an invalid one is `InvalidRequestLine` |
| `ParsingMetadata`, `parsing_metadata` on `Http1Request` / `Http1Response` / `Http2Request` / `Http2Response` | removed; `parsing_metadata.has_malformed_headers` is `!malformed.is_empty()` on `Http1Request` / `Http1Response` (and on `ObservableHttpRequest` / `ObservableHttpResponse`), which lists the lines; with `strict_parsing` an invalid header line is still `MalformedHeader` |
| struct literals of `ObservableTcp`, `Http1Request`, `Http1Response`, `Http2Request`, `ObservableHttpRequest`, `ObservableHttpResponse` and `Signature` (TLS) | add the `malformed` field: `Vec::new()` when all is valid |
| struct literals of `ObservableHttpRequest`, with the feature `akamai` | add the `akamai` field: `None` if there is no fingerprint |
| struct literals of `ObservableHttpRequest` | add the `version` field |
| `p0f` and `to_string()` of `ObservableHttpRequest` without the feature `p0f-request`, for example from `parse_http1_request` | turn on `p0f-request`. For the HTTP version, `request.version` |
| struct literals of `ObservableHttpRequest` | add the `authority` field too: the value of `:authority` in HTTP/2, `None` in HTTP/1 |
| `http::request_optional_headers()` and the other five header-list functions | constants: `http::REQUEST_OPTIONAL_HEADERS`, `RESPONSE_OPTIONAL_HEADERS`, `REQUEST_SKIP_VALUE_HEADERS`, `RESPONSE_SKIP_VALUE_HEADERS`, `REQUEST_COMMON_HEADERS`, `RESPONSE_COMMON_HEADERS` (also in `huginn_net_db::http`) |
| `http::Version::parse(s)`, `s.parse::<Version>()`, `version.as_str()` | removed, nothing used them; match on the `Version` variants (`Display` still prints p0f's `0`/`1`/`2`/`3`/`*`) |
| `parser.parse_frames(data)?`, `parse_frames_with_offset(data)?`, `parse_frames_skip_preface(data)?` on `Http2Parser` | `let (frames, consumed) = parser.parse_frames(data);`: one function, no `Result` (it never failed); skips the preface if present, and `consumed` includes it |
| `akamai_extractor::calculate_frames_bytes_consumed(&frames)` | the `consumed` that `Http2Parser::parse_frames` returns |
| `frame.length` on `Http2Frame` | `frame.payload.len()` |
| `Http2Parser::parse_cookies_from_headers(&headers)` | the cookies come parsed in `Http2Request.cookies` |
| `http2::Http2Stream` | removed from the public API (internal) |

---

## v2.1.0 → v2.2.0

**Crate:** [`huginn-net-tls`](huginn-net-tls). Same types if you consume TLS through
`huginn-net`. Other crates are unchanged.

### Fingerprint names (`json` / `Display`)

FoxIO order is raw-then-mode. The fingerprint string did not move; only the
key. `stable-v1` / `tls-stable-v1` follows the same order.

| | v2.1 | v2.2 |
|--|------|------|
| JSON | `ja4_or` | `ja4_ro` |
| Display | `JA4_or` | `JA4_ro` |
| JSON (`stable-v1`) | `ja4_s1r` | `ja4_rs1` |
| Display (`stable-v1`) | `JA4_s1r` | `JA4_rs1` |

`ja4`, `ja4_r`, `ja4_o`, `ja4_s1` unchanged.

### `JA4_s1` (`stable-v1`)

2.1 dropped padding `0x0015`, session_ticket `0x0023`, PSK `0x0029`. 2.2 uses
`S1_SESSION_EXTENSIONS` and also drops `early_data` `0x002a`. Official JA4
is unchanged. Stored s1 keys change only if you see 0-RTT.

`EPHEMERAL_TLS_EXTENSIONS` → `S1_SESSION_EXTENSIONS`. List:
[`huginn-net-tls/JA4S1.md`](huginn-net-tls/JA4S1.md).

Local extra IDs (workaround until they land on that list):
`Signature::generate_ja4_stable_v1_excluding` /
`HuginnNetTls::with_s1_excluded_extensions`. Empty = canonical.
`process_ipv4_packet` / `process_ipv6_packet` take `&[u16]`; `WorkerPool::new`
takes `Arc<[u16]>` (`&[]` / `Arc::from([])`).

### GREASE in signature algorithms

FoxIO now strips GREASE from `signature_algorithms`. 2.2 matches; Chromium /
Google JA4 values change. Chromium v152 initial:

```text
t13d1517h2_8daaf6152771_cb7bf5808d99
```

### `determine_tls_version`

Highest non-GREASE `supported_versions`; else `legacy_version`. Unknown → `00`.

```rust
determine_tls_version(legacy, &[0x002b])                    // v2.1
determine_tls_version(legacy, Some(&[TlsVersion::Tls13]))   // v2.2
determine_tls_version(legacy, None)                         // no 0x002b
```

---

## v2.0.0 → v2.1.0

Matching follows p0f: a field that does not fit is a rejection (HTTP has no
error budget). TCP still has a fuzzy tier for the documented TTL/quirk
tolerances. The outcome is a **tier**, not a penalty sum, and it is now a type
(`MatchRank`) rather than an `f32`:

| Tier | Score | Meaning |
|------|-------|---------|
| `Specific` | `1.0` | Exact, named product |
| `Generic` | `0.8` | Exact, generic catch-all |
| `Fuzzy(FuzzyReason)` | `0.5` | Fuzzy (TCP only), carrying what was tolerated |

The tolerance lives inside `Fuzzy`, so a match cannot be exact and fuzzy at
once. Scores are derived with `rank.as_quality()`; the JSON is unchanged.
First-match-wins within a tier. Userland (`s:!:…`) is never reported as fuzzy.

### Call sites

```rust
// quality
MatchQuality::Matched(q)                          // v2.0, f32
MatchQuality::Matched(rank)                       // v2.1, MatchRank
quality.fuzzy()                                   // Option<&FuzzyReason>

// TCP result
OSQualityMatched { os, quality }                  // v2.0
OSQualityMatched { os, quality, dist, random_ttl, excess_dist, tos }
os_matched.params()                               // "generic" | "fuzzy (…)" | "random_ttl" | …

// HTTP notes
output.diagnosis                                  // v2.0 HttpDiagnosis
output.params.dishonest                           // v2.1 HttpParams flags
HttpRequestOutput { … }                           // v2.0
HttpRequestOutput { …, ua_os }                    // v2.1 UaOsAgreement (p0f-request)
process_ipv4_packet(..., matcher)                 // v2.0
process_ipv4_packet(..., matcher, os_source)      // v2.1; pass None if unused
process_ipv6_packet(..., matcher, os_source)      // same extra argument
WorkerPool::new(..., matcher)                     // v2.0
WorkerPool::new(..., matcher, os_source)          // v2.1; pass None if unused
HuginnNetHttp::with_matcher(m)                    // v2.0
HuginnNetHttp::with_matcher(m).with_observed_os(s) // v2.1 optional NAT_APP_UA source

// observation
wsize: WindowSize::Mss(44)                        // v2.0, classified at parse
wsize: 64240, tot_hdr, peer_mss, tos, quirks: QuirkSet  // v2.1
observation.window_multiplier()
```

### `HttpRequestOutput.ua_os`

Required (`p0f-request`). `NotChecked` / `Consistent` / `Divergent`.
`Divergent` is NAT/proxy (`bad_sw=1`), not `params.dishonest`.
`HuginnNet` with `db` + `tcp-syn` fills it from this connection's SYN;
pass `os_source: None` if unused.

Only SYN / SYN+ACK emit a TCP OS signal (not every ACK). `syn-ack` tracks
handshake state (`peer_mss`, one fingerprint per flow).

Matcher methods are the traits: `match_tcp_request` / `match_http_request` / …
(or `db.tcp_request.find_best_match`). Protocol examples load `TcpDatabase` /
`HttpDatabase`.

### Renames

| v2.0 | v2.1 |
|------|------|
| `get_diagnostic` | `build_params` |
| `calculate_distance` / `get_quality_score` | `fit` → `Option<SignatureFit<_>>` |
| `find_best_match` → `(&Label, &DS, f32)` | `DatabaseMatch { label, signature, rank }` |
| `TcpMatch` / `HttpRequestMatch` / `HttpResponseMatch` `.quality: f32` (+ `.fuzzy`) | `.rank: MatchRank` |
| `matching_by_*` | `TcpMatcher` / `HttpMatcher` |
| `db` / `db_parse` / `observable_*_signals_matching` | `database` / `parse` (matching is private) |
| `Vec<Quirk>` | `QuirkSet` |
| `TcpIndexKey.olayout_key: String` | `olayout_hash: u32` |
| `distance_ttl` / `detect_win_multiplicator` | `ttl_fit` / `detect_win_multi` |
| `distance_*` (tcp/http) | `*_matches` (`bool`) |
| `FingerprintCollection.entries` (field) | `entries()` (read-only) |

---

## v1.x → v2.0.0

### What changed

1. **Default features are now empty.** Every crate ships `default = []`. Add `features = ["full"]` to keep v1.x behaviour.
2. **`huginn-net-db` is now the leaf that depends on protocol crates**, not the other way around. Types that lived in `huginn-net-db` moved to the protocol crates.
3. **Constructor API changed.** `new()` no longer takes a database or returns `Result` (for tcp/http). Matching is configured via `.with_matcher()`. Parallel mode uses `.with_parallel()`.
4. **Optional JSON output.** Every crate exposes a `json` feature that derives `serde::Serialize` on all output types. Opt in with `features = ["full", "json"]`. Without this feature, serialization code is not compiled in.

---

### Most users — umbrella crate `huginn-net`

**Cargo.toml:**

```diff
-huginn-net = "1.x"
+huginn-net = { version = "2.0.0", features = ["full"] }
```

**Rust code** — `HuginnNet::new` is unchanged. If you imported types directly from `huginn-net-db`, update the paths:

```diff
-use huginn_net_db::tcp::{IpVersion, Ttl};
-use huginn_net_db::http::Version;
+use huginn_net_tcp::tcp::{IpVersion, Ttl};
+use huginn_net_http::http::Version;
```

Or keep using the umbrella re-exports (unchanged):

```rust
use huginn_net::tcp::{IpVersion, Ttl};
use huginn_net::http::Version;
```

That's it for most users.

---

### Direct users of `huginn-net-tcp` / `huginn-net-http`

**Cargo.toml:**

```diff
-huginn-net-tcp = "1.x"
+huginn-net-tcp = { version = "2.0.0", features = ["full"] }
+huginn-net-db = { version = "2.0.0", features = ["tcp"] }
```

**Constructor — before (v1.x):**

```rust
let db = Arc::new(Database::load_default()?);
let mut tcp = HuginnNetTcp::new(Some(db), 1000)?;
```

**Constructor — after (v2.0):**

```rust
use huginn_net_db::{SharedTcpSignatureMatcher, TcpDatabase};

let db = TcpDatabase::load_default()?;
let matcher = Arc::new(SharedTcpSignatureMatcher::new(Arc::new(db)));
let mut tcp = HuginnNetTcp::new(1000).with_matcher(matcher);
```

To run without database matching (raw signals only):

```rust
let mut tcp = HuginnNetTcp::new(1000);
```

Same pattern applies to `HuginnNetHttp`, using `HttpDatabase` and `SharedHttpSignatureMatcher` (add `huginn-net-db` with `features = ["http"]` instead).

If you need both TCP and HTTP matching from a single loaded file, use `huginn_net_db::Database` (`features = ["tcp", "http"]`) and `SharedTcpSignatureMatcher::from_database` / `SharedHttpSignatureMatcher::from_database` instead.

**Parallel mode — before (v1.x):**

```rust
let db = Arc::new(Database::load_default()?);
let tcp = HuginnNetTcp::with_config(Some(db), max_connections, workers, queue_size, batch_size, timeout_ms)?;
```

**Parallel mode — after (v2.0):**

```rust
let tcp = HuginnNetTcp::new(max_connections)
    .with_parallel(workers, queue_size, batch_size, timeout_ms)
    .with_matcher(matcher);
```

---

### Type paths that moved

| v1.x | v2.0 |
|------|------|
| `huginn_net_db::tcp::{IpVersion, Ttl, WindowSize, TcpOption, Quirk, PayloadSize}` | `huginn_net_tcp::tcp::*` |
| `huginn_net_db::http::{Version, Header, HttpDiagnosis}` | `huginn_net_http::http::*` |
| `huginn_net_db::observable_signals::TcpObservation` | `huginn_net_tcp::observable::TcpObservation` |
| `huginn_net_db::observable_signals::HttpRequestObservation` | `huginn_net_http::observable::HttpRequestObservation` |
| `huginn_net_db::observable_signals::HttpResponseObservation` | `huginn_net_http::observable::HttpResponseObservation` |
| `huginn_net_tcp::SignatureMatcher` | `huginn_net_db::TcpSignatureMatcher` |
| `huginn_net_http::SignatureMatcher` | `huginn_net_db::HttpSignatureMatcher` |
| `huginn_net_tcp::db` / `huginn_net_http::db` re-exports | removed — depend on `huginn-net-db` directly |

### Database field paths that moved

| v1.x | v2.0 |
|------|------|
| `db.tcp_request`, `db.tcp_response` | `db.tcp.tcp_request`, `db.tcp.tcp_response` |
| `db.mtu` | `db.tcp.mtu` |
| `db.http_request`, `db.http_response` | `db.http.http_request`, `db.http.http_response` |
| `db.ua_os` | `db.http.ua_os` |

---

### Removed

The following methods on TCP fingerprint types are gone. Use `TcpSignatureMatcher` for the full matching pipeline instead.

- `Ttl::distance_ttl`
- `IpVersion::distance_ip_version`
- `WindowSize::distance_window_size`
- `PayloadSize::distance_payload_size`

---

### Feature reference

All crates ship `default = []`. Use `features = ["full"]` to opt into everything.

| Crate | `full` includes |
|-------|----------------|
| `huginn-net-tcp` | `syn`, `syn-ack`, `mtu`, `uptime` |
| `huginn-net-http` | `p0f-request`, `p0f-response`, `akamai` |
| `huginn-net-tls` | `stable-v1` |
| `huginn-net-db` | `tcp`, `http` |
| `huginn-net` | `db`, `tcp-syn`, `tcp-syn-ack`, `tcp-mtu`, `tcp-uptime`, `http-p0f-request`, `http-p0f-response`, `http-akamai`, `tls-stable-v1` |

---

## v1.6.x → v1.7.0

Additive only — new optional packet filtering (`FilterConfig`, `PortFilter`, `IpFilter`, `SubnetFilter`, `.with_filter()`). No migration required.

---

## v1.5.2 → v1.6.0

`FingerprintResult` fields renamed in the `huginn-net` umbrella crate only. Protocol-specific crates unchanged.

| v1.5.2 | v1.6.0 |
|--------|--------|
| `syn` | `tcp_syn` |
| `syn_ack` | `tcp_syn_ack` |
| `mtu` | `tcp_mtu` |
| `client_uptime` | `tcp_client_uptime` |
| `server_uptime` | `tcp_server_uptime` |

---

## Need help?

- Issues: https://github.com/biandratti/huginn-net/issues
- Examples: https://github.com/biandratti/huginn-net/tree/master/examples
