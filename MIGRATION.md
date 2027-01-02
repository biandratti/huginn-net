# Migration Guide

---

## v2.2.x → v3.0.0

**Crates:** [`huginn-net-tcp`](huginn-net-tcp), [`huginn-net-http`](huginn-net-http),
[`huginn-net-tls`](huginn-net-tls), [`huginn-net-db`](huginn-net-db), [`huginn-net`](huginn-net).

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

### Results

| Before | After |
|---|---|
| `http_request: Option<_>`, also in JSON | `http_requests: Vec<_>`. At most one, unless you turn on `with_all_requests()` (`with_all_http_requests()` in `HuginnNet`) |
| `result.sig.matching`, in TCP and HTTP | `result.sig.p0f` |
| `tls.sig.sni`, `version`, `alpn`, `cipher_suites`, `extensions`, `signature_algorithms`, `elliptic_curves` | in `tls.sig.client_hello`, but in JSON they did not move. `alpn` is the bytes as sent: for text, `alpn.as_deref().map(String::from_utf8_lossy)` |
| `Ja4Payload` | `Ja4`, with the same fields |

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

### Stored fingerprints

If you store these values, or compare them with your own lists, calculate them again:

| Value | What changes |
|---|---|
| JA4 and `JA4_s1` | only for unusual ClientHellos, such as an ALPN of one character (`h0` is now `hh`) or not in ASCII (`00` is now `bd`) |
| HTTP signature | `?Cookie` and `?Referer` are in the list of headers. In HTTP/2, `user-agent` has no value, and `Host` is not absent if the request has `:authority` |
| TCP signature | `0` instead of `*` if the packet has no MSS or window scale option: `mss*44,0`, not `mss*44,*` |
| MTU | `1500` where it was `1504`, for example |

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

Only if you call the parsers yourself, without an analyzer. New fields, new variants and removed
items without a replacement are not listed: the compiler shows them.

#### Every crate

`packet_parser::parse_packet` gives `IpPacket::CutOff`, not `None`, if the IP header is cut off.

| Before | After |
|---|---|
| `parse_packet(packet)`, `raw_filter::apply(packet, &filter)` | one more argument after the packet, the `LinkType` of its capture, such as `LinkType::Ethernet`. `LinkType::from_datalink(datalink)` converts the `DataLink` of `pcap-file` |
| `detect_datalink_format(packet)`, `DatalinkFormat` | removed: the bytes of a packet do not tell its link type. Use `LinkType` |
| `packet_hash::hash_source_ip(packet)`, `hash_flow(packet, workers)` | `packet_hash::hash_connection(packet, link) -> Option<usize>`: take it modulo the workers |
| `filter::config::FilterConfig` and the others there | `filter::FilterConfig`, or from the crate root |

#### `huginn-net-tcp`

The compiler does not tell you this:

- `parse_options_raw`: an option that is cut off is now the last one of `olayout`.
- `ittl` of a packet is `Ttl::Guess(ttl)` when there is no distance, where it was `Ttl::Value` or
  `Ttl::Bad(0)`, and `Ttl::Distance` goes up to 35 hops, not 30. `ttl::observed_ttl(&ittl)` gives the
  TTL of any of them.

| Before | After |
|---|---|
| `TcpObservation`, `ParsedTcpOptions` | `P0fTcp`, `TcpOptions` |
| `ParsedTcpOptions::malformed: bool` | the list of the options that are not valid: `!malformed.is_empty()` |
| `process_ipv4_packet`, `process_ipv6_packet`, `process_tcp_ipv4`, `process_tcp_ipv6` | one more argument after the packet, the `SystemTime` when it was captured |
| `mtu::extract_from_ipv4(tcp, header_len, mss)`, and `_ipv6` | `mtu::mtu_from_mss(IpVersion::V4, mss)`, and `V6`. Check yourself that the packet is a SYN or SYN+ACK |
| `tcp_process::is_packet_from_client(flags, src_port, dst_port)` | `tcp_process::from_client(flags)`, only in a handshake |
| `IpOptions::calculate_ipv6_length(packet)` | `IpPayload::from(packet).extensions` |
| `TcpTimestamp::now(ts_val)`, `TcpTimestamp::new(ts_val, recv_time_ms)` | `TcpTimestamp { ts_val, received }`, with the `SystemTime` when the packet was captured |
| `UptimeTracker`, `check_ts_tcp`, `calculate_uptime_improved` and their types | removed: `process_ipv4_packet` and `process_ipv6_packet` give the uptime |

#### `huginn-net-http`

The compiler does not tell you this:

- `process_http_ipv4` and `process_http_ipv6` return `Err` if the TCP header is cut off. If a request
  or response is broken they return `Ok`, with the error in `ObservableHttpPackage::error`.
- The HTTP/1 parser has no size limits. If you do not control the data, limit it yourself.

| Before | After |
|---|---|
| `Ok(Some(value))`, `Ok(None)` | `Ok(Parsed::Complete(value))`, `Ok(Parsed::Incomplete)`. HTTP/2 gives `Err(FrameTooLarge(size))` for a frame over `max_frame_size` |
| `HttpProcessors::parse_request(data)`, `parse_response(data)` returning `Option` | the same `Parsed`, in a `Result`: `Err(NotHttp)` if it is not HTTP |
| `has_complete_data`, `has_complete_headers` | removed: you get `Parsed::Incomplete` |
| `TtlCache<FlowKey, TcpFlow>` | `HttpFlows::new(max_connections)` |
| `process_ipv4_packet`, `process_ipv6_packet` returning the result | `Ok((result, error))`: `error` is `Some` if a request or response is broken |
| `HttpRequestObservation`, `HttpResponseObservation` | `P0fHttpRequest`, `P0fHttpResponse` |
| `parsing_metadata.has_malformed_headers` | `!malformed.is_empty()` |
| `p0f` and `to_string()` of `ObservableHttpRequest` | they need the feature `p0f-request`. For the HTTP version, `request.version` |
| `use huginn_net_http::HttpProcessor` | removed: `Http1Processor` and `Http2Processor` have the methods |
| `http1_process::looks_like_http1_response(data)` | `Http1Processor::can_process_response(data)` |
| `convert_headers_to_http_format`, `build_absent_headers_from_new_parser` | `horder` and `habsent`, in the `p0f` that `parse_http1_request` returns |
| `http::request_optional_headers()` and the other five lists | constants: `http::REQUEST_OPTIONAL_HEADERS`. Also in `huginn_net_db::http` |
| `parse_frames(data)?`, `parse_frames_with_offset`, `parse_frames_skip_preface`, `calculate_frames_bytes_consumed` | `let (frames, consumed) = parser.parse_frames(data);` It skips the preface, and `consumed` includes it |
| `frame.length` | `frame.payload.len()` |
| `Http2Parser::parse_cookies_from_headers(&headers)` | `Http2Request.cookies` |

#### `huginn-net-http`, feature `akamai`

The compiler does not tell you this:

- `to_string()` of the fingerprint is the fingerprint. It was a report of several lines.
- The fingerprint is ready when the HEADERS of the first request are complete, not with SETTINGS: keep
  calling `add_bytes` until then. After that, each call returns the same fingerprint.

| Before | After |
|---|---|
| `AkamaiFingerprint`, `Http2FingerprintExtractor` | `Akamai`, `AkamaiReader` |
| The fingerprint, from `extract_akamai_fingerprint`, `extract_akamai_fingerprint_from_bytes` and `add_bytes` | `Parsed<ParsedAkamai>`: the fingerprint is `parsed.akamai` |
| `get_fingerprint()`, `fingerprint_extracted()` | `parsed()`, `is_complete()` |
| `fingerprint`, `generate_fingerprint_string(..)` | `to_string()` |
| `hash`, `hash_fingerprint(s)` | removed. It was the first 16 bytes of the SHA-256 of `to_string()`, in hex |
| `window_update: u32`, `0` if there was none | `Option<u32>` |

#### `huginn-net-tls`

The compiler does not tell you this:

- `process_tls_ipv4`, `process_tls_ipv6` and `process_tls_tcp` return `Err` if the ClientHello or the TCP
  header is broken, or the ClientHello does not end in the packet. It was `Ok` without a `tls_client`.
- Every parser returns `Err` if the ALPN, `signature_algorithms`, `supported_versions` or the list of
  extensions cannot be read, or one of those extensions is repeated: the JA4 would be wrong.
- After the fingerprint, each call of `add_bytes` returns it again. It was `Ok(None)`.

| Before | After |
|---|---|
| `Signature` | `ClientHello`, with the same JA4 methods. `alpn` is the bytes as sent |
| The `Signature`, from `parse_tls_client_hello` and `TlsClientHelloReader::add_bytes` | `Parsed<ParsedTls>`, with `ja4`, `ja4_original`, `ja4_stable_v1` and `client_hello` |
| `Err(Parse)` from `parse_tls_client_hello`, if more data is needed | `Ok(Parsed::Incomplete)` |
| `Ok(None)` from `add_bytes`, if the data is not a ClientHello | `Err(NotClientHello)` |
| `parse_tls_client_hello_ja4(data)` returning `Option<String>` | `Result<Parsed<String>, HuginnNetTlsError>` |
| `get_signature()`, `signature_parsed()` | `parsed()`, `is_complete()` |
| `extract_tls_signature_from_client_hello(contents)` | `parse_tls_client_hello_contents(contents)` |
| `TtlCache<FlowKey, TlsClientHelloReader>` | `TlsFlows::new(max_connections)` |
| `first_last_alpn(alpn)` | the last two characters of `client_hello.generate_ja4().ja4_a` |

#### `huginn-net`

`ObservablePackage::extract`, `process::process_ipv4` and `process_ipv6` return `Ok` when one protocol
fails, with its error in `ObservablePackage::errors` and the results of the others. They return `Err`
only if the packet is not TCP, or its headers cannot be read.

| Before | After |
|---|---|
| `HuginnNet::analyze_tcp(packet)`, `ObservablePackage::extract(packet, ..)` | `CapturedPacket { data: packet, link, received }` instead of the bytes: its `LinkType`, and the `SystemTime` when it was captured |
| `process::process_ipv4`, `process_ipv6` | one more argument after the packet, that `SystemTime` |
| `TtlCache<FlowKey, TcpFlow>` in those functions | `&mut HttpFlows`, and after the HTTP processors `&mut TlsFlows` |
| `IpPacket::Ipv4(&[u8])`, `Ipv6(&[u8])` | `Ipv4(Ipv4Packet)`, `Ipv6(Ipv6Packet)`: the bytes are `.packet()`, with `use pnet::packet::Packet` |
| `quality_match!`, `simple_quality_match!` | removed: use a `match` |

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
