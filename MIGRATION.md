# Migration Guide

---

## Unreleased

**Crates:** [`huginn-net-tcp`](huginn-net-tcp), [`huginn-net-http`](huginn-net-http),
[`huginn-net-tls`](huginn-net-tls), [`huginn-net`](huginn-net).

The three protocol crates now share one worker pool, one statistics model and one shutdown
lifecycle. Most code changes in three places: `with_parallel`, `init_pool` and `stats()`.

### Parallel mode: `ParallelConfig`, no `init_pool`

```rust
// before
let mut analyzer = HuginnNetTcp::new(1000).with_parallel(4, 1000, 32, 10);
analyzer.init_pool(sender.clone())?;
let pool = analyzer.worker_pool();
analyzer.analyze_pcap(path, sender, None)?;

// after
let mut analyzer = HuginnNetTcp::new(1000).with_parallel(ParallelConfig::new(4)?);
analyzer.analyze_pcap(path, sender, None)?;
```

- `with_parallel(workers, queue_size, batch_size, timeout_ms)` becomes
  `with_parallel(ParallelConfig)`. `ParallelConfig::new(workers)` and `.with_queue_size(n)`
  (default 1000) return `InvalidConfig` for zero. `batch_size` and `timeout_ms` are gone: a
  worker blocks on its queue and processes packets as they come.
- `init_pool` and `worker_pool()` are removed. Each `analyze_network` / `analyze_pcap` call starts
  its workers and stops them before returning; the analyzer can run again afterwards.
- `WorkerPool`, `DispatchResult` and the `parallel` module are no longer public.

Same in `HuginnNetHttp` and `HuginnNetTls`.

### Statistics: `stats()` returns a handle

```rust
// before: parallel mode only
let stats: Option<PoolStats> = analyzer.stats();

// after: both modes; take the handle before the run, read it from any thread
let stats = analyzer.stats();
analyzer.analyze_pcap(path, sender, None)?;
let snapshot: AnalyzerStats = stats.snapshot(); // snapshot.pool: Option<PoolStats>
println!("{snapshot}");
```

`AnalyzerStats` has `packets`, `processed`, `filtered`, `errors`, `results` (per result kind)
and, in parallel mode, `pool`. Once a run has ended,
`packets == processed + dropped + discarded`. Changes in `PoolStats` / `WorkerStats`:

| Before | Now |
|---|---|
| `PoolStats::total_dispatched` / `total_dropped` | `dispatched` / `dropped`, packets queued / not queued (HTTP and TLS used to count dropped packets in `total_dispatched`) |
| (none) | `PoolStats::discarded`: still queued when the shutdown timeout expired |
| `WorkerStats::queue_size` | `queued` |
| `WorkerStats::dropped` (HTTP: also processing failures) | `dropped`: only packets not queued; failures are `errors` |
| (none) | `WorkerStats::{dispatched, discarded, processed, filtered, errors, results}` |

The structs are `#[non_exhaustive]`: read them, do not build them. The counters are cumulative
over the analyzer's lifetime. `with_parallel` starts them over (call `stats()` after it).

New for telemetry: `AnalyzerStats::metrics()` and the `metrics` module (`CATALOG`, one
`Descriptor` per metric). See the crate READMEs, section "Statistics".

### Only results with content are sent

`HuginnNetTcp`, `HuginnNetHttp` and `HuginnNet` sent one result per packet, mostly empty. They
now send a result only when it carries something (TLS already did). Code that counted results
to count packets should use `stats()`; `is_empty()` checks on received results are no longer
needed.

### Shutdown: queued packets are processed

Before, `analyze_pcap` in parallel mode dispatched the file, then stopped the workers at once,
and most of the queued packets were never processed. Now every `analyze_*` call goes through
RUNNING, DRAINING, FINISHING, STOPPED (diagram in the crate READMEs, section "Stopping"):

- New `with_shutdown(ShutdownConfig { drain_delay, shutdown_timeout })` on every analyzer.
  `drain_delay` (default 0) keeps capturing after the cancel signal; `shutdown_timeout`
  (default 5 s) bounds how long workers may spend on queued packets. What is left is counted as
  `discarded`.
- `analyze_*` returns once the workers are done, so `stats()` is final when it returns.
- Live capture uses a 100 ms read timeout, so the cancel signal is noticed even when no traffic
  arrives. Before, capture stopped only on the next packet.

To drop queued packets as before, use `ShutdownConfig { shutdown_timeout: Duration::ZERO, ..Default::default() }`.

### Errors

`Misconfiguration` is removed from `HuginnNetTcpError`, `HuginnNetHttpError` and
`HuginnNetTlsError`. New variants: `InvalidConfig(InvalidConfig)` (a zero in `ParallelConfig`,
also via `?` thanks to `From`) and `Io(std::io::Error)` (a worker thread could not be started).
Match arms on `Misconfiguration` must go; an exhaustive `match` needs the two new arms.

A packet that is not TCP (UDP, ICMP, ...) is no longer a processing error: it counts as
processed and produces nothing.

### `huginn-net-http`: request and response on the same worker

The parallel flow hash now puts both directions of a connection on the same worker. Before,
a request and its response could land on different workers and the response was not reported
(about 3 in 4 connections with 4 workers). No API change.

### Routing: both directions of a connection on the same worker

TCP, HTTP and TLS now route parallel-mode packets with one function: the hash of the packet's TCP
connection, its two endpoints in a fixed order, so both directions reach the same worker. A
packet without a TCP connection goes to worker 0, which processes it like any other (not TCP:
nothing to report; an unreadable header: an error). No more guessing for such packets (HTTP
hashed them by source IP or by their bytes).

- TCP routed by source IP, so a SYN and its SYN+ACK usually reached different workers. The
  SYN+ACK then lacked the client's MSS, and a window that is a multiple of it was reported as a
  plain number (`7000`) instead of `mss*7`, which can change the OS match.
- TLS hashed each direction separately, so the server's FIN or RST did not reach the worker
  tracking the client's ClientHello flow.
- HTTP already kept both directions together (see above); only its fallbacks change.

`packet_hash::hash_source_ip(packet) -> usize` (TCP) and `packet_hash::hash_flow(packet,
workers)` (HTTP: `usize`, TLS: `Option<usize>`) are replaced by
`packet_hash::hash_connection(packet) -> Option<usize>` in the three crates: a hash, not a
worker index (take it modulo the number of workers); `None` when the packet has no TCP
connection.

### `huginn-net-http`: flow tracking

No API change; what gets reported changes in these cases:

- A connection is tracked only from the client's SYN. A capture that starts mid-connection, or
  sees only the server's side, reports nothing for that connection. Before, a SYN+ACK started a
  flow with client and server swapped, and its data was never reported.
- Each side buffers at most 32 KiB until its HTTP head is complete; past that, or when its first
  bytes are not HTTP (TLS, for example), the side is given up. Before, such data was kept and
  parsed again on every packet, so the cost grew with the square of the connection's packets.
- Retransmitted segments are ignored instead of being reassembled twice.
- A FIN closes the side that sent it: a client that half-closes after its request still gets
  its response reported. The flow is removed once both sides are done, or on a RST from either
  side. A request sent with the SYN (TCP Fast Open) and a request whose sequence numbers wrap
  around are parsed.

### `huginn-net-tls`: ClientHello reassembly

`process_ipv4_packet` / `process_ipv6_packet` take `&mut TtlCache<FlowKey, TlsFlow>` instead of
`TtlCache<FlowKey, TlsClientHelloReader>`. `TlsFlow` is opaque: create the cache and pass it.

```rust
// before
let mut flows: TtlCache<FlowKey, TlsClientHelloReader> = TtlCache::new(10_000);
// after
let mut flows: TtlCache<FlowKey, TlsFlow> = TtlCache::new(10_000);
```

What gets reported changes in these cases:

- Only the client's ClientHello is tracked, from the client's SYN, or from the first segment of
  the ClientHello when the SYN was not seen. Before, a ServerHello also started a flow, and every
  later byte the server sent was buffered until the flow expired (20 s).
- Segments are placed by sequence number: a ClientHello split across segments that arrive out
  of order, retransmitted or across a sequence-number wrap is read. A connection whose first
  bytes are not a ClientHello is given up at once, and at most one record (16,389 bytes) is
  buffered.
- A ClientHello is read once per connection: its flow stays, without data, until FIN or RST
  from either side or until it expires, so a retransmitted copy is not reported again. A
  connection that is given up is removed at once.

`TlsClientHelloReader` stays for callers that feed it in-order bytes; it now discards a buffer
that does not start with a handshake record instead of keeping it.

### Every run starts with empty flow state

Each `analyze_network` / `analyze_pcap` call starts with no tracked flows, in every crate and in
`HuginnNet`, sequential or parallel. Before, `HuginnNetHttp`, `HuginnNetTls` and `HuginnNet` kept
their flows from one call to the next (`HuginnNetTcp` already started clean). A connection
split across two calls is now seen as two halves: with rotated capture files, an HTTP request
whose SYN is in one file and its data in the next is not reported, and neither is a ClientHello
split across two files. Feed
such files through one call (one `analyze_network`, or one pcap) to keep the connection
together. `HuginnNet::analyze_tcp` keeps its state from one packet to the next, until the next
`analyze_*` run.

### `huginn-net`: `stats()`

`HuginnNet` gets `stats() -> HuginnNetStatsHandle`; its snapshot `HuginnNetStats` holds one
`AnalyzerStats` per enabled protocol (`tcp`, `http`, `tls`; `None` when disabled in
`AnalysisConfig`), with `metrics()` and `Display`. `FingerprintResult` implements `Default`.
New re-exports: `AnalyzerStats`, `Metric`, `ResultCount`, `metrics`.

### `huginn-net`: TLS through the TLS flow tracking

`HuginnNet` read a ClientHello only when it fit in one packet, and read a retransmitted one
again. It now uses `huginn-net-tls`'s flow tracking, so a ClientHello split across segments
(current browsers send one larger than a segment, with a post-quantum key share) is reassembled
and fingerprinted, once per connection. `max_connections` also bounds the TLS flows.

`ObservablePackage::extract` and `process::process_ipv4` / `process_ipv6` take a
`&mut TtlCache<huginn_net_tls::FlowKey, huginn_net_tls::TlsFlow>` after the HTTP processors.

### Example CLIs

- `cli-tls`: `-b/--batch-size` and `-t/--timeout-ms` are removed.
- All CLIs: `--stats-interval <SECS>` (default 10) logs the statistics while running;
  `--drain-delay` and (parallel CLIs) `--shutdown-timeout` set the `ShutdownConfig`.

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
| `huginn-net` | `db`, `tcp-syn`, `tcp-syn-ack`, `tcp-mtu`, `tcp-uptime`, `http-p0f-request`, `http-p0f-response`, `tls-stable-v1` |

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
