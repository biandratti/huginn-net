# Migration Guide

---

## Unreleased

**Crates:** [`huginn-net-tcp`](huginn-net-tcp), [`huginn-net-http`](huginn-net-http),
[`huginn-net-tls`](huginn-net-tls), [`huginn-net`](huginn-net).

### Shutdown: queued packets are processed

Before, parallel workers stopped as soon as shutdown was requested and dropped the packets
still in their queues. `analyze_pcap` dispatches the whole file and then shuts down, so in
parallel mode most of a pcap could go unreported. Now:

- `analyze_network` / `analyze_pcap` in parallel mode return only after the workers have
  processed their queues (or `shutdown_timeout` expired), so `stats()` is final when they
  return.
- `WorkerPool::shutdown` still returns at once, but the workers now finish their queue before
  stopping. `WorkerPool::shutdown_and_wait(timeout)` is new and waits for them.
- Live capture uses a 100 ms read timeout, so the cancel signal is noticed even when no traffic
  arrives. Before, capture stopped only on the next packet.
- New `with_shutdown(ShutdownConfig { drain_delay, shutdown_timeout })` on every analyzer.
  Defaults: `drain_delay` 0 (stop capturing at once, as before), `shutdown_timeout` 5 s.

To keep the old behavior of dropping queued packets, use a zero `shutdown_timeout`:

```rust
use huginn_net_tcp::{HuginnNetTcp, ShutdownConfig};
use std::time::Duration;

let analyzer = HuginnNetTcp::new(1000)
    .with_parallel(4, 100, 32, 10)
    .with_shutdown(ShutdownConfig { shutdown_timeout: Duration::ZERO, ..Default::default() });
```

### Pool statistics: same counters in every crate

`PoolStats` and `WorkerStats` now mean the same thing in TCP, HTTP and TLS. Every packet passed
to `dispatch` is counted once, on the worker its flow hash selects:

- `dispatched`: queued to the worker.
- `dropped`: not queued, because the worker's queue was full or the pool was stopping.
- `discarded` (new): still queued when the shutdown timeout expired, never processed.

Each `total_*` in `PoolStats` is the sum of that counter over `workers`, and once the pool has
stopped, `dispatched` is the packets processed plus `discarded`. Changes from before:

| Crate | Before | Now |
|---|---|---|
| HTTP, TLS | `total_dispatched` also counted packets then dropped because the queue was full | only packets queued |
| HTTP | `WorkerStats::dropped` also counted packets the worker failed to process | only packets not queued; processing errors are logged at debug level, as in TCP and TLS |
| TCP, TLS | packets passed to `dispatch` while the pool was stopping were not counted | counted as `dropped` |
| HTTP | packets dropped while stopping counted only in `total_dropped` | also counted on their worker |
| TLS | packets with no TCP flow (too short, not IP) were dropped at dispatch | queued on worker 0, which finds nothing in them; new `WorkerPool::worker_index_for_packet`, as in TCP and HTTP |

New fields: `WorkerStats::dispatched`, `WorkerStats::discarded`, `PoolStats::total_discarded`.
Code that builds these structs with a struct literal must add them:

```rust
// before
WorkerStats { id: 0, queue_size: 0, dropped: 0 }
// after
WorkerStats { id: 0, queue_size: 0, dispatched: 0, dropped: 0, discarded: 0 }
```

### `huginn-net-http`: request and response on the same worker

The parallel flow hash now puts both directions of a connection on the same worker. Before,
a request and its response could land on different workers and the response was not reported
(about 3 in 4 connections with 4 workers). No API change.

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
