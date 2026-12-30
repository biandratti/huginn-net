<div align="center">
  <img src="https://raw.githubusercontent.com/biandratti/huginn-net/master/huginn-net.png" alt="Huginn Net Logo" width="150"/>
  
  # huginn-net-http

  [![docs](https://docs.rs/huginn-net-http/badge.svg)](https://docs.rs/huginn-net-http)
  [![crates.io](https://img.shields.io/crates/v/huginn-net-http.svg)](https://crates.io/crates/huginn-net-http)
  [![Downloads](https://img.shields.io/crates/d/huginn-net-http.svg)](https://crates.io/crates/huginn-net-http)
  [![License](https://img.shields.io/badge/license-MIT%2FApache--2.0-blue.svg)](https://github.com/biandratti/huginn-net#license)
  [![CI](https://github.com/biandratti/huginn-net/actions/workflows/ci.yml/badge.svg?branch=master)](#ci)
  [![Security](https://github.com/biandratti/huginn-net/actions/workflows/audit.yml/badge.svg?branch=master)](#security)
  [![Pure Rust](https://img.shields.io/badge/pure-Rust-brightgreen.svg)](https://deps.rs/repo/github/biandratti/huginn-net)
  [![MSRV](https://img.shields.io/crates/msrv/huginn-net-http.svg)](https://crates.io/crates/huginn-net-http)

  **HTTP fingerprinting and browser detection for Huginn Net.**
</div>

## Overview

This crate provides HTTP-based passive fingerprinting capabilities. It analyzes HTTP/1.x and HTTP/2 headers to identify browsers, web servers, and detect preferred languages.

### Why choose huginn-net-http?

- **No third-party tools** - No tshark, wireshark, or external tools required
- **Comprehensive analysis** - Browser, server, and language detection
- **Pure Rust implementation** - No system libraries required
- **High performance** - 705K pps for full analysis, 163M pps packet parsing, on one core of a laptop in power-saver mode (fewer features enabled means higher throughput; see [benches](../benches/README.md))
- **HTTP/1.x & HTTP/2** - Support for both major protocol versions
- **Type-safe architecture** - Prevents entire classes of bugs at compile time
- **Typed observable data access** - Access to typed HTTP headers, header ordering, language preferences, and other observable signals for custom fingerprinting and analysis
- **Anomalies kept** - HTTP/1 header lines that are not valid headers (`Host : a`, a line without a colon) are left out of the signature but reported in `malformed`, as sent and with their place among the headers
- **Host in HTTP/1 and HTTP/2** - `ObservableHttpRequest` has the `Host` header in `headers` (HTTP/1) and the `:authority` value in `authority` (HTTP/2)
- **Extensible fingerprinting** - Build custom fingerprints using typed observable data (`ObservableHttpRequest`, `ObservableHttpResponse`) without being limited to predefined p0f signatures

## Features

- **Browser Detection** - Identify browsers from HTTP request headers
- **Web Server Detection** - Identify servers from HTTP response headers
- **Language Detection** - Extract preferred languages from Accept-Language headers
- **UA vs observed OS** - HTTP only compares if you plug an `ObservedOsSource` (`with_observed_os`). It does not see TCP. The [umbrella](../huginn-net/README.md) (`db` + `tcp-syn`) feeds this connection's SYN into `HttpRequestOutput.ua_os`.
- **HTTP/1.x & HTTP/2** - Support for both major HTTP versions
- **Quality Scoring** - Confidence metrics for all matches
- **Parallel Processing** - Multi-threaded worker pool for live network capture (high-throughput scenarios)
- **Sequential Mode** - Single-threaded processing (for capture files and low-resource environments)
- **Akamai HTTP/2 Fingerprinting** - Extract Akamai fingerprints from HTTP/2 ClientHello frames (see [Akamai Fingerprinting](#akamai-http2-fingerprinting) section)

### What is read of each connection

- **Only TCP.** HTTP/3 runs over QUIC (UDP): its packets are counted as `ignored`.
- **The first request and the first response.** Later ones on the same connection (keep-alive, HTTP/2 streams) are not reported.
- **Only if the capture sees the client's SYN.** It tells the client from the server and where the data starts, so connections already open when the capture starts are not read.

To read **every request**, for example behind a proxy, where one connection carries several users:

```rust
let analyzer = HuginnNetHttp::new(1000)?.with_all_requests();
```

| With every request | HTTP/1 | HTTP/2 |
|--------------------|--------|--------|
| Connection already open when the capture starts, or idle for more than 60 s | read from its next request | not read |
| Packet missing in the capture | an error, and read again from a later request | an error, and not read again |

Bodies are skipped, not stored. Of the responses, only the first is read.

This applies to `HuginnNetHttp` and to HTTP in `huginn-net` (`with_all_http_requests`).

### Only the parser

If you reassemble the data yourself, pass each message from its start:

```rust
use huginn_net_http::{HttpProcessors, HuginnNetHttpError, Parsed};

match HttpProcessors::new().parse_request(&data) {
    Ok(Parsed::Complete(request)) => println!("{:?}", request.user_agent),
    Ok(Parsed::Incomplete) => println!("read more and call again"),
    Err(HuginnNetHttpError::NotHttp) => println!("not HTTP"),
    Err(e) => println!("broken: {e}"),
}
```

### What works on HTTPS

| Traffic | TCP (p0f) | HTTP (p0f) | Akamai HTTP/2 | TLS (JA4) |
|---------|-----------|------------|---------------|-----------|
| Plain HTTP | yes | yes | standalone extractor, on the client bytes | - |
| HTTPS | yes | no | standalone extractor, inside a proxy that terminates TLS | yes |

p0f HTTP signatures are for plain HTTP/1: p0f is older than HTTP/2 and never read encrypted
traffic. HTTP/2 requests are parsed and get a signature, but they come back `NotMatched`: the
bundled database has no HTTP/2 signatures, its `*` version signatures are only tried against
HTTP/1.0 and HTTP/1.1, and header names are compared with their case (HTTP/2 names are
lowercase). For HTTPS clients use JA4, plus Akamai where the decrypted HTTP/2 bytes are
available. TCP signatures work either way, they only look at the SYN.

### Akamai HTTP/2 Fingerprinting

This crate includes an **Akamai HTTP/2 fingerprint parser** that extracts fingerprints from HTTP/2 connection frames (SETTINGS, WINDOW_UPDATE, PRIORITY, HEADERS) following the [Blackhat EU 2017 specification](https://www.blackhat.com/docs/eu-17/materials/eu-17-Shuster-Passive-Fingerprinting-Of-HTTP2-Clients-wp.pdf).

**Important Design Consideration:**

Unlike p0f HTTP fingerprinting (which normalizes header order), **Akamai fingerprinting requires preserving the original header order** from the HTTP/2 frames. This is because:

1. The pseudo-header order (`:method`, `:path`, `:authority`, `:scheme`) is a critical component of the Akamai fingerprint
2. The order of SETTINGS parameters matters for fingerprint accuracy
3. This original ordering is essential when using Akamai fingerprints in **TLS termination scenarios** where headers must be reconstructed exactly as they appeared in the original connection

**Why it's not integrated into the main processing pipeline:**

Due to this requirement for preserving original header order, the Akamai fingerprint extractor is provided as a **standalone utility** (`Http2FingerprintExtractor`) rather than being integrated into the main HTTP processing pipeline. The main pipeline normalizes and processes headers for p0f-style fingerprinting, which would corrupt the original ordering needed for Akamai fingerprints.

**Usage:**

```rust
use huginn_net_http::Parsed;
use huginn_net_http::http2_fingerprint_extractor::Http2FingerprintExtractor;

let mut extractor = Http2FingerprintExtractor::new();

// Add the client bytes as they arrive, from the start of the connection (the preface is
// skipped). The fingerprint is ready once the first request HEADERS has arrived, however
// the bytes were split.
if let Parsed::Complete(akamai_http) = extractor.add_bytes(&http2_data)? {
    println!("Akamai fingerprint: {akamai_http}");
}
```

The answers are the ones of [the parsers](#only-the-parser): `Parsed::Incomplete` until the first request has arrived, because without it there is no pseudo-header order. `Http2FingerprintExtractor::with_max_captured_bytes(n)` sets how many bytes of a connection are read while waiting (default 64 KiB); then it is `Err(NoRequestHeaders)`.

This design allows you to extract Akamai fingerprints **before TLS termination** or in scenarios where you need to preserve the exact original frame structure, while still using the main pipeline for standard HTTP/1.x and HTTP/2 analysis with p0f-style fingerprinting.

## Quick Start

> **Note:** Live capture needs root or `CAP_NET_RAW` on Linux, root on macOS, and [Npcap](https://npcap.com) on Windows.

### Installation

Add this to your `Cargo.toml`:

```toml
[dependencies]
# Pick the analyses you want via `features` (see "Cargo Features" below).
# `full` is the convenience alias for "everything this version offers".
huginn-net-http = { version = "2.2.2", features = ["full"] }
# Optional: only needed if you want browser/server fingerprint matching.
# Skip it for an observation-only build (raw HTTP signatures, Akamai
# HTTP/2 fingerprints, etc.). With `features = ["http"]` you only pull in
# the HTTP half of the p0f database (no TCP parser, no TCP signatures
# embedded).
huginn-net-db = { version = "2.2.2", features = ["http"] }
```

### Cargo Features

All features are **opt-in** (default = `[]`). Pick the analyses you actually
consume, or use `full` to opt into everything this version offers:

| Feature        | Default | Description |
|----------------|---------|-------------|
| `full`         | No      | Convenience alias for "everything this version offers" (currently `p0f-request` + `p0f-response` + `akamai`). Stable across version upgrades. |
| `p0f-request`  | No      | p0f-style fingerprinting of HTTP request side (client → server): header order, `Accept-Language`, User-Agent, browser matching. Gates `HttpRequestOutput`. |
| `p0f-response` | No      | p0f-style fingerprinting of HTTP response side (server → client): header order, web-server matching. Gates `HttpResponseOutput`. |
| `akamai`       | No      | Akamai HTTP/2 client fingerprinting from SETTINGS/WINDOW_UPDATE/PRIORITY frames. Standalone API surface (`Http2FingerprintExtractor`, `AkamaiFingerprint`, `extract_akamai_fingerprint*`); not invoked by the p0f path. |
| `json`          | No      | Derives `serde::Serialize` on all output types (`HttpAnalysisResult`, `HttpRequestOutput`, `HttpResponseOutput`). Opt in explicitly: `features = ["full", "json"]`. |

Common opt-in patterns:

```toml
# Everything this version offers (forward-compatible with future axes).
huginn-net-http = { version = "2.2.2", features = ["full"] }

# Client-side only (request fingerprinting), no akamai, no response parsing.
huginn-net-http = { version = "2.2.2", features = ["p0f-request"] }

# Akamai HTTP/2 fingerprinting only, no p0f path compiled in at all.
huginn-net-http = { version = "2.2.2", features = ["akamai"] }

# Both p0f sides, no akamai.
huginn-net-http = { version = "2.2.2", features = ["p0f-request", "p0f-response"] }
```

When neither p0f side is enabled, `process_tcp_packet` short-circuits
before touching the flow cache or reassembling payloads, so the per-packet
pipeline cost drops to zero. The `akamai` feature is orthogonal to that
pipeline: it only exposes the standalone `Http2FingerprintExtractor` /
`extract_akamai_fingerprint*` API for callers that parse HTTP/2 frames
themselves, and is never invoked from `process_tcp_packet` regardless of
the other features. The always-on raw parsers (`parse_http1_request`,
`parse_http2_request`, `Http1Processor`, `Http2Processor`) and the
`HttpMatcher` trait surface stay compiled in every feature combination
so external consumers can keep using them.

Database support is opt-in at the dependency level by adding
`huginn-net-db` and calling
[`HuginnNetHttp::with_matcher`](https://docs.rs/huginn-net-http/latest/huginn_net_http/struct.HuginnNetHttp.html#method.with_matcher).
To compare the User-Agent OS against a network-observed OS, plug an
[`ObservedOsSource`](https://docs.rs/huginn-net-http/latest/huginn_net_http/trait.ObservedOsSource.html)
via `with_observed_os`. HTTP does not read SYN itself. Use
[`huginn-net`](../huginn-net/README.md) with `db` + `tcp-syn` if you want
that wiring done for you. Without a source, `ua_os` is `NotChecked`.

### Basic Usage, with database (browser/server fingerprinting)

```rust
use huginn_net_db::{HttpDatabase, SharedHttpSignatureMatcher};
use huginn_net_http::{
    FilterConfig, HttpAnalysisResult, HuginnNetHttp, PortFilter, SharedHttpMatcher, SubnetFilter,
};
use std::sync::{mpsc, Arc};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Load only the HTTP half of the p0f database and build a shared matcher
    let http_db = Arc::new(HttpDatabase::load_default()?);
    let matcher: SharedHttpMatcher = Arc::new(SharedHttpSignatureMatcher::new(http_db));

    // Create analyzer with matching enabled
    let mut analyzer = HuginnNetHttp::new(1000)?.with_matcher(matcher);

    // Optional: Configure filters (can be combined)
    let subnet_filter = SubnetFilter::new().allow("192.168.1.0/24")?;
    let filter = FilterConfig::new()
        .with_port_filter(PortFilter::new().destination(80).both_directions())
        .with_subnet_filter(subnet_filter);
    analyzer = analyzer.with_filter(filter);

    let (sender, receiver) = mpsc::channel::<HttpAnalysisResult>();

    // Live capture (sequential here; see "Parallel mode" below)
    std::thread::spawn(move || {
        if let Err(e) = analyzer.analyze_network("eth0", sender, None) {
            eprintln!("Analysis error: {e}");
        }
    });

    // Or a pcap or pcapng file (sequential or parallel)
    // std::thread::spawn(move || {
    //     if let Err(e) = analyzer.analyze_file("capture.pcap", sender, None) {
    //         eprintln!("Analysis error: {e}");
    //     }
    // });

    for result in receiver {
        for http_request in result.http_requests { println!("{http_request}"); }
        if let Some(http_response) = result.http_response { println!("{http_response}"); }
    }

    Ok(())
}
```

### Basic Usage, observation only (no database)

If you don't need browser/server matching (e.g. you only consume the raw
HTTP signature, Akamai HTTP/2 fingerprint, etc.) you can skip
`huginn-net-db` entirely. Match-quality fields will report `Disabled`,
but the observable signatures are still produced.

```rust
use huginn_net_http::{HttpAnalysisResult, HuginnNetHttp, HuginnNetHttpError};
use std::sync::mpsc;

fn main() -> Result<(), HuginnNetHttpError> {
    // No matcher → observation-only mode
    let mut analyzer = HuginnNetHttp::new(1000)?;

    let (sender, receiver) = mpsc::channel::<HttpAnalysisResult>();

    std::thread::spawn(move || {
        if let Err(e) = analyzer.analyze_network("eth0", sender, None) {
            eprintln!("Analysis error: {e}");
        }
    });

    for result in receiver {
        for http_request in result.http_requests { println!("{http_request}"); }
        if let Some(http_response) = result.http_response { println!("{http_response}"); }
    }

    Ok(())
}
```

For a complete working example with signal handling, error management, and CLI options, see [`examples/cli-http.rs`](../examples/cli-http.rs).

### Capture formats

`analyze_file` reads pcap and pcapng files, the format of Wireshark. The file says what comes before each IP packet: Ethernet, with or without VLAN tags, nothing (WireGuard, `tun`), BSD/macOS loopback, or `tcpdump -i any` (Linux cooked, v1 and v2). `analyze_file` returns an error for any other, such as Wi-Fi in monitor mode. `analyze_network` reads any interface on Linux; Ethernet, Wi-Fi, loopback and tunnels on macOS; Ethernet and Wi-Fi on other systems.

### Filtering

The library supports packet filtering to reduce processing overhead and focus on specific traffic. Filters can be combined using AND logic (all conditions must match):

**Filter Types:**
- **Port Filter**: Filter by TCP source/destination ports (supports single ports, lists, and ranges)
- **IP Filter**: Filter by specific IPv4/IPv6 addresses (supports source-only, destination-only, or both)
- **Subnet Filter**: Filter by CIDR subnets (supports IPv4 and IPv6)

All filters support both Allow (allowlist) and Deny (denylist) modes. See the [filter documentation](https://docs.rs/huginn-net-http/latest/huginn_net_http/filter/index.html) for complete details.

### Parallel mode

```rust
use huginn_net_http::{HuginnNetHttp, ParallelConfig};

let config = ParallelConfig::new(4)?.with_queue_size(1000)?; // InvalidConfig if either is 0
let analyzer = HuginnNetHttp::new(1000)?.with_parallel(config);
```

Each `analyze_network` / `analyze_file` call starts the worker threads and stops them before
returning. Both directions of a connection always go to the same worker, which keeps that flow's
reassembly state, so a request and its response are paired; `max_connections` applies per
worker. When a worker's queue (default 1000 packets) is full, the packet is dropped and counted
rather than slowing capture down.

**When it helps:** with balanced traffic, many connections spread across the workers. In
production, parallel mode was validated on such traffic and is the recommended mode for live
capture. In the benchmarks, 8 workers processed ~1.4× the packets of sequential mode with 5,000
connections, and nothing more with the single connection of the benchmark pcap
([benches](../benches/README.md#parallel-mode)).

### Statistics

```rust
let stats = analyzer.stats(); // clone it and read it from any thread
// ... analyze_network / analyze_file runs ...
println!("{}", stats.snapshot());
// http: packets=16 ignored=0 processed=16 filtered=0 errors=0 evicted=0 results[request=1 response=1]
```

The snapshot counts packets (`ignored`: not TCP, `processed`, `filtered`, `errors`) and the results
sent, per kind. A request or response that is broken, or whose headers take more than 32 KB, counts in
`errors`. In parallel mode it also has the pool: `dispatched`, `dropped` (queue full) and
`discarded` (left in the queue at shutdown). To export them to Prometheus or OpenTelemetry, use
`snapshot().metrics()`; `metrics::CATALOG` lists every metric.

`evicted`: connections dropped for lack of room. If it grows, raise `max_connections`.

### Stopping

```rust
use huginn_net_http::{HuginnNetHttp, ParallelConfig, ShutdownConfig};
use std::time::Duration;

let analyzer = HuginnNetHttp::new(1000)?
    .with_parallel(ParallelConfig::new(4)?)
    .with_shutdown(ShutdownConfig {
        drain_delay: Duration::from_secs(2),
        shutdown_timeout: Duration::from_secs(5),
    });
```

- `drain_delay` (default 0): keeps capturing after the cancel signal, so open connections can
  finish.
- `shutdown_timeout` (default 5 s, parallel mode): time for the workers to process the packets
  still queued. The rest count as `discarded`.

### Example Output

```text
[HTTP Request] 1.2.3.4:1524 → 4.3.2.1:80
  Browser: Firefox:10.x or newer
  Lang:    English
  Params:  none
  UA/OS:   not checked (no source)
  Sig:     1:Host,User-Agent,Accept=[,*/*;q=],?Accept-Language=[;q=],Accept-Encoding=[gzip, deflate],?DNT=[1],Connection=[keep-alive],?Referer:Accept-Charset,Keep-Alive:Firefox/

[HTTP Response] 192.168.1.22:58494 → 91.189.91.21:80
  Server:  nginx/1.14.0 (Ubuntu)
  Params:  anonymous
  Sig:     server=[nginx/1.14.0 (Ubuntu)],date=[Tue, 17 Dec 2024 13:54:16 GMT],x-cache-status=[from content-cache-1ss/0],connection=[close]:Server,Date,X-Cache-Status,Connection:
```

## Huginn Net Ecosystem

This crate is part of the Huginn Net ecosystem. For multi-protocol analysis, see **[huginn-net](../huginn-net/README.md)**. For protocol-specific analysis:
- **[huginn-net-tcp](../huginn-net-tcp/README.md)** - OS fingerprinting, MTU detection, uptime estimation
- **[huginn-net-tls](../huginn-net-tls/README.md)** - JA4 fingerprinting, TLS version detection

## Documentation

For complete documentation, examples, and integration guides, see the main [huginn-net README](https://github.com/biandratti/huginn-net#readme).

## License

Dual-licensed under [MIT](https://github.com/biandratti/huginn-net/blob/master/LICENSE-MIT) or [Apache 2.0](https://github.com/biandratti/huginn-net/blob/master/LICENSE-APACHE).
