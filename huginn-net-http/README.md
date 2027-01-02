<div align="center">
  <img src="https://raw.githubusercontent.com/biandratti/huginn-net/master/huginn-net.png" alt="Huginn Net Logo" width="150"/>
  
  # huginn-net-http

  [![docs](https://docs.rs/huginn-net-http/badge.svg)](https://docs.rs/huginn-net-http)
  [![crates.io](https://img.shields.io/crates/v/huginn-net-http.svg)](https://crates.io/crates/huginn-net-http)
  [![Downloads](https://img.shields.io/crates/d/huginn-net-http.svg)](https://crates.io/crates/huginn-net-http)
  [![License](https://img.shields.io/badge/license-MIT%2FApache--2.0-blue.svg)](https://github.com/biandratti/huginn-net#license)
  [![CI](https://github.com/biandratti/huginn-net/actions/workflows/ci.yml/badge.svg?branch=master)](https://github.com/biandratti/huginn-net/actions/workflows/ci.yml)
  [![Security](https://github.com/biandratti/huginn-net/actions/workflows/audit.yml/badge.svg?branch=master)](https://github.com/biandratti/huginn-net/actions/workflows/audit.yml)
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
- **High performance** - HTTP/1 at 406K packets/s on 4 workers with more than 99% of the fingerprints, in live capture on a Linux laptop ([benches](https://github.com/biandratti/huginn-net/blob/master/benches/README.md))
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
- **UA vs observed OS** - HTTP only compares if you plug an `ObservedOsSource` (`with_observed_os`). It does not see TCP. The [umbrella](https://github.com/biandratti/huginn-net/blob/master/huginn-net/README.md) (`db` + `tcp-syn`) feeds this connection's SYN into `HttpRequestOutput.ua_os`.
- **HTTP/1.x & HTTP/2** - Support for both major HTTP versions
- **Quality Scoring** - Confidence metrics for all matches
- **Parallel Processing** - Several threads for live network capture (high-throughput scenarios)
- **Sequential Mode** - Single-threaded processing (for capture files and low-resource environments)
- **Akamai HTTP/2 Fingerprinting** - Extract Akamai fingerprints from the HTTP/2 frames of a client (see [Akamai Fingerprinting](#akamai-http2-fingerprinting) section)

### What is read of each connection

- **Only TCP.** HTTP/3 runs over QUIC (UDP): its packets are counted as `ignored`.
- **The first request and the first response.** Later ones on the same connection (keep-alive, HTTP/2 streams) are not reported.
- **Only if the capture sees the client's SYN.** It tells the client from the server and where the data starts, so connections already open when the capture starts are not read.

To read **every request**, for example behind a proxy, where one connection carries several users:

```rust
let analyzer = HuginnNetHttp::new(1000)?.with_all_requests();
```

Bodies are skipped, not stored. Of the responses, only the first is read.

If the capture misses a packet or the start of a connection, or the connection is idle for more
than 60 s, HTTP/1 is read again from a later request. HTTP/2 is not: its headers depend on the
ones before. A packet counts as missing when more than 32 KB arrive after its place, also if it
comes later.

This applies to `HuginnNetHttp` and to HTTP in `huginn-net` (`with_all_http_requests`).

### What works on HTTPS

| Traffic | TCP (p0f) | HTTP (p0f) | Akamai HTTP/2 | TLS (JA4) |
|---------|-----------|------------|---------------|-----------|
| Plain HTTP | yes | yes | yes, with HTTP/2 | - |
| HTTPS | yes | with a [key log](#https-with-a-key-log) | with a key log, or `AkamaiReader` inside a proxy that terminates TLS | yes |

p0f HTTP signatures are for plain HTTP/1: p0f is older than HTTP/2 and never read encrypted
traffic. HTTP/2 requests are parsed and get a signature, but they come back `NotMatched`: the
bundled database has no HTTP/2 signatures, its `*` version signatures are only tried against
HTTP/1.0 and HTTP/1.1, and header names are compared with their case (HTTP/2 names are
lowercase). For HTTPS clients use JA4, plus Akamai where the decrypted HTTP/2 bytes are
available. TCP signatures work either way, they only look at the SYN.

### Akamai HTTP/2 Fingerprinting

The [Akamai fingerprint](https://www.blackhat.com/docs/eu-17/materials/eu-17-Shuster-Passive-Fingerprinting-Of-HTTP2-Clients-wp.pdf) (Black Hat EU 2017) is of an HTTP/2 client: its SETTINGS, WINDOW_UPDATE and PRIORITY frames, and the order of the pseudo-headers of its first request. It needs the feature `akamai`.

**In a request.** The first HTTP/2 request of a connection has it, next to the p0f fingerprint. In the results of the analyzer it is in `sig`; `HttpProcessors::parse_request` returns that same type:

```rust
if let Some(akamai) = &request.sig.akamai {
    println!("Akamai fingerprint: {akamai}");
}
```

The analyzer reads HTTP/2 without TLS, or with a [key log](#https-with-a-key-log). In a proxy, use the bytes that it has already decrypted:

**On its own**, from the bytes of the client as they arrive:

```rust
use huginn_net_http::Parsed;
use huginn_net_http::akamai_reader::AkamaiReader;

let mut reader = AkamaiReader::new();

// Add the client bytes as they arrive, from the start of the connection (the preface is
// skipped). The fingerprint is ready once the first request HEADERS has arrived, however
// the bytes were split.
if let Parsed::Complete(parsed) = reader.add_bytes(&http2_data)? {
    println!("Akamai fingerprint: {}", parsed.akamai);
}
```

It is `Parsed::Incomplete` until the first request has arrived, because without it there is no pseudo-header order. `AkamaiReader::with_max_captured_bytes(n)` sets how many bytes of a connection are read while waiting (default 64 KiB).

Both give the same fingerprint. For broken frames, see [TECHNICAL.md](https://github.com/biandratti/huginn-net/blob/master/TECHNICAL.md#akamai-http2).

### HTTPS with a key log

Browsers, curl and others write the secrets of their TLS connections to the file that the variable
`SSLKEYLOGFILE` names. With that file, the analyzer reads the requests of those connections, in TLS 1.2 and 1.3.
It needs the feature `keylog`, which is not in `full`. It is **experimental**: its API can change in a minor release.

```rust
use huginn_net_http::{HuginnNetHttp, KeyLog};
use std::sync::mpsc;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let keylog = KeyLog::from_file("firefox.keys")?;
    let mut analyzer = HuginnNetHttp::new(1000)?.with_keylog(keylog);

    let (sender, receiver) = mpsc::channel();
    analyzer.analyze_file("firefox.pcap", sender, None)?;
    for request in receiver.into_iter().flat_map(|result| result.http_requests) {
        println!("{} {:?}", request.transport, request.sig.akamai);
    }
    Ok(())
}
```

> **Only for test data.** Who has this file can read those connections, and
> [RFC 9850](https://www.rfc-editor.org/rfc/rfc9850#section-1.1) forbids its use in production. The results then
> have what HTTPS hides, such as cookies and URLs: take care of where you write them.

- `KeyLog::from_file` reads the file once, for a capture file. For live capture, `KeyLog::follow` also reads what is added later, and the file may not exist yet:

  ```rust
  let keylog = KeyLog::follow("/tmp/firefox.keys")?;
  HuginnNetHttp::new(1000)?.with_keylog(keylog).analyze_network("eth0", sender, None)?;
  ```

- A client can write its secrets a bit after its packets. Meanwhile up to 32 KB of the connection are held, and they are read with a later packet of the client, such as the one that acknowledges the response.
- Give the client an absolute path in `SSLKEYLOGFILE`: Chrome 159 wrote nothing with a relative one.
- The capture needs the SYN of the connection. Responses are not read.
- Only AES-GCM and ChaCha20-Poly1305, which are the ciphers of today's browsers.
- A connection without secrets gives nothing, and no error. The [metric](#metrics) `undecrypted` counts them. What happens with broken data is in [TECHNICAL.md](https://github.com/biandratti/huginn-net/blob/master/TECHNICAL.md#https-with-a-key-log).

## Quick Start

> **Note:** Live capture needs root or `CAP_NET_RAW` on Linux, root on macOS, and [Npcap](https://npcap.com) on Windows.

### Installation

Add this to your `Cargo.toml`:

```toml
[dependencies]
# Pick the analyses you want via `features` (see "Cargo Features" below).
# `full` is every fingerprint.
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
consume, or use `full` for every fingerprint:

| Feature        | Default | Description |
|----------------|---------|-------------|
| `full`         | No      | Every fingerprint: `p0f-request`, `p0f-response` and `akamai`. New fingerprints are added to it. `json` and `keylog` are not in it: add them by name. |
| `p0f-request`  | No      | p0f-style fingerprinting of HTTP request side (client → server): header order, `Accept-Language`, User-Agent, browser matching. Gates `p0f` in `ObservableHttpRequest`, and `browser_matched`, `params` and `ua_os` in `HttpRequestOutput`. |
| `p0f-response` | No      | p0f-style fingerprinting of HTTP response side (server → client): header order, web-server matching. Gates `HttpResponseOutput`. |
| `akamai`       | No      | Akamai HTTP/2 client fingerprinting from SETTINGS/WINDOW_UPDATE/PRIORITY frames. It is in `ObservableHttpRequest::akamai`, without `ObservableHttpRequest::p0f` if `p0f-request` is off. Also on its own, from the bytes of the client: `AkamaiReader` and `extract_akamai_fingerprint*`. |
| `keylog`       | No      | **Experimental**: its API can change in a minor release. Reads the requests of TLS connections with the secrets of a [key log](#https-with-a-key-log). Turns `akamai` on. Only for test data, so it is not in `full`: `features = ["full", "keylog"]`. |
| `json`          | No      | Derives `serde::Serialize` on all output types (`HttpAnalysisResult`, `HttpRequestOutput`, `HttpResponseOutput`). Opt in explicitly: `features = ["full", "json"]`. |

Common opt-in patterns:

```toml
# Every fingerprint, and the ones that later versions add.
huginn-net-http = { version = "2.2.2", features = ["full"] }

# Client-side only (request fingerprinting), no akamai, no response parsing.
huginn-net-http = { version = "2.2.2", features = ["p0f-request"] }

# Akamai HTTP/2 fingerprinting only, no p0f path compiled in at all.
huginn-net-http = { version = "2.2.2", features = ["akamai"] }

# Both p0f sides, no akamai.
huginn-net-http = { version = "2.2.2", features = ["p0f-request", "p0f-response"] }
```

Without any of these features, `process_tcp_packet` short-circuits
before touching the flow cache or reassembling payloads, so the per-packet
pipeline cost drops to zero. The requests are read with `p0f-request` or
`akamai`: each one adds its fingerprint, and what was read is the same with
both. The always-on raw parsers (`parse_http1_request`,
`parse_http2_request`, `Http1Processor`, `Http2Processor`) and the
`HttpMatcher` trait surface stay compiled in every feature combination
so external consumers can keep using them.

Database support is opt-in at the dependency level by adding
`huginn-net-db` and calling
[`HuginnNetHttp::with_matcher`](https://docs.rs/huginn-net-http/latest/huginn_net_http/struct.HuginnNetHttp.html#method.with_matcher).
To compare the User-Agent OS against a network-observed OS, plug an
[`ObservedOsSource`](https://docs.rs/huginn-net-http/latest/huginn_net_http/trait.ObservedOsSource.html)
via `with_observed_os`. HTTP does not read SYN itself. Use
[`huginn-net`](https://github.com/biandratti/huginn-net/blob/master/huginn-net/README.md) with `db` + `tcp-syn` if you want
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

For a complete working example with signal handling, error management, and CLI options, see [`examples/cli-http.rs`](https://github.com/biandratti/huginn-net/blob/master/examples/cli-http.rs).

### Errors

A packet or message that cannot be read does not stop the analyzer: it counts in `errors` of the
[metrics](#metrics), and the next one is read. `analyze_network` and `analyze_file` return an
error if the capture itself fails, such as an unknown interface or a truncated file. Each case is in
[TECHNICAL.md](https://github.com/biandratti/huginn-net/blob/master/TECHNICAL.md).

### Only the parser

If you reassemble the data yourself, pass each message from its start:

```rust
use huginn_net_http::{HttpProcessors, Parsed};

if let Parsed::Complete(request) = HttpProcessors::new().parse_request(&data)? {
    println!("{:?}", request.user_agent);
}
```

`Parsed::Incomplete` means that more bytes are needed.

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
use huginn_net_http::HuginnNetHttp;

let analyzer = HuginnNetHttp::new(1000)?.with_parallel(4)?; // 4 workers
```

Each `analyze_network` / `analyze_file` call starts the worker threads and stops them before
returning. Both directions of a connection always go to the same worker, which keeps that flow's
reassembly state, so a request and its response are paired; `max_connections` applies per worker.

> **In production, use Linux for live capture.** It is the only system where the workers read in parallel, and
> where the packets that the system drops are counted.

**Live capture on Linux:** each worker reads its own packets from the interface, and the kernel
(`PACKET_FANOUT`) gives it all those of its connections. With IPv6, use Linux 6.6 or later: before, the two
directions of a connection can go to different workers.

**Files, and live capture on other systems:** one thread reads the packets and queues them to the
workers. If a worker is late, the reader waits for it: no packet is lost between them.

**When it helps:** in live capture on Linux with many connections: for HTTP/1, 8 workers process almost 3 times
more packets per second than sequential mode. On macOS and Windows, and with files, it makes almost no
difference, because one thread reads for all
([benches](https://github.com/biandratti/huginn-net/blob/master/benches/README-HTTP.md)).

### Metrics

```rust
let stats = analyzer.stats(); // clone it and read it from any thread
// ... analyze_network / analyze_file runs ...
println!("{}", stats.snapshot());
// http: packets=16 ignored=0 processed=16 filtered=0 errors=0 dropped=0 evicted=0 incomplete=0 results[request=1 response=1]
```

The snapshot counts packets (`ignored`: not TCP, `processed`, `filtered`, `errors`) and the results
sent, per kind. In parallel mode, `workers` has the same for each worker. To export them to Prometheus or
OpenTelemetry, use `snapshot().metrics()`; `metrics::CATALOG` lists every metric.

- `dropped`: see [Lost packets](#lost-packets).
- `evicted`: connections dropped for lack of room. If it grows, raise `max_connections`.
- `incomplete`: requests and responses that started to arrive, but whose connection ended before they
  were complete, or the capture did.
- `undecrypted`: TLS connections whose secrets are not in the [key log](#https-with-a-key-log). Only with the
  feature `keylog`.

### Lost packets

**Live capture can lose packets if the traffic is very high.** They wait in a buffer of the system until they
are read. If they come faster than that, for long or in a short burst, the buffer fills and the system drops
the new ones. Every passive tool has this limit: it cannot ask the sender to wait. A connection with a lost
packet can be left without its fingerprint.

- On Linux, `stats().snapshot().dropped` counts them. Watch it.
- On macOS and Windows they are not counted: `dropped` is `None`, which does not mean 0.
- When the capture stops, what is still in the buffer is not read, and not counted.
- In parallel mode on Linux, the first 10 ms are not read, while the workers open the interface.
- What the network card loses is not counted here: see `ip -s link`.

If `dropped` grows:

1. Use [parallel mode](#parallel-mode), and more workers while there are free CPU cores.
2. Look at `dropped` of each one in `workers`. If only one loses packets, it has a very large connection: a
   connection is never split, so more workers do not help.
3. Do less work for each packet: enable only the features that you need, and use a [filter](#filtering).
4. If it only grows in bursts, make the buffer larger before starting, for example
   `sudo sysctl -w net.core.rmem_default=8388608`. It changes the default of every program.

With a file nothing is lost: `dropped` is always 0.

### Stopping

```rust
use huginn_net_http::HuginnNetHttp;
use std::time::Duration;

let analyzer = HuginnNetHttp::new(1000)?.with_drain_delay(Duration::from_secs(2));
```

After the cancel signal, the capture goes on for this time (default 0), so open connections can finish.
What was read is always processed before `analyze_*` returns.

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

This crate is part of the Huginn Net ecosystem. For multi-protocol analysis, see **[huginn-net](https://github.com/biandratti/huginn-net/blob/master/huginn-net/README.md)**. For protocol-specific analysis:
- **[huginn-net-tcp](https://github.com/biandratti/huginn-net/blob/master/huginn-net-tcp/README.md)** - OS fingerprinting, MTU detection, uptime estimation
- **[huginn-net-tls](https://github.com/biandratti/huginn-net/blob/master/huginn-net-tls/README.md)** - JA4 fingerprinting, TLS version detection

## Documentation

For complete documentation, examples, and integration guides, see the main [huginn-net README](https://github.com/biandratti/huginn-net#readme).

## License

Dual-licensed under [MIT](https://github.com/biandratti/huginn-net/blob/master/LICENSE-MIT) or [Apache 2.0](https://github.com/biandratti/huginn-net/blob/master/LICENSE-APACHE).
