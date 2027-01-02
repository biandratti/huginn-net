<div align="center">
  <img src="https://raw.githubusercontent.com/biandratti/huginn-net/master/huginn-net.png" alt="Huginn Net Logo" width="200"/>
  
  # huginn-net

  [![docs](https://docs.rs/huginn-net/badge.svg)](https://docs.rs/huginn-net)
  [![crates.io](https://img.shields.io/crates/v/huginn-net.svg)](https://crates.io/crates/huginn-net)
  [![Downloads](https://img.shields.io/crates/d/huginn-net.svg)](https://crates.io/crates/huginn-net)
  [![License](https://img.shields.io/badge/license-MIT%2FApache--2.0-blue.svg)](https://github.com/biandratti/huginn-net#license)
  [![CI](https://github.com/biandratti/huginn-net/actions/workflows/ci.yml/badge.svg?branch=master)](https://github.com/biandratti/huginn-net/actions/workflows/ci.yml)
  [![Security](https://github.com/biandratti/huginn-net/actions/workflows/audit.yml/badge.svg?branch=master)](https://github.com/biandratti/huginn-net/actions/workflows/audit.yml)
  [![Pure Rust](https://img.shields.io/badge/pure-Rust-brightgreen.svg)](https://deps.rs/repo/github/biandratti/huginn-net)
  [![MSRV](https://img.shields.io/crates/msrv/huginn-net.svg)](https://crates.io/crates/huginn-net)

  **Multi-protocol passive fingerprinting library: TCP/HTTP (p0f-style) + TLS (JA4) analysis.**
</div>

This is the main orchestrator crate that combines all protocol analyzers into a unified interface.

Only TCP traffic is read. UDP, including QUIC and HTTP/3, is counted as `ignored`.

## Why choose huginn-net?

- **No third-party tools** - No tshark, wireshark, or external tools required
- **Multi-protocol support** - TCP, HTTP, and TLS analysis in one unified interface
- **Pure Rust implementation** - No system libraries required
- **High performance** - 0.4 us per TCP packet, 0.8 us per HTTP/1 packet and 13 us per TLS ClientHello, on one laptop core ([benches](https://github.com/biandratti/huginn-net/blob/master/benches/README.md))
- **Same TCP results as p0f** - Compared with p0f 3.09b on the same captures (see [the differences](https://github.com/biandratti/huginn-net/blob/master/TECHNICAL.md#differences-from-p0f))
- **Type-safe architecture** - Prevents entire classes of bugs at compile time
- **Parallel processing** - The protocol-specific crates read an interface from several threads at once on Linux
- **Typed observable data access** - Access to typed TCP signatures, HTTP headers, TLS extensions, and other observable signals for custom fingerprinting and analysis
- **Extensible fingerprinting** - Build custom fingerprints using typed observable data (`ObservableTcp`, `ObservableHttpRequest/Response`, `ObservableTlsClient`) without being limited to predefined signatures
- **UA vs TCP OS** - With `db` + `tcp-syn`, compare the User-Agent OS to this connection's SYN (`HttpRequestOutput.ua_os`)

## Quick Start

### Installation

Add to your `Cargo.toml`. Every feature is **opt-in** in v2.2.2; the
fastest path is `features = ["full"]`, which pulls in every analysis this
version offers (and any added in future 2.x releases):

```toml
[dependencies]
huginn-net = { version = "2.2.2", features = ["full"] }
```

`huginn-net-db` doesn't need to be added separately: it's an optional
dependency pulled in automatically by the `db` feature (part of `full`),
and its `Database` type is re-exported as `huginn_net::Database`. Add
`huginn-net-db` directly only if you use `huginn-net-tcp` /
`huginn-net-http` standalone (see their READMEs) or need types not
re-exported by the umbrella crate.

### Cargo Features

All features are **opt-in** (default = `[]`). Pick the analyses you actually
consume, or use `full` for every fingerprint:

| Feature | Default | Description |
|---------|---------|-------------|
| `full` | No | Every fingerprint, and the database: `db`, every `tcp-*`, `http-p0f-request`, `http-p0f-response`, `http-akamai` and `tls-stable-v1`. New fingerprints are added to it. `json` and `http-keylog` are not in it: add them by name. |
| `db` | No | Pulls in `huginn-net-db` and enables p0f signature matching for TCP and HTTP. Combine with any `tcp-*` / `http-*` for labelled output; omit for an observation-only build (raw signatures + JA4, no database). |
| `tcp-syn` | No | Pass-through for `huginn-net-tcp/syn`: TCP SYN fingerprinting (`FingerprintResult::tcp_syn`). |
| `tcp-syn-ack` | No | Pass-through for `huginn-net-tcp/syn-ack`: TCP SYN+ACK fingerprinting (`FingerprintResult::tcp_syn_ack`). |
| `tcp-mtu` | No | Pass-through for `huginn-net-tcp/mtu`: MTU of both client and server (`FingerprintResult::tcp_client_mtu` / `tcp_server_mtu`). |
| `tcp-uptime` | No | Pass-through for `huginn-net-tcp/uptime`: uptime estimation for both client and server (`FingerprintResult::tcp_client_uptime` / `tcp_server_uptime`). |
| `http-p0f-request` | No | Pass-through for `huginn-net-http/p0f-request`: HTTP request fingerprinting (`FingerprintResult::http_requests`, `HttpRequestOutput`, `Browser`, `BrowserQualityMatched`, `UaOsAgreement`). With `db` + `tcp-syn`, the umbrella feeds that connection's SYN OS into `ua_os`. |
| `http-p0f-response` | No | Pass-through for `huginn-net-http/p0f-response`: HTTP response fingerprinting (`FingerprintResult::http_response`, `HttpResponseOutput`, `WebServer`, `WebServerQualityMatched`). |
| `http-akamai` | No | Pass-through for `huginn-net-http/akamai`: the Akamai fingerprint of HTTP/2 clients. It is in `ObservableHttpRequest::akamai`, in `FingerprintResult::http_requests`. Works without `http-p0f-request`. |
| `http-keylog` | No | **Experimental**: its API can change in a minor release. Pass-through for `huginn-net-http/keylog`: the HTTP requests of TLS connections, with the secrets of a [key log](#https-with-a-key-log). Turns `http-akamai` on. Only for test data, so it is not in `full`: `features = ["full", "http-keylog"]`. |
| `tls-stable-v1` | No | Adds `JA4_s1` / `JA4_rs1`: official JA4 minus the session / resumption extension types. |
| `json` | No | Derives `serde::Serialize` on all output types (`FingerprintResult` and its fields). Enables JSON serialization via `serde_json`. Independent of `full` — opt in explicitly: `features = ["full", "json"]`. |

Each `tcp-*` / `http-*` feature gates the corresponding field on
`FingerprintResult` at compile time. Disabling one shrinks the result
struct and lets the parser skip its work (the TCP layer also early-exits
when no enabled feature consumes a packet's side; the HTTP layer short-
circuits flow tracking when both p0f sides are disabled).

Every fingerprint, and the ones that later versions add:

```toml
[dependencies]
huginn-net = { version = "2.2.2", features = ["full"] }
```

Opt into only what you need (example: SYN-only, no MTU / uptime / SYN+ACK, both HTTP sides):

```toml
[dependencies]
huginn-net = { version = "2.2.2", features = [
    "db", "tcp-syn", "http-p0f-request", "http-p0f-response",
] }
```

Drop one of the HTTP sides (example: full TCP + request-only HTTP):

```toml
[dependencies]
huginn-net = { version = "2.2.2", features = [
    "db", "tcp-syn", "tcp-syn-ack", "tcp-mtu", "tcp-uptime", "http-p0f-request",
] }
```

Observation-only build (no database, no p0f matching; useful for TLS terminators, sidecars, or custom matchers):

```toml
[dependencies]
huginn-net = { version = "2.2.2", features = [
    "tcp-syn", "tcp-syn-ack", "tcp-mtu", "tcp-uptime",
    "http-p0f-request", "http-p0f-response",
] }
```

With `db` disabled, use `HuginnNet::new_observable(max_connections, None)` instead of `HuginnNet::new(...)`.

When `tls-stable-v1` is enabled (included by the `full` alias), `TlsClient` output gains two extra lines:

```text
  JA4_s1:  t13d0708h2_ed7cf3b2e3d4_49cf42c5a352
  JA4_rs1: t13d0708h2_002f,0035,009c,009d,1301,1302,1303_000a,000b,000d,0012,002b,0033
```

`JA4_s1` drops the extension types in `S1_SESSION_EXTENSIONS`, so resumption does
not change the key. See
[`huginn-net-tls/JA4S1.md`](https://github.com/biandratti/huginn-net/blob/master/huginn-net-tls/JA4S1.md).

### Examples & Tutorials

**[Complete Usage Guide](https://github.com/biandratti/huginn-net/blob/master/examples/README.md)** - Detailed examples with:
- **Three sources**, analyzed in the same way:
  - **Live**: a network interface, through [`pnet`](https://crates.io/crates/pnet)
  - **pcap** files, through [`pcap-file`](https://crates.io/crates/pcap-file)
  - **pcapng** files, the format of Wireshark, also through `pcap-file`
- **One example per protocol**: TCP, HTTP and TLS, and one with all of them

### Basic Usage, with database (TCP + HTTP + TLS)

`HuginnNet<'a>` borrows the `Database`, so the capture runs in a scoped thread, which can use it:

```rust
use huginn_net::{Database, FilterConfig, FingerprintResult, HuginnNet, PortFilter, SubnetFilter};
use std::sync::mpsc;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Optional: Configure filters (can be combined)
    let subnet_filter = SubnetFilter::new().allow("192.168.1.0/24")?;
    let filter = FilterConfig::new()
        .with_port_filter(PortFilter::new().destination(443).both_directions())
        .with_subnet_filter(subnet_filter);

    let (sender, receiver) = mpsc::channel::<FingerprintResult>();

    // The analyzer borrows the database
    let db = Database::load_default()?;
    let mut analyzer = HuginnNet::new(Some(&db), 1000, None)?.with_filter(filter);

    std::thread::scope(|scope| {
        scope.spawn(move || {
            // Or a pcap or pcapng file: analyzer.analyze_file("traffic.pcap", sender, None)
            if let Err(e) = analyzer.analyze_network("eth0", sender, None) {
                eprintln!("Analysis error: {e}");
            }
        });

        for result in receiver {
            if let Some(tcp_syn)            = result.tcp_syn            { println!("{tcp_syn}"); }
            if let Some(tcp_syn_ack)        = result.tcp_syn_ack        { println!("{tcp_syn_ack}"); }
            if let Some(tcp_client_mtu)     = result.tcp_client_mtu     { println!("{tcp_client_mtu}"); }
            if let Some(tcp_server_mtu)     = result.tcp_server_mtu     { println!("{tcp_server_mtu}"); }
            if let Some(tcp_client_uptime)  = result.tcp_client_uptime  { println!("{tcp_client_uptime}"); }
            if let Some(tcp_server_uptime)  = result.tcp_server_uptime  { println!("{tcp_server_uptime}"); }
            for http_request in result.http_requests           { println!("{http_request}"); }
            if let Some(http_response)      = result.http_response      { println!("{http_response}"); }
            if let Some(tls_client)         = result.tls_client         { println!("{tls_client}"); }
        }
    });

    Ok(())
}
```

### Basic Usage, observation only (no database)

If you build without the `db` feature (the v2.2.2 default omits it), the
`HuginnNet::new(...)` constructor is **not compiled**. Use
`HuginnNet::new_observable` instead to get raw TCP/HTTP signatures + JA4
with all `*QualityMatched` fields set to `Disabled`:

```rust
// Requires `huginn-net` to be declared *without* the `db` feature in your
// Cargo.toml, e.g. `features = ["tcp-syn", "http-p0f-request"]`.
use huginn_net::{FingerprintResult, HuginnNet};
use std::sync::mpsc;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut analyzer = HuginnNet::new_observable(1000, None)?;

    let (sender, receiver) = mpsc::channel::<FingerprintResult>();

    std::thread::spawn(move || {
        if let Err(e) = analyzer.analyze_network("eth0", sender, None) {
            eprintln!("Analysis error: {e}");
        }
    });

    for result in receiver {
        if let Some(tls_client) = result.tls_client { println!("{tls_client}"); }
    }

    Ok(())
}
```

For complete working examples with signal handling, error management, and CLI options, see [`examples/cli.rs`](https://github.com/biandratti/huginn-net/blob/master/examples/cli.rs).

### HTTPS with a key log

With the secrets that a client writes to its `SSLKEYLOGFILE`, the HTTP requests of its TLS connections are in the
results too, next to the TCP and TLS fingerprints. It needs the feature `http-keylog`, which is
**experimental**: its API can change in a minor release.

```rust
use huginn_net::{AnalysisConfig, FingerprintResult, HuginnNet, KeyLog};
use std::sync::mpsc;
use std::thread;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // For a capture file: KeyLog::from_file
    let keylog = KeyLog::follow("/tmp/firefox.keys")?;
    let config = AnalysisConfig { matcher_enabled: false, ..Default::default() };
    let mut analyzer = HuginnNet::new(None, 1000, Some(config))?.with_keylog(keylog);

    let (sender, receiver) = mpsc::channel::<FingerprintResult>();
    thread::spawn(move || {
        for result in receiver {
            for request in result.http_requests {
                println!("{request}");
            }
        }
    });
    analyzer.analyze_network("eth0", sender, None)?;
    Ok(())
}
```

**Only for test data**: the results then have what HTTPS hides, such as cookies and URLs. What is read, and the
limits, are in the README of [huginn-net-http](https://github.com/biandratti/huginn-net/blob/master/huginn-net-http/README.md#https-with-a-key-log).

### Errors

A packet or message that cannot be read does not stop the analyzer: it counts in `errors` of the
[metrics](#metrics), and the next one is read. `analyze_network` and `analyze_file` return an
error if the capture itself fails, such as an unknown interface or a truncated file. Each case is in
[TECHNICAL.md](https://github.com/biandratti/huginn-net/blob/master/TECHNICAL.md).

### Capture formats

`analyze_file` reads pcap and pcapng files, the format of Wireshark. The file says what comes before each IP packet: Ethernet, with or without VLAN tags, nothing (WireGuard, `tun`), BSD/macOS loopback, or `tcpdump -i any` (Linux cooked, v1 and v2). `analyze_file` returns an error for any other, such as Wi-Fi in monitor mode. `analyze_network` reads any interface on Linux; Ethernet, Wi-Fi, loopback and tunnels on macOS; Ethernet and Wi-Fi on other systems.

### Filtering

The library supports packet filtering to reduce processing overhead and focus on specific traffic. Filters can be combined using AND logic (all conditions must match):

**Filter Types:**
- **Port Filter**: Filter by TCP source/destination ports (supports single ports, lists, and ranges)
- **IP Filter**: Filter by specific IPv4/IPv6 addresses (supports source-only, destination-only, or both)
- **Subnet Filter**: Filter by CIDR subnets (supports IPv4 and IPv6)

All filters support both Allow (allowlist) and Deny (denylist) modes. See the [filter documentation](https://docs.rs/huginn-net/latest/huginn_net/filter/index.html) for complete details.

### Metrics

```rust
let stats = analyzer.stats(); // clone it and read it from any thread
// ... analyze_network / analyze_file runs ...
println!("{}", stats.snapshot());
// tcp: packets=16 ignored=0 processed=16 filtered=0 errors=0 dropped=0 repeated=0 evicted=0 results[syn=1 syn_ack=1 client_mtu=1 server_mtu=1 client_uptime=0 server_uptime=0]
// http: packets=16 ignored=0 processed=16 filtered=0 errors=0 dropped=0 evicted=0 incomplete=0 results[request=1 response=1]
// tls: packets=16 ignored=0 processed=16 filtered=0 errors=0 dropped=0 evicted=0 incomplete=0 results[client_hello=0]
```

One block per enabled protocol, with the same counters as that protocol's crate. To export them,
use `snapshot().metrics()`; `huginn_net::metrics::CATALOG` lists every metric. A metric that a protocol does
not count is not in its block: `None` in the snapshot, not 0.

- `dropped`: see [Lost packets](#lost-packets). It is the same number in every block.
- `evicted`: connections dropped for lack of room. If it grows, raise `max_connections`.
- `incomplete`: requests, responses and ClientHellos that started to arrive, but whose connection ended
  before they were complete, or the capture did. Only HTTP and TLS count them.
- `undecrypted`: TLS connections whose secrets are not in the [key log](#https-with-a-key-log). Only HTTP
  counts them, with the feature `http-keylog`.
- `repeated`: copies of a SYN or SYN+ACK, which are not reported again. Only TCP counts them.

### Lost packets

**Live capture can lose packets if the traffic is very high.** They wait in a buffer of the system until they
are read. If they come faster than that, for long or in a short burst, the buffer fills and the system drops
the new ones. Every passive tool has this limit: it cannot ask the sender to wait. A connection with a lost
packet can be left without its fingerprint.

- On Linux, `stats().snapshot().dropped` counts them. Watch it.
- On macOS and Windows they are not counted: `dropped` is `None`, which does not mean 0.
- When the capture stops, what is still in the buffer is not read, and not counted.
- What the network card loses is not counted here: see `ip -s link`.

If `dropped` grows, turn off the protocols that you do not need, or use the crate of each protocol in
parallel mode, which is for this.

If it only grows in bursts, make the buffer larger before starting, for example
`sudo sysctl -w net.core.rmem_default=8388608`. It changes the default of every program.

With a file nothing is lost: `dropped` is always 0.

### Stopping

`with_drain_delay(duration)`: after the cancel signal, the capture goes on for this time (default 0), so
open connections can finish.

> **Note:** This crate provides sequential (single-threaded) analysis for all protocols. For production high-throughput scenarios, use the protocol-specific crates (`huginn-net-tcp`, `huginn-net-http`, `huginn-net-tls`) with their optimized parallel processing modes.

### Example Output

```text
[TCP SYN] 1.2.3.4:1524 → 4.3.2.1:80
  OS:     Windows XP
  Dist:   8
  Params: none
  Sig:    4:120+8:0:1452:65535,0:mss,nop,nop,sok:df,id+:0

[TCP SYN+ACK] 4.3.2.1:80 → 1.2.3.4:1524
  OS:     Linux 3.x
  Dist:   0
  Params: none
  Sig:    4:64+0:0:1460:mss*10,0:mss,nop,nop,sok:df:0

[TCP MTU - Client] 1.2.3.4:1524 → 4.3.2.1:80
  Link:   DSL
  MTU:    1492

[TCP MTU - Server] 4.3.2.1:80 → 1.2.3.4:1524
  Link:   Ethernet or modem
  MTU:    1500

[TCP Uptime - Client] 1.2.3.4:1524 → 4.3.2.1:80
  Uptime: 0 days, 11 hrs, 16 min (modulo 198 days)
  Freq:   250.00 Hz

[TCP Uptime - Server] 4.3.2.1:80 → 1.2.3.4:1524
  Uptime: 12 days, 5 hrs, 32 min (modulo 198 days)
  Freq:   100.00 Hz

[HTTP Request] 1.2.3.4:1524 → 4.3.2.1:80
  Browser: Firefox:10.x or newer
  Lang:    English
  Params:  none
  UA/OS:   consistent (Linux)
  Sig:     1:Host,User-Agent,Accept=[,*/*;q=],?Accept-Language=[;q=],Accept-Encoding=[gzip, deflate],?DNT=[1],Connection=[keep-alive],?Referer:Accept-Charset,Keep-Alive:Firefox/

[HTTP Response] 192.168.1.22:58494 → 91.189.91.21:80
  Server:  nginx/1.14.0 (Ubuntu)
  Params:  anonymous
  Sig:     server=[nginx/1.14.0 (Ubuntu)],date=[Tue, 17 Dec 2024 13:54:16 GMT],x-cache-status=[from content-cache-1ss/0],connection=[close]:Server,Date,X-Cache-Status,Connection:

[TLS Client] 192.168.1.10:45234 → 172.217.5.46:443
  SNI:     www.google.com
  Version: TLS 13
  JA4:     t13d1516h2_8daaf6152771_d8a2da3f94cd
  JA4_r:   t13d1516h2_002f,0035,009c,009d,1301,1302,1303,c013,c014,c02b,c02c,c02f,c030,cca8,cca9_0005,000a,000b,000d,0012,0017,001b,0023,002b,002d,0033,44cd,fe0d,ff01_0403,0804,0401,0503,0805,0501,0806,0601
  JA4_o:   t13d1516h2_acb858a92679_b0dc76ca1c15
  JA4_ro:  t13d1516h2_1301,1302,1303,c02b,c02f,c02c,c030,cca9,cca8,c013,c014,009c,009d,002f,0035_0023,0017,001b,0012,000a,0000,fe0d,44cd,000d,ff01,0005,002b,000b,002d,0010,0033_0403,0804,0401,0503,0805,0501,0806,0601
  JA4_s1:  t13d1514h2_8daaf6152771_f835621b68aa
  JA4_rs1: t13d1514h2_002f,0035,009c,009d,1301,1302,1303,c013,c014,c02b,c02c,c02f,c030,cca8,cca9_0005,000a,000b,000d,0012,0017,001b,002b,0033,44cd,fe0d,ff01_0403,0804,0401,0503,0805,0501,0806,0601
```

## Protocol-Specific Crates

For production deployments or high-throughput scenarios, use the protocol-specific crates with optimized parallel processing:

| Crate | Purpose | Parallel Support | Best For |
|-------|---------|------------------|----------|
| **[huginn-net-tcp](https://github.com/biandratti/huginn-net/blob/master/huginn-net-tcp/README.md)** | TCP/OS fingerprinting (p0f-style) | Yes, by connection | Live capture, connection tracking |
| **[huginn-net-http](https://github.com/biandratti/huginn-net/blob/master/huginn-net-http/README.md)** | HTTP browser/server detection | Yes, by connection | Live capture, request/response matching |
| **[huginn-net-tls](https://github.com/biandratti/huginn-net/blob/master/huginn-net-tls/README.md)** | TLS/JA4 fingerprinting | Yes, by connection | Live capture, stateless processing |

**Performance Notes:**
> **When to use `huginn-net`:** Quick prototyping, general analysis, capture file analysis, or when you need all protocols analyzed simultaneously. For production systems analyzing live network traffic at high rates (1+ Gbps), use the protocol-specific crates with parallel mode, on Linux: it is the only system where the workers read in parallel, and where the packets that the system drops are counted.

## Documentation

For complete documentation, examples, and usage guides, see the [main repository](https://github.com/biandratti/huginn-net).

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/biandratti/huginn-net/blob/master/LICENSE-APACHE) or [MIT license](https://github.com/biandratti/huginn-net/blob/master/LICENSE-MIT) at your option.
