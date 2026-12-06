<div align="center">
  <img src="https://raw.githubusercontent.com/biandratti/huginn-net/master/huginn-net.png" alt="Huginn Net Logo" width="150"/>
  
  # huginn-net-tls

  [![docs](https://docs.rs/huginn-net-tls/badge.svg)](https://docs.rs/huginn-net-tls)
  [![crates.io](https://img.shields.io/crates/v/huginn-net-tls.svg)](https://crates.io/crates/huginn-net-tls)
  [![Downloads](https://img.shields.io/crates/d/huginn-net-tls.svg)](https://crates.io/crates/huginn-net-tls)
  [![License](https://img.shields.io/badge/license-MIT%2FApache--2.0-blue.svg)](https://github.com/biandratti/huginn-net#license)
  [![CI](https://github.com/biandratti/huginn-net/actions/workflows/ci.yml/badge.svg?branch=master)](#ci)
  [![Security](https://github.com/biandratti/huginn-net/actions/workflows/audit.yml/badge.svg?branch=master)](#security)
  [![Pure Rust](https://img.shields.io/badge/pure-Rust-brightgreen.svg)](https://deps.rs/repo/github/biandratti/huginn-net)
  [![MSRV](https://img.shields.io/crates/msrv/huginn-net-tls.svg)](https://crates.io/crates/huginn-net-tls)

  **JA4 TLS client fingerprinting for Huginn Net.**
</div>

## Overview

This crate fingerprints TLS ClientHello on **TCP** (JA4 prefix `t`) for passive
network analysis. That path follows the official JA4 specification by FoxIO, LLC
(`JA4` / `JA4_r` / `JA4_o` / `JA4_ro`).

JA4 over QUIC (`q` prefix) and DTLS are on the roadmap; those packets are not
parsed yet. The FoxIO series implemented here is client-TCP only.

### Why choose huginn-net-tls?

- **No third-party tools** - No tshark, wireshark, or external tools required
- **Official JA4 (TCP)** - FoxIO spec for TLS ClientHello on TCP
- **Pure Rust implementation** - No system libraries required
- **High performance** - 86K pps full JA4 analysis, 89M pps TLS detection, on one core of a laptop in power-saver mode; parallel mode spreads concurrent flows across cores (see [benches](../benches/README.md))
- **Parallel processing** - Multi-threaded worker pool for production workloads
- **Type-safe architecture** - Prevents entire classes of bugs at compile time
- **Typed observable data access** - Access to typed TLS extensions, cipher suites, SNI, ALPN, and other observable signals for custom fingerprinting and analysis
- **Extensible fingerprinting** - Build custom fingerprints using typed observable data (`ObservableTlsClient`) without being limited to predefined JA4 fingerprints

## Features

- **JA4 Fingerprinting** - Official JA4 for TLS ClientHello on TCP (`t` prefix). QUIC (`q`) and DTLS are on the roadmap.
- **TLS Version Support** - TLS 1.0, 1.1, 1.2, 1.3, and SSL 3.0/2.0
- **GREASE Filtering** - GREASE ignored in ciphers, extension types, signature algorithms, and curves (RFC 8701 / FoxIO JA4)
- **SNI & ALPN** - Server Name Indication and ALPN parsing
- **Extension Analysis** - Comprehensive TLS extension parsing
- **Parallel Processing** - Multi-threaded worker pool for live network capture (high-throughput scenarios)
- **Sequential Mode** - Single-threaded processing (for PCAP files and low-resource environments)

## Quick Start

> **Note:** Live packet capture requires `libpcap` (usually pre-installed on Linux/macOS).

### Installation

Add this to your `Cargo.toml`. The default build provides the core JA4
fingerprinting flow; that covers most TLS analysis use cases:

```toml
[dependencies]
huginn-net-tls = "2.2.2"
```

If you also want `JA4_s1` / `JA4_rs1` (or want to opt into every TLS
analysis this version offers, including future additions), enable the
`full` alias:

```toml
[dependencies]
huginn-net-tls = { version = "2.2.2", features = ["full"] }
```

### Cargo Features

All features are **opt-in** (default = `[]`). The default build provides the
core JA4 flow; opt into `full` for everything this version offers (including
future axes added in later releases):

| Feature     | Default | Description                                                                                    |
|-------------|---------|------------------------------------------------------------------------------------------------|
| `full`      | No      | Convenience alias for "everything this version offers" (currently `stable-v1`). Stable across version upgrades; additions land here automatically. |
| `stable-v1` | No      | Adds `JA4_s1` / `JA4_rs1`: official JA4 minus `S1_SESSION_EXTENSIONS`, so resumption does not split the key. Widen the list per Hello with `Signature::generate_ja4_stable_v1_excluding`, or for the whole analyzer with `HuginnNetTls::with_s1_excluded_extensions`. |
| `json`      | No      | Derives `serde::Serialize` on all output types (`TlsClientOutput`). Opt in explicitly: `features = ["full", "json"]`. |

Cherry-pick `stable-v1` directly when you only want the stable JA4 variant:

```toml
[dependencies]
huginn-net-tls = { version = "2.2.2", features = ["stable-v1"] }
```

When `stable-v1` is enabled (included by the `full` alias), `ObservableTlsClient` gains a `ja4_stable_v1: Ja4Payload` field and output includes two extra lines:

```text
  JA4_s1:  t13d0708h2_ed7cf3b2e3d4_49cf42c5a352
  JA4_rs1: t13d0708h2_002f,0035,009c,009d,1301,1302,1303_000a,000b,000d,0012,002b,0033
```

How the list is built and what s1 does (and does not) guarantee:
[`JA4S1.md`](JA4S1.md).

### Basic Usage

```rust
use huginn_net_tls::{FilterConfig, HuginnNetTls, HuginnNetTlsError, PortFilter, SubnetFilter, TlsClientOutput};
use std::sync::mpsc;

fn main() -> Result<(), HuginnNetTlsError> {
    // Create analyzer
    let mut analyzer = HuginnNetTls::new(10000);
    
    // Optional: Configure filters (can be combined)
    if let Ok(subnet_filter) = SubnetFilter::new().allow("192.168.1.0/24") {
        let filter = FilterConfig::new()
            .with_port_filter(PortFilter::new().destination(443))
            .with_subnet_filter(subnet_filter);
        analyzer = analyzer.with_filter(filter);
        // Optional: widen JA4_s1 (stable-v1). Empty excluded is the canonical list.
        // analyzer = analyzer.with_s1_excluded_extensions([0xbeef]);
    }
    
    let (sender, receiver) = mpsc::channel::<TlsClientOutput>();
    
    // Live capture (sequential here; see "Parallel mode" below)
    std::thread::spawn(move || {
        if let Err(e) = analyzer.analyze_network("eth0", sender, None) {
            eprintln!("Analysis error: {e}");
        }
    });
    
    // Or PCAP analysis (sequential or parallel)
    // std::thread::spawn(move || {
    //     if let Err(e) = analyzer.analyze_pcap("capture.pcap", sender, None) {
    //         eprintln!("Analysis error: {e}");
    //     }
    // });
    
    for tls in receiver {
        println!("{tls}");
    }
    
    Ok(())
}
```

For a complete working example with signal handling, error management, and CLI options, see [`examples/cli-tls.rs`](../examples/cli-tls.rs).

### Filtering

The library supports packet filtering to reduce processing overhead and focus on specific traffic. Filters can be combined using AND logic (all conditions must match):

**Filter Types:**
- **Port Filter**: Filter by TCP source/destination ports (supports single ports, lists, and ranges)
- **IP Filter**: Filter by specific IPv4/IPv6 addresses (supports source-only, destination-only, or both)
- **Subnet Filter**: Filter by CIDR subnets (supports IPv4 and IPv6)

All filters support both Allow (allowlist) and Deny (denylist) modes. See the [filter documentation](https://docs.rs/huginn-net-tls/latest/huginn_net_tls/filter/index.html) for complete details.

### Parallel mode

```rust
use huginn_net_tls::{HuginnNetTls, ParallelConfig};

let config = ParallelConfig::new(4)?.with_queue_size(1000)?; // InvalidConfig if either is 0
let analyzer = HuginnNetTls::new(1000).with_parallel(config);
```

Each `analyze_network` / `analyze_pcap` call starts the worker threads and stops them before
returning. Both directions of a connection always go to the same worker, which keeps the
ClientHello reassembly state; `max_connections` applies per worker. When a worker's queue
(default 1000 packets) is full, the packet is dropped and counted rather than slowing capture
down.

**When it helps:** with balanced traffic, many connections spread across the workers. In
production, parallel mode was validated on such traffic and is the recommended mode for live
capture. ClientHello processing is expensive, so the pool scales well: in the benchmarks, 8 workers processed ~3.0× the packets of sequential mode
with 1,000 connections and ~3.5× with every packet its own flow, and nothing more with a single
one
([benches](../benches/README.md#many-flows)).

### Statistics

```rust
let stats = analyzer.stats(); // cheap handle: clone it, read it from any thread
// ... analyze_network / analyze_pcap runs on another thread ...
println!("{}", stats.snapshot());
// tls: packets=37 processed=37 filtered=0 errors=0 results[client_hello=1]
```

`stats().snapshot()` returns an `AnalyzerStats`, in sequential and parallel mode alike:

- `packets`: read from the capture; once a run has ended,
  `packets == processed + dropped + discarded`.
- `processed`, `filtered` (rejected by the filter), `errors` (processing failed).
- `results`: results sent on the channel, per kind: `client_hello`. Only packets that carry
  something produce a result.
- `pool`: parallel mode only. `dispatched`, `dropped` (queue full), `discarded` (still queued
  at the shutdown timeout), and the same per worker plus its current `queued` depth.

The counters are monotonic, cumulative over every `analyze_*` call, and cost one plain store
per event (no locks, no telemetry dependency). To export them (OpenTelemetry, Prometheus, ...),
read `metrics()` when your backend collects. `metrics::CATALOG` lists every metric up front
(name such as `huginn_net.packets.processed`, unit, counter or gauge), for backends that
register instruments first:

```rust
for m in stats.snapshot().metrics() {
    // m.name, m.unit, m.monotonic, m.value; attributes m.protocol ("tls"),
    // m.worker (parallel mode) and m.result (result kind, for huginn_net.results)
}
```

### Stopping

`analyze_network` and `analyze_pcap` go through this lifecycle, configured with `with_shutdown`:

```text
  RUNNING      capture and process packets
     |
     | cancel signal                               end of input (pcap)
     v                                                    |
  DRAINING     keep capturing and processing              |
     |         for drain_delay                            |
     |                                                    |
     | drain_delay elapsed, or end of input               |
     v                                                    |
  FINISHING    capture stopped; workers finish the  <-----+
     |         packets already in their queues
     |
     | queues empty, or shutdown_timeout elapsed
     | (packets still queued are discarded)
     v
  STOPPED      analyze_network / analyze_pcap returns
```

- `drain_delay` (default: 0) keeps capturing after the cancel signal, so connections in progress
  can complete. Zero skips DRAINING. Capture notices the cancel signal within 100 ms even when
  no traffic arrives.
- `shutdown_timeout` (default: 5 s) limits FINISHING in parallel mode. Packets still queued at
  the deadline are not processed and are counted as `discarded` in the statistics. Sequential
  mode has no queue, so FINISHING is immediate.

```rust
use huginn_net_tls::{HuginnNetTls, ParallelConfig, ShutdownConfig};
use std::time::Duration;

let analyzer = HuginnNetTls::new(1000)
    .with_parallel(ParallelConfig::new(4)?)
    .with_shutdown(ShutdownConfig {
        drain_delay: Duration::from_secs(2),
        shutdown_timeout: Duration::from_secs(5),
    });
```

A `shutdown_timeout` of zero stops at once and leaves queued packets unprocessed.

### Example Output

```text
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

## Huginn Net Ecosystem

This crate is part of the Huginn Net ecosystem. For multi-protocol analysis, see **[huginn-net](../huginn-net/README.md)**. For protocol-specific analysis:
- **[huginn-net-tcp](../huginn-net-tcp/README.md)** - OS fingerprinting, MTU detection, uptime estimation
- **[huginn-net-http](../huginn-net-http/README.md)** - Browser detection, HTTP/1.x & HTTP/2 fingerprinting

## Documentation

For complete documentation, examples, and JA4 specification details, see the main [huginn-net README](https://github.com/biandratti/huginn-net#readme).

## Attribution

This implementation follows the [JA4 specification by FoxIO, LLC](https://github.com/FoxIO-LLC/ja4) for TLS ClientHello on TCP. QUIC and DTLS from that spec are on the roadmap. JA4 methodology and specification are Copyright (c) 2023, FoxIO, LLC.

ntop's [Is JA4 Now Obsolete?](https://www.ntop.org/is-ja4-now-obsolete/) describes the session-split problem (fresh vs resumed ClientHello). Huginn's answer is `JA4_s1` / `JA4_rs1` (`stable-v1`); see [`JA4S1.md`](JA4S1.md).

## License

Dual-licensed under [MIT](https://github.com/biandratti/huginn-net/blob/master/LICENSE-MIT) or [Apache 2.0](https://github.com/biandratti/huginn-net/blob/master/LICENSE-APACHE).