<div align="center">
  <img src="https://raw.githubusercontent.com/biandratti/huginn-net/master/huginn-net.png" alt="Huginn Net Logo" width="150"/>
  
  # huginn-net-tcp

  [![docs](https://docs.rs/huginn-net-tcp/badge.svg)](https://docs.rs/huginn-net-tcp)
  [![crates.io](https://img.shields.io/crates/v/huginn-net-tcp.svg)](https://crates.io/crates/huginn-net-tcp)
  [![Downloads](https://img.shields.io/crates/d/huginn-net-tcp.svg)](https://crates.io/crates/huginn-net-tcp)
  [![License](https://img.shields.io/badge/license-MIT%2FApache--2.0-blue.svg)](https://github.com/biandratti/huginn-net#license)
  [![CI](https://github.com/biandratti/huginn-net/actions/workflows/ci.yml/badge.svg?branch=master)](#ci)
  [![Security](https://github.com/biandratti/huginn-net/actions/workflows/audit.yml/badge.svg?branch=master)](#security)
  [![Pure Rust](https://img.shields.io/badge/pure-Rust-brightgreen.svg)](https://deps.rs/repo/github/biandratti/huginn-net)
  [![MSRV](https://img.shields.io/crates/msrv/huginn-net-tcp.svg)](https://crates.io/crates/huginn-net-tcp)

  **TCP fingerprinting and OS detection for Huginn Net.**
</div>

## Overview

This crate provides TCP-based passive fingerprinting capabilities using p0f-style signatures. It analyzes TCP SYN/SYN+ACK packets to identify operating systems, calculate MTU, and estimate system uptime.

### Why choose huginn-net-tcp?

- **No third-party tools** - No tshark, wireshark, or external tools required
- **Same accuracy as p0f** - Validated against extensive device testing
- **Pure Rust implementation** - No system libraries required
- **Exceptional performance** - 2.51M pps for full analysis, 115M pps packet parsing, on one core of a laptop in power-saver mode (fewer features enabled means higher throughput; see [benches](../benches/README.md))
- **Comprehensive testing** - Full unit and integration test coverage
- **Type-safe architecture** - Prevents entire classes of bugs at compile time
- **Typed observable data access** - Access to typed TCP signatures, MTU values, uptime data, and other observable signals for custom fingerprinting and analysis
- **Extensible fingerprinting** - Build custom fingerprints using typed observable data (`ObservableTcp`, `ObservableMtu`, `ObservableUptime`) without being limited to predefined p0f signatures

## Features

- **OS Fingerprinting** - Identify operating systems from TCP signatures
- **MTU Detection** - Calculate Maximum Transmission Unit from packet analysis  
- **Uptime Estimation** - Best-effort uptime calculation from TCP timestamps
  - ⚠️ **Limited on modern systems**: Most modern operating systems (Windows 10+, Linux 4.10+, macOS 10.12+) randomize TCP timestamps for privacy/security, making uptime estimation unreliable or impossible
  - Works best on: Legacy systems, embedded devices, IoT hardware, and some server distributions
- **Quality Scoring** - Confidence metrics for all matches
- **Parallel Processing** - Multi-threaded worker pool for live network capture (high-throughput scenarios)
- **Sequential Mode** - Single-threaded processing (for PCAP files and low-resource environments)

## Quick Start

> **Note:** Live packet capture requires `libpcap` (usually pre-installed on Linux/macOS).

### Installation

Add this to your `Cargo.toml`:

```toml
[dependencies]
# Pick the TCP analyses you want via `features` (see "Cargo Features" below).
# `full` is the convenience alias for "everything this version offers".
huginn-net-tcp = { version = "2.2.2", features = ["full"] }
# Optional: only needed if you want OS fingerprint matching against the
# bundled p0f database. Skip it for an observation-only build (raw TCP
# signatures + MTU + uptime). With `features = ["tcp"]` you only pull in
# the TCP half of the p0f database (no HTTP parser, no HTTP signatures
# embedded).
huginn-net-db = { version = "2.2.2", features = ["tcp"] }
```

### Cargo Features

All features are **opt-in** (default = `[]`). Pick the analyses you actually
consume, or use `full` to opt into everything this version offers. Disabling
a feature strips the matching code paths, the corresponding field on
`TcpAnalysisResult`, and (for `uptime`) the `ttl_cache` dependency.

| Feature   | Default | What it enables                                                              | Extra dependency |
|-----------|---------|------------------------------------------------------------------------------|------------------|
| `full`    | No      | Convenience alias for "everything this version offers" (currently `syn` + `syn-ack` + `mtu` + `uptime`). Stable across version upgrades; additions land here automatically. | depends on the included features |
| `syn`     | No      | TCP SYN OS fingerprinting (client → server, request side)                    | none             |
| `syn-ack` | No      | TCP SYN+ACK OS fingerprinting (server → client, response side)               | none             |
| `mtu`     | No      | MTU extraction from the TCP MSS option                                       | none             |
| `uptime`  | No      | Uptime estimation from TCP timestamps for **both client and server** sides   | `ttl_cache`      |
| `json`    | No      | Derives `serde::Serialize` on all output types (`TcpAnalysisResult` and its fields). Opt in explicitly: `features = ["full", "json"]`.           | —                |

When a build disables every feature that would consume a packet's side
(request or response), the TCP options parser short-circuits: SYN-only
builds pay zero per-packet cost for SYN+ACK traffic, and SYN+ACK-only
builds skip the request-side work entirely.

Common opt-in patterns:

```toml
# Everything this version offers (forward-compatible with future axes).
huginn-net-tcp = { version = "2.2.2", features = ["full"] }

# Fingerprint only clients connecting to you, no MTU/uptime, no ttl_cache.
huginn-net-tcp = { version = "2.2.2", features = ["syn"] }

# Recon: fingerprint only servers you connect to, with MTU detection.
huginn-net-tcp = { version = "2.2.2", features = ["syn-ack", "mtu"] }

# Full OS fingerprinting, no MTU/uptime.
huginn-net-tcp = { version = "2.2.2", features = ["syn", "syn-ack"] }
```

> Fields on `TcpAnalysisResult` (`syn`, `syn_ack`, `mtu`, `client_uptime`,
> `server_uptime`) are **gated by their respective features**; disabling a
> feature removes the field from the struct entirely (rather than setting it
> to `None`). Consumers that construct `TcpAnalysisResult` literals or
> destructure exhaustively must `#[cfg]` their code to match the enabled
> features.

Database support is opt-in at the dependency level by adding
`huginn-net-db` and calling [`HuginnNetTcp::with_matcher`].

### Basic Usage, with database (OS fingerprinting)

```rust
use huginn_net_db::{SharedTcpSignatureMatcher, TcpDatabase};
use huginn_net_tcp::{
    FilterConfig, HuginnNetTcp, PortFilter, SharedTcpMatcher, SubnetFilter, TcpAnalysisResult,
};
use std::sync::{mpsc, Arc};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Load only the TCP half of the p0f database and build a shared matcher
    let tcp_db = Arc::new(TcpDatabase::load_default()?);
    let matcher: SharedTcpMatcher = Arc::new(SharedTcpSignatureMatcher::new(tcp_db));

    // Create analyzer with matching enabled
    let mut analyzer = HuginnNetTcp::new(1000).with_matcher(matcher);

    // Optional: Configure filters (can be combined)
    if let Ok(subnet_filter) = SubnetFilter::new().allow("192.168.1.0/24") {
        let filter = FilterConfig::new()
            .with_port_filter(PortFilter::new().destination(443))
            .with_subnet_filter(subnet_filter);
        analyzer = analyzer.with_filter(filter);
    }

    let (sender, receiver) = mpsc::channel::<TcpAnalysisResult>();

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

    for result in receiver {
        if let Some(syn) = result.syn { println!("{syn}"); }
        if let Some(syn_ack) = result.syn_ack { println!("{syn_ack}"); }
        if let Some(mtu) = result.mtu { println!("{mtu}"); }
        if let Some(client_uptime) = result.client_uptime { println!("{client_uptime}"); }
        if let Some(server_uptime) = result.server_uptime { println!("{server_uptime}"); }
    }

    Ok(())
}
```

### Basic Usage, observation only (no database)

Without a matcher, `analyze_*` still extracts the raw TCP signature, MTU
and uptime observations; only the `*QualityMatched` fields will report
`Disabled`.

```rust
use huginn_net_tcp::{HuginnNetTcp, HuginnNetTcpError, TcpAnalysisResult};
use std::sync::mpsc;

fn main() -> Result<(), HuginnNetTcpError> {
    // No matcher → observation-only mode
    let mut analyzer = HuginnNetTcp::new(1000);

    let (sender, receiver) = mpsc::channel::<TcpAnalysisResult>();

    std::thread::spawn(move || {
        if let Err(e) = analyzer.analyze_network("eth0", sender, None) {
            eprintln!("Analysis error: {e}");
        }
    });

    for result in receiver {
        if let Some(syn) = result.syn { println!("{syn}"); }
        if let Some(syn_ack) = result.syn_ack { println!("{syn_ack}"); }
        if let Some(mtu) = result.mtu { println!("{mtu}"); }
        if let Some(client_uptime) = result.client_uptime { println!("{client_uptime}"); }
        if let Some(server_uptime) = result.server_uptime { println!("{server_uptime}"); }
    }

    Ok(())
}
```

For a complete working example with signal handling, error management, and CLI options, see [`examples/cli-tcp.rs`](../examples/cli-tcp.rs).

### Filtering

The library supports packet filtering to reduce processing overhead and focus on specific traffic. Filters can be combined using AND logic (all conditions must match):

**Filter Types:**
- **Port Filter**: Filter by TCP source/destination ports (supports single ports, lists, and ranges)
- **IP Filter**: Filter by specific IPv4/IPv6 addresses (supports source-only, destination-only, or both)
- **Subnet Filter**: Filter by CIDR subnets (supports IPv4 and IPv6)

All filters support both Allow (allowlist) and Deny (denylist) modes. See the [filter documentation](https://docs.rs/huginn-net-tcp/latest/huginn_net_tcp/filter/index.html) for complete details.

### Parallel mode

```rust
use huginn_net_tcp::{HuginnNetTcp, ParallelConfig};

let config = ParallelConfig::new(4)?.with_queue_size(1000)?; // InvalidConfig if either is 0
let analyzer = HuginnNetTcp::new(1000).with_parallel(config);
```

Each `analyze_network` / `analyze_pcap` call starts the worker threads and stops them before
returning. Both directions of a connection always go to the same worker, which keeps that
connection's state (the SYN's MSS for the SYN+ACK, uptime samples); `max_connections` applies per worker. When a worker's queue (default 1000 packets) is
full, the packet is dropped and counted rather than slowing capture down.

**When it helps:** with balanced traffic, many connections spread across the workers. In
production, parallel mode was validated on such traffic and is the recommended mode for live
capture. The benchmarks measure the cost of each stage to compare changes; their pcap is one
connection, so its parallel numbers show the dispatch cost, not the scaling
([benches](../benches/README.md#parallel-mode)).

### Statistics

```rust
let stats = analyzer.stats(); // cheap handle: clone it, read it from any thread
// ... analyze_network / analyze_pcap runs on another thread ...
println!("{}", stats.snapshot());
// tcp: packets=43 processed=43 filtered=0 errors=0 results[syn=1 syn_ack=1 mtu=1 uptime=0]
```

`stats().snapshot()` returns an `AnalyzerStats`, in sequential and parallel mode alike:

- `packets`: read from the capture; once a run has ended,
  `packets == processed + dropped + discarded`.
- `processed`, `filtered` (rejected by the filter), `errors` (processing failed).
- `results`: results sent on the channel, per kind: `syn`, `syn_ack`, `mtu`, `uptime` (client and server uptime each count once). Only packets that carry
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
    // m.name, m.unit, m.monotonic, m.value; attributes m.protocol ("tcp"),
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
use huginn_net_tcp::{HuginnNetTcp, ParallelConfig, ShutdownConfig};
use std::time::Duration;

let analyzer = HuginnNetTcp::new(1000)
    .with_parallel(ParallelConfig::new(4)?)
    .with_shutdown(ShutdownConfig {
        drain_delay: Duration::from_secs(2),
        shutdown_timeout: Duration::from_secs(5),
    });
```

A `shutdown_timeout` of zero stops at once and leaves queued packets unprocessed.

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

[TCP MTU] 1.2.3.4:1524 → 4.3.2.1:80
  Link:   DSL
  MTU:    1492

[TCP Uptime - Client] 1.2.3.4:1524 → 4.3.2.1:80
  Uptime: 0 days, 11 hrs, 16 min (modulo 198 days)
  Freq:   250.00 Hz

[TCP Uptime - Server] 4.3.2.1:80 → 1.2.3.4:1524
  Uptime: 15 days, 3 hrs, 42 min (modulo 497 days)
  Freq:   100.00 Hz
```

**Note on Uptime Estimation:** Modern operating systems (Windows 10+, Linux 4.10+, macOS 10.12+) randomize TCP timestamps for privacy, making uptime estimation unreliable. This feature works best on legacy systems, embedded devices, and network equipment.

## Huginn Net Ecosystem

This crate is part of the Huginn Net ecosystem. For multi-protocol analysis, see **[huginn-net](../huginn-net/README.md)**. For protocol-specific analysis:
- **[huginn-net-http](../huginn-net-http/README.md)** - Browser detection, HTTP/1.x & HTTP/2 fingerprinting
- **[huginn-net-tls](../huginn-net-tls/README.md)** - JA4 fingerprinting, TLS version detection

## Documentation

For complete documentation, examples, and integration guides, see the main [huginn-net README](https://github.com/biandratti/huginn-net#readme).

## License

Dual-licensed under [MIT](https://github.com/biandratti/huginn-net/blob/master/LICENSE-MIT) or [Apache 2.0](https://github.com/biandratti/huginn-net/blob/master/LICENSE-APACHE).
