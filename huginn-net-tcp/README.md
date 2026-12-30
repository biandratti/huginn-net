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
- **Same results as p0f** - Compared with p0f 3.09b on the same captures (see [the differences](#differences-from-p0f))
- **Pure Rust implementation** - No system libraries required
- **Exceptional performance** - 2.51M pps for full analysis, 115M pps packet parsing, on one core of a laptop in power-saver mode (fewer features enabled means higher throughput; see [benches](../benches/README.md))
- **Comprehensive testing** - Full unit and integration test coverage
- **Type-safe architecture** - Prevents entire classes of bugs at compile time
- **Anomalies kept** - TCP options that are cut off or declare a wrong length give the p0f quirk `bad`, and are reported in `malformed`, as sent and with their place in the layout
- **Typed observable data access** - Access to typed TCP signatures, MTU values, uptime data, and other observable signals for custom fingerprinting and analysis
- **Extensible fingerprinting** - Build custom fingerprints using typed observable data (`ObservableTcp`, `ObservableMtu`, `ObservableUptime`) without being limited to predefined p0f signatures

## Features

- **OS Fingerprinting** - Identify operating systems from TCP signatures
- **MTU Detection** - Calculate Maximum Transmission Unit from packet analysis  
- **Uptime Estimation** - Best-effort uptime calculation from TCP timestamps, as p0f does it: once per connection and side, for connections whose handshake is seen
  - ⚠️ **Limited on modern systems**: Linux 4.10+ and current macOS start the TCP timestamps at a random number, so the uptime is not the real one, and Windows does not send timestamps by default, so there is usually none
  - Works best on: Legacy systems, embedded devices, IoT hardware, and some server distributions
- **Quality Scoring** - Confidence metrics for all matches
- **Parallel Processing** - Multi-threaded worker pool for live network capture (high-throughput scenarios)
- **Sequential Mode** - Single-threaded processing (for capture files and low-resource environments)

## Quick Start

> **Note:** Live capture needs root or `CAP_NET_RAW` on Linux, root on macOS, and [Npcap](https://npcap.com) on Windows.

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
a feature strips the matching code paths and the corresponding field on
`TcpAnalysisResult`.

| Feature   | Default | What it enables                                                              |
|-----------|---------|------------------------------------------------------------------------------|
| `full`    | No      | Convenience alias for "everything this version offers" (currently `syn` + `syn-ack` + `mtu` + `uptime`). Stable across version upgrades; additions land here automatically. |
| `syn`     | No      | TCP SYN OS fingerprinting (client → server, request side)                    |
| `syn-ack` | No      | TCP SYN+ACK OS fingerprinting (server → client, response side)               |
| `mtu`     | No      | MTU of **both client and server**, from the TCP MSS option of SYN and SYN+ACK |
| `uptime`  | No      | Uptime estimation from TCP timestamps for **both client and server** sides   |
| `json`    | No      | Derives `serde::Serialize` on all output types (`TcpAnalysisResult` and its fields). Opt in explicitly: `features = ["full", "json"]`.           |

Whatever the features are, connections are followed as p0f does: a SYN or
SYN+ACK sent again is reported once. The uptime needs the whole handshake, and
is measured until a FIN, a RST, a missing packet or 30 seconds.

Common opt-in patterns:

```toml
# Everything this version offers (forward-compatible with future axes).
huginn-net-tcp = { version = "2.2.2", features = ["full"] }

# Fingerprint only clients connecting to you, no MTU/uptime.
huginn-net-tcp = { version = "2.2.2", features = ["syn"] }

# Recon: fingerprint only servers you connect to, with MTU detection.
huginn-net-tcp = { version = "2.2.2", features = ["syn-ack", "mtu"] }

# Full OS fingerprinting, no MTU/uptime.
huginn-net-tcp = { version = "2.2.2", features = ["syn", "syn-ack"] }
```

> Fields on `TcpAnalysisResult` (`syn`, `syn_ack`, `client_mtu`, `server_mtu`,
> `client_uptime`, `server_uptime`) are **gated by their respective features**; disabling a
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
    let mut analyzer = HuginnNetTcp::new(1000)?.with_matcher(matcher);

    // Optional: Configure filters (can be combined)
    let subnet_filter = SubnetFilter::new().allow("192.168.1.0/24")?;
    let filter = FilterConfig::new()
        .with_port_filter(PortFilter::new().destination(443).both_directions())
        .with_subnet_filter(subnet_filter);
    analyzer = analyzer.with_filter(filter);

    let (sender, receiver) = mpsc::channel::<TcpAnalysisResult>();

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
        if let Some(syn) = result.syn { println!("{syn}"); }
        if let Some(syn_ack) = result.syn_ack { println!("{syn_ack}"); }
        if let Some(client_mtu) = result.client_mtu { println!("{client_mtu}"); }
        if let Some(server_mtu) = result.server_mtu { println!("{server_mtu}"); }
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
    let mut analyzer = HuginnNetTcp::new(1000)?;

    let (sender, receiver) = mpsc::channel::<TcpAnalysisResult>();

    std::thread::spawn(move || {
        if let Err(e) = analyzer.analyze_network("eth0", sender, None) {
            eprintln!("Analysis error: {e}");
        }
    });

    for result in receiver {
        if let Some(syn) = result.syn { println!("{syn}"); }
        if let Some(syn_ack) = result.syn_ack { println!("{syn_ack}"); }
        if let Some(client_mtu) = result.client_mtu { println!("{client_mtu}"); }
        if let Some(server_mtu) = result.server_mtu { println!("{server_mtu}"); }
        if let Some(client_uptime) = result.client_uptime { println!("{client_uptime}"); }
        if let Some(server_uptime) = result.server_uptime { println!("{server_uptime}"); }
    }

    Ok(())
}
```

For a complete working example with signal handling, error management, and CLI options, see [`examples/cli-tcp.rs`](../examples/cli-tcp.rs).

### Capture formats

`analyze_file` reads pcap and pcapng files, the format of Wireshark. The file says what comes before each IP packet: Ethernet, with or without VLAN tags, nothing (WireGuard, `tun`), BSD/macOS loopback, or `tcpdump -i any` (Linux cooked, v1 and v2). `analyze_file` returns an error for any other, such as Wi-Fi in monitor mode. `analyze_network` reads any interface on Linux; Ethernet, Wi-Fi, loopback and tunnels on macOS; Ethernet and Wi-Fi on other systems.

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
let analyzer = HuginnNetTcp::new(1000)?.with_parallel(config);
```

Each `analyze_network` / `analyze_file` call starts the worker threads and stops them before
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
let stats = analyzer.stats(); // clone it and read it from any thread
// ... analyze_network / analyze_file runs ...
println!("{}", stats.snapshot());
// tcp: packets=43 ignored=0 processed=43 filtered=0 errors=0 evicted=0 results[syn=1 syn_ack=1 client_mtu=1 server_mtu=1 client_uptime=1 server_uptime=1]
```

The snapshot counts packets (`ignored`: not TCP, `processed`, `filtered`, `errors`) and the results
sent, per kind. In parallel mode it also has the pool: `dispatched`, `dropped` (queue full) and
`discarded` (left in the queue at shutdown). To export them to Prometheus or OpenTelemetry, use
`snapshot().metrics()`; `metrics::CATALOG` lists every metric.

`evicted`: connections dropped for lack of room. If it grows, raise `max_connections`.

### Stopping

```rust
use huginn_net_tcp::{HuginnNetTcp, ParallelConfig, ShutdownConfig};
use std::time::Duration;

let analyzer = HuginnNetTcp::new(1000)?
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
  Uptime: 15 days, 3 hrs, 42 min (modulo 497 days)
  Freq:   100.00 Hz
```

**Note on Uptime Estimation:** Linux 4.10+ and current macOS start the TCP timestamps at a random number: the clock advances at the right speed, but the uptime shown is not the real one. Windows does not send timestamps by default, so there is usually no uptime. This feature works best on legacy systems, embedded devices, and network equipment. `Freq` is the measured clock of the host, from the capture time of two packets that may be only 25 ms apart: network delays change it, and the uptime with it.

### Differences from p0f

Signatures, MTU, uptime and the way connections are followed are the ones of
p0f 3.09b, and were compared with it on the same captures. These differences are
on purpose:

| | p0f | huginn-net-tcp |
|---|---|---|
| Uptime: a packet is compared with | the last SYN or SYN+ACK of the host, also from another connection | the SYN or SYN+ACK of its own connection, because current systems can start each connection at a random number (RFC 7323, sections 5.4 and 7.1) |
| Connections that are not HTTP, such as TLS, or whose HTTP was already read | no longer followed, so mostly without uptime | followed, with uptime |
| SYN+ACK without its SYN | ignored | signature and MTU, without uptime: the capture may only have one direction |
| SYN of NMap | no MTU | MTU |
| IPv6 packet with extension headers (RFC 8200) | ignored | read, with their length in `olen` |
| Packet without a length, captured before the network card splits it | ignored | read |
| MTU above 65535 | reported | not reported |
| TCP options | stops after 24 and reports the quirk `bad`; `opt+` skips the last byte | all are read; `opt+` counts the last byte too |
| Signature for IPv4 only (`4:...`) | also matched with IPv6 packets | only with IPv4 packets, as the format says |
| Distance of a packet close to the signature of a tool, such as NMap, that is not reported | 0 | guessed from the TTL, as for any unknown packet |
| Signature with a TTL such as `64-` | its length of IP options is read wrong if it is not 0 | read as it is written |
| Quirk `ack+` | checks one bit of the number, so some are missed | any number that is not 0 |
| Connections older than 30 seconds | looked for every 50 packets | no longer followed after exactly 30 seconds |

The uptime of a connection that ends right after its handshake is sometimes
reported by p0f only, from an earlier connection of the same host.

## Huginn Net Ecosystem

This crate is part of the Huginn Net ecosystem. For multi-protocol analysis, see **[huginn-net](../huginn-net/README.md)**. For protocol-specific analysis:
- **[huginn-net-http](../huginn-net-http/README.md)** - Browser detection, HTTP/1.x & HTTP/2 fingerprinting
- **[huginn-net-tls](../huginn-net-tls/README.md)** - JA4 fingerprinting, TLS version detection

## Documentation

For complete documentation, examples, and integration guides, see the main [huginn-net README](https://github.com/biandratti/huginn-net#readme).

## License

Dual-licensed under [MIT](https://github.com/biandratti/huginn-net/blob/master/LICENSE-MIT) or [Apache 2.0](https://github.com/biandratti/huginn-net/blob/master/LICENSE-APACHE).
