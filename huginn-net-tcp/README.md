<div align="center">
  <img src="https://raw.githubusercontent.com/biandratti/huginn-net/master/huginn-net.png" alt="Huginn Net Logo" width="150"/>
  
  # huginn-net-tcp

  [![docs](https://docs.rs/huginn-net-tcp/badge.svg)](https://docs.rs/huginn-net-tcp)
  [![crates.io](https://img.shields.io/crates/v/huginn-net-tcp.svg)](https://crates.io/crates/huginn-net-tcp)
  [![Downloads](https://img.shields.io/crates/d/huginn-net-tcp.svg)](https://crates.io/crates/huginn-net-tcp)
  [![License](https://img.shields.io/badge/license-MIT%2FApache--2.0-blue.svg)](https://github.com/biandratti/huginn-net#license)
  [![CI](https://github.com/biandratti/huginn-net/actions/workflows/ci.yml/badge.svg?branch=master)](https://github.com/biandratti/huginn-net/actions/workflows/ci.yml)
  [![Security](https://github.com/biandratti/huginn-net/actions/workflows/audit.yml/badge.svg?branch=master)](https://github.com/biandratti/huginn-net/actions/workflows/audit.yml)
  [![Pure Rust](https://img.shields.io/badge/pure-Rust-brightgreen.svg)](https://deps.rs/repo/github/biandratti/huginn-net)
  [![MSRV](https://img.shields.io/crates/msrv/huginn-net-tcp.svg)](https://crates.io/crates/huginn-net-tcp)

  **TCP fingerprinting and OS detection for Huginn Net.**
</div>

## Overview

This crate provides TCP-based passive fingerprinting capabilities using p0f-style signatures. It analyzes TCP SYN/SYN+ACK packets to identify operating systems, calculate MTU, and estimate system uptime.

### Why choose huginn-net-tcp?

- **No third-party tools** - No tshark, wireshark, or external tools required
- **Same results as p0f** - Compared with p0f 3.09b on the same captures (see [the differences](https://github.com/biandratti/huginn-net/blob/master/TECHNICAL.md#differences-from-p0f))
- **Pure Rust implementation** - No system libraries required
- **High performance** - 406K packets/s on 4 workers with more than 99% of the fingerprints, in live capture on a Linux laptop ([benches](https://github.com/biandratti/huginn-net/blob/master/benches/README.md))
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
- **Parallel Processing** - Several threads for live network capture (high-throughput scenarios)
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

For a complete working example with signal handling, error management, and CLI options, see [`examples/cli-tcp.rs`](https://github.com/biandratti/huginn-net/blob/master/examples/cli-tcp.rs).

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

All filters support both Allow (allowlist) and Deny (denylist) modes. See the [filter documentation](https://docs.rs/huginn-net-tcp/latest/huginn_net_tcp/filter/index.html) for complete details.

### Parallel mode

```rust
use huginn_net_tcp::HuginnNetTcp;

let analyzer = HuginnNetTcp::new(1000)?.with_parallel(4)?; // 4 workers
```

Each `analyze_network` / `analyze_file` call starts the worker threads and stops them before
returning. Both directions of a connection always go to the same worker, which keeps that
connection's state (the SYN's MSS for the SYN+ACK, uptime samples); `max_connections` applies per worker.

> **In production, use Linux for live capture.** It is the only system where the workers read in parallel, and
> where the packets that the system drops are counted.

**Live capture on Linux:** each worker reads its own packets from the interface, and the kernel
(`PACKET_FANOUT`) gives it all those of its connections. With IPv6, use Linux 6.6 or later: before, the two
directions of a connection can go to different workers.

**Files, and live capture on other systems:** one thread reads the packets and queues them to the
workers. If a worker is late, the reader waits for it: no packet is lost between them.

**When it helps:** in live capture on Linux with many connections: 8 workers process about 3 times more packets
per second than sequential mode. On macOS and Windows, and with files, use sequential mode: it is faster,
because handing a packet to a worker costs more than processing it
([benches](https://github.com/biandratti/huginn-net/blob/master/benches/README-TCP.md)).

### Metrics

```rust
let stats = analyzer.stats(); // clone it and read it from any thread
// ... analyze_network / analyze_file runs ...
println!("{}", stats.snapshot());
// tcp: packets=43 ignored=0 processed=43 filtered=0 errors=0 dropped=0 repeated=0 evicted=0 results[syn=1 syn_ack=1 client_mtu=1 server_mtu=1 client_uptime=1 server_uptime=1]
```

The snapshot counts packets (`ignored`: not TCP, `processed`, `filtered`, `errors`) and the results
sent, per kind. In parallel mode, `workers` has the same for each worker. To export them to Prometheus or
OpenTelemetry, use `snapshot().metrics()`; `metrics::CATALOG` lists every metric.

- `dropped`: see [Lost packets](#lost-packets).
- `evicted`: connections dropped for lack of room. If it grows, raise `max_connections`.
- `repeated`: copies of a SYN or SYN+ACK, which are not reported again.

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
use huginn_net_tcp::HuginnNetTcp;
use std::time::Duration;

let analyzer = HuginnNetTcp::new(1000)?.with_drain_delay(Duration::from_secs(2));
```

After the cancel signal, the capture goes on for this time (default 0), so open connections can finish.
What was read is always processed before `analyze_*` returns.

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

## Huginn Net Ecosystem

This crate is part of the Huginn Net ecosystem. For multi-protocol analysis, see **[huginn-net](https://github.com/biandratti/huginn-net/blob/master/huginn-net/README.md)**. For protocol-specific analysis:
- **[huginn-net-http](https://github.com/biandratti/huginn-net/blob/master/huginn-net-http/README.md)** - Browser detection, HTTP/1.x & HTTP/2 fingerprinting
- **[huginn-net-tls](https://github.com/biandratti/huginn-net/blob/master/huginn-net-tls/README.md)** - JA4 fingerprinting, TLS version detection

## Documentation

For complete documentation, examples, and integration guides, see the main [huginn-net README](https://github.com/biandratti/huginn-net#readme).

## License

Dual-licensed under [MIT](https://github.com/biandratti/huginn-net/blob/master/LICENSE-MIT) or [Apache 2.0](https://github.com/biandratti/huginn-net/blob/master/LICENSE-APACHE).
