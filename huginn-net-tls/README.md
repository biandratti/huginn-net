<div align="center">
  <img src="https://raw.githubusercontent.com/biandratti/huginn-net/master/huginn-net.png" alt="Huginn Net Logo" width="150"/>
  
  # huginn-net-tls

  [![docs](https://docs.rs/huginn-net-tls/badge.svg)](https://docs.rs/huginn-net-tls)
  [![crates.io](https://img.shields.io/crates/v/huginn-net-tls.svg)](https://crates.io/crates/huginn-net-tls)
  [![Downloads](https://img.shields.io/crates/d/huginn-net-tls.svg)](https://crates.io/crates/huginn-net-tls)
  [![License](https://img.shields.io/badge/license-MIT%2FApache--2.0-blue.svg)](https://github.com/biandratti/huginn-net#license)
  [![CI](https://github.com/biandratti/huginn-net/actions/workflows/ci.yml/badge.svg?branch=master)](https://github.com/biandratti/huginn-net/actions/workflows/ci.yml)
  [![Security](https://github.com/biandratti/huginn-net/actions/workflows/audit.yml/badge.svg?branch=master)](https://github.com/biandratti/huginn-net/actions/workflows/audit.yml)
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
- **High performance** - 89K pps full JA4 analysis, 68M pps TLS detection, on one core of a laptop in power-saver mode; parallel mode spreads concurrent flows across cores (see [benches](https://github.com/biandratti/huginn-net/blob/master/benches/README.md))
- **Parallel processing** - Several threads, each one with its connections
- **Anomalies kept** - A `server_name`, `supported_groups` or `ec_point_formats` extension that cannot be read does not change the JA4, and is reported in `malformed`, as sent and with its place among the extensions
- **Type-safe architecture** - Prevents entire classes of bugs at compile time
- **Typed observable data access** - Access to typed TLS extensions, cipher suites, SNI, ALPN, and other observable signals for custom fingerprinting and analysis
- **Extensible fingerprinting** - Build custom fingerprints using typed observable data (`ObservableTlsClient`) without being limited to predefined JA4 fingerprints

## Features

- **JA4 Fingerprinting** - Official JA4 for TLS ClientHello on TCP (`t` prefix). QUIC (`q`) and DTLS are on the roadmap.
- **TLS Version Support** - TLS 1.0, 1.1, 1.2, 1.3, and SSL 3.0/2.0
- **GREASE Filtering** - GREASE ignored in ciphers, extension types, signature algorithms, and curves (RFC 8701 / FoxIO JA4)
- **SNI & ALPN** - Server Name Indication and ALPN parsing
- **Extension Analysis** - Comprehensive TLS extension parsing
- **Parallel Processing** - Several threads for live network capture (high-throughput scenarios)
- **Sequential Mode** - Single-threaded processing (for capture files and low-resource environments)

## Quick Start

> **Note:** Live capture needs root or `CAP_NET_RAW` on Linux, root on macOS, and [Npcap](https://npcap.com) on Windows.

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
| `stable-v1` | No      | Adds `JA4_s1` / `JA4_rs1`: official JA4 minus `S1_SESSION_EXTENSIONS`, so resumption does not split the key. Widen the list per Hello with `ClientHello::generate_ja4_stable_v1_excluding`, or for the whole analyzer with `HuginnNetTls::with_s1_excluded_extensions`. |
| `json`      | No      | Derives `serde::Serialize` on all output types (`TlsClientOutput`). Opt in explicitly: `features = ["full", "json"]`. |

Cherry-pick `stable-v1` directly when you only want the stable JA4 variant:

```toml
[dependencies]
huginn-net-tls = { version = "2.2.2", features = ["stable-v1"] }
```

When `stable-v1` is enabled (included by the `full` alias), `ObservableTlsClient` gains a `ja4_stable_v1: Ja4` field and output includes two extra lines:

```text
  JA4_s1:  t13d0708h2_ed7cf3b2e3d4_49cf42c5a352
  JA4_rs1: t13d0708h2_002f,0035,009c,009d,1301,1302,1303_000a,000b,000d,0012,002b,0033
```

How the list is built and what s1 does (and does not) guarantee:
[`JA4S1.md`](https://github.com/biandratti/huginn-net/blob/master/huginn-net-tls/JA4S1.md).

### Basic Usage

```rust
use huginn_net_tls::{FilterConfig, HuginnNetTls, PortFilter, SubnetFilter, TlsClientOutput};
use std::sync::mpsc;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Create analyzer
    let mut analyzer = HuginnNetTls::new(1000)?;
    
    // Optional: Configure filters (can be combined)
    let subnet_filter = SubnetFilter::new().allow("192.168.1.0/24")?;
    let filter = FilterConfig::new()
        .with_port_filter(PortFilter::new().destination(443))
        .with_subnet_filter(subnet_filter);
    analyzer = analyzer.with_filter(filter);
    // Optional: widen JA4_s1 (stable-v1). Empty excluded is the canonical list.
    // analyzer = analyzer.with_s1_excluded_extensions([0xbeef]);
    
    let (sender, receiver) = mpsc::channel::<TlsClientOutput>();
    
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
    
    for tls in receiver {
        println!("{tls}");
    }
    
    Ok(())
}
```

For a complete working example with signal handling, error management, and CLI options, see [`examples/cli-tls.rs`](https://github.com/biandratti/huginn-net/blob/master/examples/cli-tls.rs).

### Errors

A packet or message that cannot be read does not stop the analyzer: it counts in `errors` of the
[metrics](#metrics), and the next one is read. `analyze_network` and `analyze_file` return an
error if the capture itself fails, such as an unknown interface or a truncated file. Each case is in
[TECHNICAL.md](https://github.com/biandratti/huginn-net/blob/master/TECHNICAL.md).

### Only the parser

If you have the bytes of the connection yourself, for example in a proxy, pass them from the start:

```rust
use huginn_net_tls::{Parsed, parse_tls_client_hello};

if let Parsed::Complete(parsed) = parse_tls_client_hello(&data)? {
    println!("{} {:?}", parsed.ja4, parsed.client_hello.sni);
}
```

`Parsed::Incomplete` means that more bytes are needed. `TlsClientHelloReader::add_bytes` gives the
same answers and keeps the bytes for you.

### Capture formats

`analyze_file` reads pcap and pcapng files, the format of Wireshark. The file says what comes before each IP packet: Ethernet, with or without VLAN tags, nothing (WireGuard, `tun`), BSD/macOS loopback, or `tcpdump -i any` (Linux cooked, v1 and v2). `analyze_file` returns an error for any other, such as Wi-Fi in monitor mode. `analyze_network` reads any interface on Linux; Ethernet, Wi-Fi, loopback and tunnels on macOS; Ethernet and Wi-Fi on other systems.

### Filtering

The library supports packet filtering to reduce processing overhead and focus on specific traffic. Filters can be combined using AND logic (all conditions must match):

**Filter Types:**
- **Port Filter**: Filter by TCP source/destination ports (supports single ports, lists, and ranges)
- **IP Filter**: Filter by specific IPv4/IPv6 addresses (supports source-only, destination-only, or both)
- **Subnet Filter**: Filter by CIDR subnets (supports IPv4 and IPv6)

All filters support both Allow (allowlist) and Deny (denylist) modes. See the [filter documentation](https://docs.rs/huginn-net-tls/latest/huginn_net_tls/filter/index.html) for complete details.

### Parallel mode

```rust
use huginn_net_tls::HuginnNetTls;

let analyzer = HuginnNetTls::new(1000)?.with_parallel(4)?; // 4 workers
```

Each `analyze_network` / `analyze_file` call starts the worker threads and stops them before
returning. Both directions of a connection always go to the same worker, which keeps the
ClientHello reassembly state; `max_connections` applies per worker.

**Live capture on Linux:** each worker reads its own packets from the interface, and the kernel
(`PACKET_FANOUT`) gives it all those of its connections. With IPv6, use Linux 6.6 or later: before, the two
directions of a connection can go to different workers.

**Files, and live capture on other systems:** one thread reads the packets and queues them to the
workers. If a worker is late, the reader waits for it: no packet is lost between them.

**When it helps:** in live capture on Linux with many connections, where it is the recommended mode. In
the benchmarks, it read from 1.5 to 1.9x the packets of sequential mode with 2 workers, from 2.5 to 3.3x
with 4, and from 4 to 4.8x with 8. With a file it also helps, as a ClientHello takes long to process: about
3x with 8 workers
([benches](https://github.com/biandratti/huginn-net/blob/master/benches/README.md#live-capture)).

### Metrics

```rust
let stats = analyzer.stats(); // clone it and read it from any thread
// ... analyze_network / analyze_file runs ...
println!("{}", stats.snapshot());
// tls: packets=37 ignored=0 processed=37 filtered=0 errors=0 dropped=0 evicted=0 incomplete=0 results[client_hello=1]
```

The snapshot counts packets (`ignored`: not TCP, `processed`, `filtered`, `errors`) and the results
sent, per kind. In parallel mode, `workers` has the same for each worker. To export them to Prometheus or
OpenTelemetry, use `snapshot().metrics()`; `metrics::CATALOG` lists every metric.

- `dropped`: see [Lost packets](#lost-packets).
- `evicted`: connections dropped for lack of room. If it grows, raise `max_connections`.
- `incomplete`: ClientHellos that started to arrive, but whose connection ended before they were
  complete, or the capture did.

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
use huginn_net_tls::HuginnNetTls;
use std::time::Duration;

let analyzer = HuginnNetTls::new(1000)?.with_drain_delay(Duration::from_secs(2));
```

After the cancel signal, the capture goes on for this time (default 0), so open connections can finish.
What was read is always processed before `analyze_*` returns.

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

This crate is part of the Huginn Net ecosystem. For multi-protocol analysis, see **[huginn-net](https://github.com/biandratti/huginn-net/blob/master/huginn-net/README.md)**. For protocol-specific analysis:
- **[huginn-net-tcp](https://github.com/biandratti/huginn-net/blob/master/huginn-net-tcp/README.md)** - OS fingerprinting, MTU detection, uptime estimation
- **[huginn-net-http](https://github.com/biandratti/huginn-net/blob/master/huginn-net-http/README.md)** - Browser detection, HTTP/1.x & HTTP/2 fingerprinting

## Documentation

For complete documentation, examples, and JA4 specification details, see the main [huginn-net README](https://github.com/biandratti/huginn-net#readme).

## Attribution

This implementation follows the [JA4 specification by FoxIO, LLC](https://github.com/FoxIO-LLC/ja4) for TLS ClientHello on TCP. QUIC and DTLS from that spec are on the roadmap. JA4 methodology and specification are Copyright (c) 2023, FoxIO, LLC.

ntop's [Is JA4 Now Obsolete?](https://www.ntop.org/is-ja4-now-obsolete/) describes the session-split problem (fresh vs resumed ClientHello). Huginn's answer is `JA4_s1` / `JA4_rs1` (`stable-v1`); see [`JA4S1.md`](https://github.com/biandratti/huginn-net/blob/master/huginn-net-tls/JA4S1.md).

## License

Dual-licensed under [MIT](https://github.com/biandratti/huginn-net/blob/master/LICENSE-MIT) or [Apache 2.0](https://github.com/biandratti/huginn-net/blob/master/LICENSE-APACHE).