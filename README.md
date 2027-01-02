<div align="center">
  <img src="huginn-net.png" alt="Huginn Net Logo" width="200"/>
  
  # Huginn Net - Multi-Protocol Passive Fingerprinting

  [![docs](https://docs.rs/huginn-net/badge.svg)](https://docs.rs/huginn-net)
  [![License](https://img.shields.io/badge/license-MIT%2FApache--2.0-blue.svg)](https://github.com/biandratti/huginn-net#license)
  [![CI](https://github.com/biandratti/huginn-net/actions/workflows/ci.yml/badge.svg?branch=master)](https://github.com/biandratti/huginn-net/actions/workflows/ci.yml)
  [![Security](https://github.com/biandratti/huginn-net/actions/workflows/audit.yml/badge.svg?branch=master)](https://github.com/biandratti/huginn-net/actions/workflows/audit.yml)
  [![Pure Rust](https://img.shields.io/badge/pure-Rust-brightgreen.svg)](https://deps.rs/repo/github/biandratti/huginn-net)
  [![MSRV](https://img.shields.io/crates/msrv/huginn-net.svg)](https://crates.io/crates/huginn-net)
  [![codecov](https://codecov.io/github/biandratti/huginn-net/graph/badge.svg?token=ZPZKFIR4YL)](https://codecov.io/github/biandratti/huginn-net)
  [![huginn-net](https://img.shields.io/crates/d/huginn-net.svg?label=huginn-net)](https://crates.io/crates/huginn-net)
  [![huginn-net-db](https://img.shields.io/crates/d/huginn-net-db.svg?label=huginn-net-db)](https://crates.io/crates/huginn-net-db)
  [![huginn-net-tcp](https://img.shields.io/crates/d/huginn-net-tcp.svg?label=huginn-net-tcp)](https://crates.io/crates/huginn-net-tcp)
  [![huginn-net-http](https://img.shields.io/crates/d/huginn-net-http.svg?label=huginn-net-http)](https://crates.io/crates/huginn-net-http)
  [![huginn-net-tls](https://img.shields.io/crates/d/huginn-net-tls.svg?label=huginn-net-tls)](https://crates.io/crates/huginn-net-tls)

  <h2><a href="https://huginn-proxy.duckdns.org/">Live demo</a></h2>
  <br>
  <img src="scripts/demo.gif" alt="Huginn Net CLI analyzing live traffic" width="100%"/>
</div>

**Huginn Net fingerprints TCP, HTTP, and TLS traffic passively.** It parses each packet directly in Rust and processes flows in parallel, at high throughput. Built on open specifications: p0f v3 for TCP, FoxIO's JA4 for TLS, and the Akamai HTTP/2 fingerprint. Signature databases are open source and community-driven. Numbers are in [Performance](#performance).

#### What is Passive Traffic Fingerprinting?
Passive fingerprinting infers information about remote hosts without sending any probes. By analyzing TCP/IP packets and TLS handshakes, Huginn Net identifies:

- **Operating Systems** - Using p0f-inspired TCP fingerprinting to identify OS type, version, and network stack
- **Applications & Browsers** - Using HTTP headers and JA4 TLS client fingerprinting for precise application identification
- **Network Infrastructure** - Detecting intermediary devices, proxies, and load balancers
- **Client Capabilities** - TLS versions, cipher suites, and supported extensions

### Fingerprints by protocol

| Protocol | What Huginn Net extracts |
|----------|--------------------------|
| **TLS** | JA4 (FoxIO) and a stable signature |
| **HTTP** | HTTP/1 headers (User-Agent, language) and HTTP/2 (Akamai) |
| **TCP** | OS fingerprint, p0f-style |

Only TCP traffic is read. UDP, including QUIC and HTTP/3, is counted as `ignored`.

What each fingerprint is based on, its RFCs, and what happens with data that is not valid: [TECHNICAL.md](TECHNICAL.md).


## Crates

- [huginn-net](huginn-net/README.md): TCP, HTTP, and TLS together
- [huginn-net-tcp](huginn-net-tcp/README.md): TCP SYN and SYN+ACK fingerprints, MTU, uptime
- [huginn-net-http](huginn-net-http/README.md): HTTP/1 and HTTP/2 signatures, plus a standalone Akamai HTTP/2 parser
- [huginn-net-tls](huginn-net-tls/README.md): JA4 and stable JA4_s1 / JA4_s1r signatures
- [huginn-net-db](huginn-net-db/README.md): match TCP and HTTP fingerprints against p0f signatures

## 🚀 Quick Start

> **Note:** Live capture needs root or `CAP_NET_RAW` on Linux, root on macOS, and [Npcap](https://npcap.com) on Windows.

### Try it on Linux

```bash
# A larger buffer, 8 MB until the next reboot: the default one loses packets
sudo sysctl -w net.core.rmem_default=8388608

cargo build --release --example cli -p huginn-net --features full
sudo ./target/release/examples/cli live parallel -i <INTERFACE> -w 4
```

More about the buffer in [lost packets](huginn-net/README.md#lost-packets).

### Choose Your Approach

**For multi-protocol analysis:**
```toml
[dependencies]
huginn-net = "3.0.0-rc.1"  # Complete analysis suite
```

**For specific protocols:**
```toml
[dependencies]
huginn-net-tcp = "3.0.0-rc.1"   # TCP/OS fingerprinting only
huginn-net-http = "3.0.0-rc.1"  # HTTP analysis only
huginn-net-tls = "3.0.0-rc.1"   # TLS/JA4 analysis only
huginn-net-db = { version = "3.0.0-rc.1", features = ["tcp", "http"] }  # signature matching for TCP/HTTP (not needed for TLS)
```

### Usage & Examples

For detailed usage examples, installation guides, and complete code samples:

**📖 [Complete Usage Guide - huginn-net module](huginn-net/README.md)**

**📚 [Examples & Tutorials](examples/README.md)** - Working examples with:
- **Three sources**, analyzed in the same way:
  - **Live**: a network interface, through [`pnet`](https://crates.io/crates/pnet)
  - **pcap** files, through [`pcap-file`](https://crates.io/crates/pcap-file)
  - **pcapng** files, the format of Wireshark, also through `pcap-file`
- **One example per protocol**: TCP, HTTP and TLS, and one with all of them

## Performance

Huginn-net is production-ready. On a Linux laptop, 4 workers read 813K packets/s of TCP or HTTP/1 (10 Gbps with full-size packets) with more than 99% of the fingerprints, and 8 workers do it with the three protocols on. It spreads connections across parallel workers, and adds no overhead from parsers or matchers you do not enable.

Unlike p0f, a single-threaded program, huginn-net is a **modular Rust library** with built-in parallel processing. Cargo feature flags eliminate unused parsers at compile time, so you only pay for what you actually use, and on Linux throughput grows with the cores, because each worker reads the interface by itself. On macOS and Windows one thread reads for all the workers, and only TLS gets faster.

> **In production, use Linux for live capture.** It is the only system where the workers read in parallel, and where the packets that the system drops are counted.

See [benches/README.md](benches/README.md) for the numbers, and how they were measured.

## What It Recognizes

Names come from the p0f database, [`p0f.fp`](huginn-net-db/config/p0f.fp). You can add your own signatures.

| From | Names |
|---|---|
| TCP | Windows (XP to 10), Linux, Android, macOS, iOS, FreeBSD, OpenBSD, Solaris, NMap scans |
| MTU | Ethernet, DSL, tunnels and VPNs, loopback |
| HTTP request | Firefox, Chrome, Safari, Opera, Internet Explorer, curl, wget, web crawlers |
| HTTP response | Apache, nginx, IIS, lighttpd |

The HTTP signatures are for plain HTTP/1 and mostly old versions. For current browsers use JA4 or Akamai:
they give a fingerprint to compare, not a name.

## Advanced Features

### Multi-Protocol Support
- **TCP SYN/SYN+ACK** fingerprinting for OS detection
- **HTTP Request/Response** analysis for application identification
- **HTTP/2 Akamai fingerprinting** extracts SETTINGS, WINDOW_UPDATE, PRIORITY, and pseudo-header order; used by huginn-proxy to inject fingerprints as HTTP headers
- **TLS ClientHello** analysis with JA4 fingerprinting for client identification, including the stable variant [`JA4_s1` / `JA4_rs1`](huginn-net-tls/JA4S1.md)
- **MTU Discovery** for link type detection
- **Uptime Estimation** from TCP timestamps (limited accuracy on modern systems)
- **Custom Signature Databases** - bring your own signatures or contribute to the shared database

### Packet Filtering

Optional packet filtering by port and/or IP address for improved performance. Filters are applied before full packet parsing, reducing CPU overhead. Available across all crates. See [Examples & Tutorials](examples/README.md) for usage.

### Matching Quality

A match is one of three tiers. Each signature field is a pass/fail gate, so a failing field drops the candidate.

- **Specific**: exact fit on a named product or OS
- **Generic**: exact fit on a catch-all signature
- **Fuzzy**: TCP only, after a documented tolerance

**NotMatched** means the matcher ran and nothing fit. **Disabled** means no matcher was attached. HTTP stays on the exact tiers. A larger database labels more traffic; the tier of one observation stays the same.

Scores, fuzzy reasons, and TCP `params` are in [Reading match results](huginn-net-db/README.md#reading-match-results).

## Companion: huginn-proxy

**[huginn-proxy](https://github.com/biandratti/huginn-proxy)**: High-performance reverse proxy forwarding TLS (JA4), HTTP/2 (Akamai), and TCP-SYN (eBPF-powered) fingerprints as HTTP headers.

Routes incoming connections to backend services while passively extracting TLS (JA4), HTTP/2 (Akamai), and TCP SYN (p0f-style) fingerprints and injecting them as headers. TCP SYN fingerprinting runs via an XDP/TC eBPF program.

## 🤝 Contributing

We welcome contributions! Please see our [Contributing Guide](CONTRIBUTING.md) for detailed information on how to get started.

## Next Milestones
-  **UDP support** - Only TCP is read today. First use: JA4 over QUIC (HTTP/3) and DTLS.
-  **Database quality** - Keep improving `p0f.fp`: coverage, signature quality, and community contributions.
-  **SSH / DNS / DHCP** - Planned as a separate crate, not part of this TCP/HTTP/TLS library. Same idea (passive fingerprints), different protocols.

## 📄 License

Dual-licensed under [MIT](LICENSE-MIT) or [Apache 2.0](LICENSE-APACHE).

### Attribution

`huginn-net` is an independent Rust implementation inspired by p0f, JA4, and the Akamai HTTP/2 fingerprint. The stable TLS signature (`JA4_s1`) comes from Huginn's own research.

- **p0f v3** ([spec](https://lcamtuf.coredump.cx/p0f3/README)): TCP SYN fingerprinting follows the p0f v3 specification by Michal Zalewski.
- **JA4** ([spec](https://github.com/FoxIO-LLC/ja4)): TLS fingerprinting follows the JA4 specification by FoxIO, LLC (BSD 3-Clause). The first version was based on FoxIO's JA4 code; no JA4+ components (FoxIO License 1.1) are included. Copyright (c) 2023, FoxIO, LLC.
- **Akamai HTTP/2** ([spec](https://www.blackhat.com/docs/eu-17/materials/eu-17-Shuster-Passive-Fingerprinting-Of-HTTP2-Clients-wp.pdf)): HTTP/2 fingerprinting follows the Blackhat EU 2017 specification.
