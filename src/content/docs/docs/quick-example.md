---
title: Quick example in Rust
description: Short Rust programs to fingerprint TCP, HTTP and TLS traffic from an interface or a pcap file, with one analyzer or only the crate that you need.
---

Short programs for each crate. Live capture needs root or `CAP_NET_RAW` on Linux, root on macOS, and [Npcap](https://npcap.com) on Windows.

Coming from 2.2? See the [migration guide](https://github.com/biandratti/huginn-net/blob/master/MIGRATION.md).

## Try it without code

```bash
git clone https://github.com/biandratti/huginn-net && cd huginn-net
cargo build --release --example cli -p huginn-net --features full

sudo ./target/release/examples/cli live parallel -i <INTERFACE> -w 4
./target/release/examples/cli file -f <CAPTURE_FILE>
```

There is one for each protocol too: [examples](https://github.com/biandratti/huginn-net/blob/master/examples/README.md).

## TCP, HTTP, and TLS

`full` is every fingerprint, and the database.

```toml
[dependencies]
huginn-net = { version = "{{huginn-net}}", features = ["full"] }
```

```rust
use huginn_net::{Database, FingerprintResult, HuginnNet};
use std::sync::{Arc, mpsc};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // At most 1000 connections at once
    let mut analyzer = HuginnNet::new(1000)?
        .with_database(Arc::new(Database::load_default()?));

    let (sender, receiver) = mpsc::channel::<FingerprintResult>();
    std::thread::spawn(move || {
        // Or a pcap or pcapng file: analyzer.analyze_file("traffic.pcap", sender, None)
        if let Err(e) = analyzer.analyze_network("eth0", sender, None) {
            eprintln!("Analysis error: {e}");
        }
    });

    for result in receiver {
        if let Some(tcp_syn)           = result.tcp_syn           { println!("{tcp_syn}"); }
        if let Some(tcp_syn_ack)       = result.tcp_syn_ack       { println!("{tcp_syn_ack}"); }
        if let Some(tcp_client_mtu)    = result.tcp_client_mtu    { println!("{tcp_client_mtu}"); }
        if let Some(tcp_server_mtu)    = result.tcp_server_mtu    { println!("{tcp_server_mtu}"); }
        if let Some(tcp_client_uptime) = result.tcp_client_uptime { println!("{tcp_client_uptime}"); }
        if let Some(tcp_server_uptime) = result.tcp_server_uptime { println!("{tcp_server_uptime}"); }
        for http_request in result.http_requests                  { println!("{http_request}"); }
        if let Some(http_response)     = result.http_response     { println!("{http_response}"); }
        if let Some(tls_client)        = result.tls_client        { println!("{tls_client}"); }
    }

    Ok(())
}
```

- To use several threads, add `.with_parallel(4)?`. See [Live capture and files](../capture/#parallel-mode).
- To leave out a protocol, add `.with_config(AnalysisConfig { tls_enabled: false, ..Default::default() })?`.

### Only what you need

Each feature adds its field to `FingerprintResult`. What is off is not compiled.

```toml
[dependencies]
huginn-net = { version = "{{huginn-net}}", features = [
    "db", "tcp-syn", "http-p0f-request", "http-p0f-response",
] }
```

Add `json` to serialize the results with `serde_json`. It is not in `full`:

```toml
huginn-net = { version = "{{huginn-net}}", features = ["full", "json"] }
```

### Without the database

Leave out the feature `db` and `with_database`. The signatures and JA4 are the same, without OS, browser or server names.

```toml
[dependencies]
huginn-net = { version = "{{huginn-net}}", features = ["tcp-syn", "tls-stable-v1"] }
```

```rust
use huginn_net::{FingerprintResult, HuginnNet};
use std::sync::mpsc;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut analyzer = HuginnNet::new(1000)?;

    let (sender, receiver) = mpsc::channel::<FingerprintResult>();
    std::thread::spawn(move || {
        if let Err(e) = analyzer.analyze_network("eth0", sender, None) {
            eprintln!("Analysis error: {e}");
        }
    });

    for result in receiver {
        if let Some(tcp_syn)    = result.tcp_syn    { println!("{tcp_syn}"); }
        if let Some(tls_client) = result.tls_client { println!("{tls_client}"); }
    }

    Ok(())
}
```

## TCP (`huginn-net-tcp`)

OS names need `huginn-net-db`. Without a matcher you get the signatures.

```toml
[dependencies]
huginn-net-tcp = { version = "{{huginn-net-tcp}}", features = ["full"] }
huginn-net-db  = { version = "{{huginn-net-db}}", features = ["tcp"] }
```

```rust
use huginn_net_db::{SharedTcpSignatureMatcher, TcpDatabase};
use huginn_net_tcp::{HuginnNetTcp, SharedTcpMatcher, TcpAnalysisResult};
use std::sync::{Arc, mpsc};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Load only the TCP half of the p0f database
    let tcp_db = Arc::new(TcpDatabase::load_default()?);
    let matcher: SharedTcpMatcher = Arc::new(SharedTcpSignatureMatcher::new(tcp_db));

    let mut analyzer = HuginnNetTcp::new(1000)?.with_matcher(matcher);

    let (sender, receiver) = mpsc::channel::<TcpAnalysisResult>();
    std::thread::spawn(move || {
        if let Err(e) = analyzer.analyze_network("eth0", sender, None) {
            eprintln!("Analysis error: {e}");
        }
    });

    for result in receiver {
        if let Some(syn)           = result.syn           { println!("{syn}"); }
        if let Some(syn_ack)       = result.syn_ack       { println!("{syn_ack}"); }
        if let Some(client_mtu)    = result.client_mtu    { println!("{client_mtu}"); }
        if let Some(server_mtu)    = result.server_mtu    { println!("{server_mtu}"); }
        if let Some(client_uptime) = result.client_uptime { println!("{client_uptime}"); }
        if let Some(server_uptime) = result.server_uptime { println!("{server_uptime}"); }
    }

    Ok(())
}
```

## HTTP (`huginn-net-http`)

Browser and server names need `huginn-net-db`. Without a matcher you get the signatures.

```toml
[dependencies]
huginn-net-http = { version = "{{huginn-net-http}}", features = ["full"] }
huginn-net-db   = { version = "{{huginn-net-db}}", features = ["http"] }
```

```rust
use huginn_net_db::{HttpDatabase, SharedHttpSignatureMatcher};
use huginn_net_http::{HttpAnalysisResult, HuginnNetHttp, SharedHttpMatcher};
use std::sync::{Arc, mpsc};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Load only the HTTP half of the p0f database
    let http_db = Arc::new(HttpDatabase::load_default()?);
    let matcher: SharedHttpMatcher = Arc::new(SharedHttpSignatureMatcher::new(http_db));

    let mut analyzer = HuginnNetHttp::new(1000)?.with_matcher(matcher);

    let (sender, receiver) = mpsc::channel::<HttpAnalysisResult>();
    std::thread::spawn(move || {
        if let Err(e) = analyzer.analyze_network("eth0", sender, None) {
            eprintln!("Analysis error: {e}");
        }
    });

    for result in receiver {
        for http_request in result.http_requests          { println!("{http_request}"); }
        if let Some(http_response) = result.http_response { println!("{http_response}"); }
    }

    Ok(())
}
```

If you already have the decrypted HTTP/2 bytes, as in a proxy, see [Akamai without an analyzer](../http/#akamai-without-an-analyzer).

## TLS (`huginn-net-tls`)

JA4 needs no database.

```toml
[dependencies]
huginn-net-tls = { version = "{{huginn-net-tls}}", features = ["full"] }
```

```rust
use huginn_net_tls::{HuginnNetTls, TlsClientOutput};
use std::sync::mpsc;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut analyzer = HuginnNetTls::new(1000)?;

    let (sender, receiver) = mpsc::channel::<TlsClientOutput>();
    std::thread::spawn(move || {
        if let Err(e) = analyzer.analyze_network("eth0", sender, None) {
            eprintln!("Analysis error: {e}");
        }
    });

    for tls in receiver {
        println!("{tls}");
    }

    Ok(())
}
```

## Filters

The same in every crate. Only the packets that match all of them are read. With `FilterMode::Deny`, those are the ones left out.

| Filter | Description |
|--------|-------------|
| `PortFilter` | TCP source and destination ports: one port, a list, or a range |
| `IpFilter` | IPv4 or IPv6 addresses. Source, destination, or both |
| `SubnetFilter` | CIDR subnets, IPv4 and IPv6 |

```rust
use huginn_net_tcp::{FilterConfig, FilterMode, HuginnNetTcp, IpFilter, PortFilter, SubnetFilter};

// Only port 443 of one subnet, requests and responses
let filter = FilterConfig::new()
    .with_port_filter(PortFilter::new().destination(443).both_directions())
    .with_subnet_filter(SubnetFilter::new().allow("10.0.0.0/8")?);

// Everything but what 1.2.3.4 sends
let filter = FilterConfig::new()
    .mode(FilterMode::Deny)
    .with_ip_filter(IpFilter::new().allow("1.2.3.4")?.source_only());

let analyzer = HuginnNetTcp::new(1000)?.with_filter(filter);
```

Without `both_directions()`, `destination(443)` only lets through what the client sends.
