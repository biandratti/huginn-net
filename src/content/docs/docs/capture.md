---
title: Live capture and files
description: Read an interface or a capture file, use several threads, count lost packets, and export metrics.
---

Every analyzer (`HuginnNet`, `HuginnNetTcp`, `HuginnNetHttp`, `HuginnNetTls`) has the same methods.

| Source | Call |
|---|---|
| An interface | `analyze_network("eth0", sender, None)` |
| A pcap or pcapng file | `analyze_file("traffic.pcap", sender, None)` |

Live capture needs root or `CAP_NET_RAW` on Linux, root on macOS, and [Npcap](https://npcap.com) on Windows.

Only TCP is read. UDP, including QUIC and HTTP/3, is counted as `ignored`. IP fragments are not joined: each one is counted in `errors`.

## Capture formats

- **Files:** Ethernet, with or without VLAN tags, raw IP (WireGuard, `tun`), BSD and macOS loopback, and `tcpdump -i any`. Any other, such as Wi-Fi in monitor mode, is an error.
- **Interfaces:** any on Linux; Ethernet, Wi-Fi, loopback and tunnels on macOS; Ethernet and Wi-Fi on other systems.

## Parallel mode

```rust
let mut analyzer = HuginnNet::new(1000)?.with_parallel(4)?; // 4 workers
```

Each connection stays in one worker, in both directions. `max_connections` is per worker.

| | Live capture on Linux | macOS, Windows, and files |
|---|---|---|
| Who reads the packets | each worker, its own | one thread, for all the workers |
| If a worker is late | the kernel drops packets, and `dropped` counts them | the thread that reads waits for it |
| What gets faster | TCP, HTTP and TLS | only TLS |

With IPv6 on Linux, use version 6.6 or later.

:::tip
In production, use Linux for live capture. It is the only system where the workers read in parallel, and where the packets that the system drops are counted.
:::

On a Linux laptop, `HuginnNet` with 8 workers read 813K packets/s with the three protocols on, and gave more than 99% of the fingerprints. How it was measured is in the [benches](https://github.com/biandratti/huginn-net/blob/master/benches/README.md).

## Metrics

```rust
let stats = analyzer.stats(); // after with_parallel; clone it and read it from any thread
// ... analyze_network or analyze_file runs ...
println!("{}", stats.snapshot());
```

`HuginnNet` prints one line for each protocol:

```text
tcp: packets=16 ignored=0 processed=16 filtered=0 errors=0 dropped=0 repeated=0 evicted=0 results[syn=1 syn_ack=1 client_mtu=1 server_mtu=1 client_uptime=0 server_uptime=0]
http: packets=16 ignored=0 processed=16 filtered=0 errors=0 dropped=0 evicted=0 incomplete=0 results[request=1 response=1]
tls: packets=16 ignored=0 processed=16 filtered=0 errors=0 dropped=0 evicted=0 incomplete=0 results[client_hello=0]
```

| Counter | Meaning |
|---|---|
| `ignored` | Not TCP |
| `filtered` | Left out by your [filters](../quick-example/#filters) |
| `errors` | Could not be read. The analyzer goes on with the next packet |
| `dropped` | Lost by the system before they were read. Only on Linux |
| `repeated` | Copies of a SYN or SYN+ACK. Only TCP |
| `evicted` | Connections dropped for lack of room. If it grows, raise `max_connections` |
| `incomplete` | Messages that started to arrive and never ended. Only HTTP and TLS |
| `undecrypted` | TLS connections whose secrets are not in the [key log](../https-key-log/). Only HTTP |

To export them to Prometheus or OpenTelemetry, use `snapshot().metrics()`. `metrics::CATALOG` lists every metric.

## Lost packets

If `dropped` grows, adjust these to your traffic:

1. The buffer of the system, 208 KB by default. For example, 8 MB: `sudo sysctl -w net.core.rmem_default=8388608`
2. The workers, while there are free CPU cores.
3. The protocols that you enable, and the filters.

On macOS and Windows `dropped` is `None`: not known. With files nothing is lost.

## Stopping

The last argument of `analyze_network` and `analyze_file` is the cancel signal. With `with_drain_delay(duration)` the capture goes on for that time after it, so open connections can finish.

## Broken data

A broken packet never stops the analyzer. If the fingerprint is still right, the result has the broken parts in `malformed`. If not, there is no result, and it counts in `errors`. Each case is in [TECHNICAL.md](https://github.com/biandratti/huginn-net/blob/master/TECHNICAL.md).

`analyze_network` and `analyze_file` return an error if the capture itself fails, such as an unknown interface or a truncated file.
