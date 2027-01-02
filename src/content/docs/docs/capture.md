---
title: Live capture and pcap files
description: Fingerprint live traffic from an interface, or a pcap or pcapng file, in Rust. Use several threads, and export metrics to Prometheus or OpenTelemetry.
---

Every analyzer has the same two methods:

| Source | Call |
|---|---|
| An interface | `analyze_network("eth0", sender, None)` |
| A pcap or pcapng file | `analyze_file("traffic.pcap", sender, None)` |

Live capture needs root or `CAP_NET_RAW` on Linux, root on macOS, and [Npcap](https://npcap.com) on Windows.

Only TCP is read: no QUIC yet. IP fragments are not joined.

## Parallel mode

```rust
let mut analyzer = HuginnNet::new(1000)?.with_parallel(4)?; // 4 workers
```

In production, use Linux for live capture: there each worker reads its own packets, so more workers read more traffic.

## Metrics

```rust
let stats = analyzer.stats(); // read it from any thread
println!("{}", stats.snapshot());
```

It counts the packets that were read, filtered, broken or lost. `snapshot().metrics()` gives the same numbers for Prometheus or OpenTelemetry.

## More

- [Examples](https://github.com/biandratti/huginn-net/tree/master/examples): programs for live capture, files, workers and filters, ready to run.
- [README](https://github.com/biandratti/huginn-net/blob/master/huginn-net/README.md#capture-formats): the capture formats, every counter, and what to do with lost packets.
