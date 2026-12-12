# Huginn-Net Benchmarks

Performance benchmarks for all Huginn-Net protocol libraries.

> **Numbers source**: Criterion.rs medians across 5 runs (`./benches/run_bench.sh <proto>`), 2026-12-06. Per-packet values are criterion median ÷ packets per iteration (TCP: 43,000 · HTTP: 16,000 · TLS: 1,000). The inline `measure_average_time` summary printed at the end of each run uses 3–10 iterations and no warmup; only Criterion output is authoritative.

> **What these numbers are for**: they measure how long each stage takes, so that a change can be compared with the code before it on the same machine. They are not a guide to choosing a mode. In production, parallel mode was validated on balanced traffic (many connections spread across the workers) and is the recommended mode for live capture; the benchmark pcaps are not balanced (see [Parallel Mode](#parallel-mode)).

> **Measured in power-saver mode**: these numbers come from a laptop running the `power-saver` profile (CPU around 1 GHz on average). Absolute values are well below what the same code does in a performance profile or on a server; ratios between rows hold. Earlier versions of this page were measured under other conditions (and their parallel benches dropped packets), so do not compare them with these numbers.

> **About CPU percentages**: All "1 Gbps CPU" / "10 Gbps CPU" values are **projections** derived from measured throughput (`CPU% = target_pps / measured_pps × 100`), not measurements under sustained packet load on a real NIC. They assume linear scaling and ignore kernel networking stack overhead, NIC IRQ handling, memory contention at line rate, and CPU clock stability. Treat as planning estimates.

## Available Benchmarks

| Protocol | Benchmark File | Library | Command |
|----------|---------------|---------|---------|
| **TLS** | `bench_tls.rs` | `huginn-net-tls` | `cargo bench -p huginn-net-tls` |
| **TLS s1** | `bench_ja4s1.rs` | `huginn-net-tls` | `cargo bench -p huginn-net-tls --bench bench_ja4s1 --features stable-v1` |
| **TCP** | `bench_tcp.rs` | `huginn-net-tcp` | `cargo bench -p huginn-net-tcp --features full` |
| **HTTP** | `bench_http.rs` | `huginn-net-http` | `cargo bench -p huginn-net-http --features full` |

## Performance Summary

### Sequential Mode (Single-Thread)

| Protocol | Time/Packet | Throughput | 1 Gbps CPU | 10 Gbps CPU |
|----------|-------------|------------|------------|-------------|
| **TCP** | ~398 ns | ~2.51M pps | ~3.2% ✓ | ~32% ✓ |
| **HTTP** | ~1.42 µs | ~705K pps | ~12% ✓ | ~115% **[OVERLOAD]** |
| **TLS** | ~11.7 µs | ~86K pps | ~95% ✓ | ~948% **[OVERLOAD]** |

### Parallel Mode

Each iteration starts a worker pool, dispatches every packet (each packet is cloned into its worker's queue), waits until all of them are processed and stops the pool. Each queue holds the whole set, so **no packet is dropped** and the time covers all the work. (Before 2026-12-06 the benches used a 100-packet queue: packets that did not fit were dropped and never processed, which inflated the parallel numbers.)

> **Parallel numbers depend on the pcap.** The pool sends every packet of a connection, in both directions, to the same worker. The TCP and HTTP pcaps are one connection repeated, so one worker does all the work and these rows measure what dispatching costs, not how the pool scales. The TLS bench gives each repetition its own client port, so its 1,000 connections spread over the workers. For traffic with many connections see [Many flows](#many-flows): TLS reaches ~3.5× with 8 workers and HTTP ~1.4×, while TCP stays below sequential because dispatching a packet costs about as much as processing it.

#### TCP

| Workers | Throughput | vs Sequential | 1 Gbps CPU | 10 Gbps CPU |
|---------|------------|---------|------------|-------------|
| 1 (seq) | ~2.51M pps | 1.00x | ~3.2% ✓ | ~32% ✓ |
| 2 | ~1.11M pps | 0.44x | ~7.3% ✓ | ~73% ✓ |
| 4 | ~1.09M pps | 0.43x | ~7.4% ✓ | ~74% ✓ |
| 8 | ~1.08M pps | 0.43x | ~7.5% ✓ | ~75% ✓ |

#### HTTP

| Workers | Throughput | vs Sequential | 1 Gbps CPU | 10 Gbps CPU |
|---------|------------|---------|------------|-------------|
| 1 (seq) | ~705K pps | 1.00x | ~12% ✓ | ~115% **[OVERLOAD]** |
| 2 | ~421K pps | 0.60x | ~19% ✓ | ~193% **[OVERLOAD]** |
| 4 | ~415K pps | 0.59x | ~20% ✓ | ~196% **[OVERLOAD]** |
| 8 | ~415K pps | 0.59x | ~20% ✓ | ~196% **[OVERLOAD]** |

#### TLS

| Workers | Throughput | vs Sequential | 1 Gbps CPU | 10 Gbps CPU |
|---------|------------|---------|------------|-------------|
| 1 (seq) | ~86K pps | 1.00x | ~95% ✓ | ~948% **[OVERLOAD]** |
| 2 | ~85K pps | 0.99x | ~96% ✓ | ~960% **[OVERLOAD]** |
| 4 | ~152K pps | 1.78x | ~53% ✓ | ~534% **[OVERLOAD]** |
| 8 | ~256K pps | 2.98x | ~32% ✓ | ~318% **[OVERLOAD]** |

### Many flows

The Criterion pcaps hold one or a few flows. To see what the pool does with real fan-out, a separate harness (not Criterion) rewrites the IPv4 addresses of every repetition of the pcap, so each one is a different flow and different hosts, and processes every packet. Median of 15 runs, same machine and power state. Sequential is `analyze_pcap` on the rewritten pcap (including reading it); the pool columns are dispatch plus processing.

| Packets per second | Sequential | 1 worker | 2 workers | 4 workers | 8 workers |
|---|---|---|---|---|---|
| TLS (50k packets, 50k flows) | 75K | 69K | 128K | 172K | **263K** (3.5× sequential) |
| HTTP (80k packets, 5k connections) | 567K | 499K | 636K | 702K | **767K** (1.4×) |
| TCP (86k packets, 2k host pairs) | **1.59M** | 1.13M | 1.18M | 1.22M | 1.04M |

- **TLS** gains the most: a ClientHello costs ~14 µs, so handing a packet to a worker is cheap next to it.
- **HTTP** gains up to ~1.4× with 8 workers.
- **TCP** does not beat sequential: processing a TCP packet costs about as much as dispatching it (routing, copy into the queue, hand-off to another core), and one thread dispatches every packet, so that thread is the limit.

## Key Insights

### Protocol Ranking by Throughput

1. **TCP** — ~2.51M pps sequential. 10 Gbps **projects** on a single core (~32% CPU) even in power-saver mode.
2. **HTTP** — ~705K pps sequential. 1 Gbps projects to ~12% CPU; 10 Gbps to ~115%, just over one core in power-saver mode.
3. **TLS** — ~86K pps sequential. 1 Gbps projects to ~95% CPU sequential and ~32% with 8 workers in power-saver mode. 10 Gbps **not projected feasible** on this hardware; JA4 calculation and TCP reassembly dominate the cost.

### Feature Overhead

| Protocol | Feature | Without | With | Overhead |
|----------|---------|---------|------|----------|
| TCP | OS matching | ~389 ns (2.57M pps) | ~409 ns (2.45M pps) | ~5% |
| TCP | MTU/link matching | ~387 ns (2.58M pps) | ~409 ns (2.45M pps) | ~6% |
| HTTP | Browser matching | ~1.23 µs (813K pps) | ~1.41 µs (711K pps) | ~14% |
| HTTP | Server matching | ~1.27 µs (788K pps) | ~1.45 µs (691K pps) | ~14% |

> **Matching cost** — OS/MTU/browser/server matching perform database lookups on successful detection. Disable matching for use cases that only need flow tracking / header capture without OS/UA fingerprinting.

### Parallel Scaling Behavior

- **TCP**: 1.08–1.11M pps with 2–8 workers, against 2.51M pps sequential. The pcap is one connection, so one worker does all the work, and each packet also pays a copy and a queue hop. Even with many connections the pool stays below sequential (see [Many flows](#many-flows)): TCP processing is as cheap as the dispatch itself.
- **HTTP**: ~415–421K pps with any worker count: the pcap is one connection, so one worker processes everything. With many connections, 8 workers reach ~1.4× sequential.
- **TLS**: 1,000 connections: ~1.8× sequential with 4 workers, ~3.0× with 8; with 2 workers the cost of reaching a worker and of starting and stopping the pool cancels the gain. With every packet its own flow, 8 workers reach ~3.5× sequential; reassembly and JA4 dominate the cost, so the dispatch is cheap next to it.

## Detailed Analysis Reports

- **[TCP Analysis](README-TCP.md)** — OS fingerprinting, MTU detection, uptime calculation
- **[HTTP Analysis](README-HTTP.md)** — Browser/server detection, flow tracking
- **[TLS Analysis](README-TLS.md)** — JA4 fingerprinting, TCP reassembly architecture

---

*Hardware: x86_64, 14 CPUs, `power-saver` profile. Optimal worker counts and absolute throughput are hardware-specific.*
