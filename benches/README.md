# Huginn-Net Benchmarks

Performance benchmarks for all Huginn-Net protocol libraries.

> **Numbers source**: Criterion.rs medians across 5 runs (`./benches/run_bench.sh <proto>`), 2026-12-06. Per-packet values are criterion median ÷ packets per iteration (TCP: 43,000 · HTTP: 16,000 · TLS: 1,000). The inline `measure_average_time` summary printed at the end of each run uses 3–10 iterations and no warmup; only Criterion output is authoritative.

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
| **TCP** | ~392 ns | ~2.55M pps | ~3.2% ✓ | ~32% ✓ |
| **HTTP** | ~1.43 µs | ~699K pps | ~12% ✓ | ~116% **[OVERLOAD]** |
| **TLS** | ~11.6 µs | ~86K pps | ~95% ✓ | ~945% **[OVERLOAD]** |

### Parallel Mode

Each iteration starts a worker pool, dispatches every packet (each packet is cloned into its worker's queue), waits until all of them are processed and stops the pool. Each queue holds the whole set, so **no packet is dropped** and the time covers all the work. (Before 2026-12-06 the benches used a 100-packet queue: packets that did not fit were dropped and never processed, which inflated the parallel numbers.)

Routing keeps a flow on one worker: TCP by source IP, HTTP and TLS by connection (both directions on one worker). The TCP and HTTP benchmark pcaps repeat one or a few flows, so most packets land on one worker and their numbers show the pool's cost, not its scaling. The TLS benchmark gives each repetition its own connection (its own client port), so its 1,000 ClientHellos spread across the workers. With many distinct flows the pool scales for TLS and HTTP, but not for TCP: see [Many flows](#many-flows).

#### TCP

| Workers | Throughput | vs Sequential | 1 Gbps CPU | 10 Gbps CPU |
|---------|------------|---------|------------|-------------|
| 1 (seq) | ~2.55M pps | 1.00x | ~3.2% ✓ | ~32% ✓ |
| 2 | ~1.14M pps | 0.44x | ~7.2% ✓ | ~72% ✓ |
| 4 | ~1.11M pps | 0.43x | ~7.3% ✓ | ~73% ✓ |
| 8 | ~1.07M pps | 0.42x | ~7.6% ✓ | ~76% ✓ |

#### HTTP

| Workers | Throughput | vs Sequential | 1 Gbps CPU | 10 Gbps CPU |
|---------|------------|---------|------------|-------------|
| 1 (seq) | ~699K pps | 1.00x | ~12% ✓ | ~116% **[OVERLOAD]** |
| 2 | ~410K pps | 0.59x | ~20% ✓ | ~198% **[OVERLOAD]** |
| 4 | ~412K pps | 0.59x | ~20% ✓ | ~197% **[OVERLOAD]** |
| 8 | ~406K pps | 0.58x | ~20% ✓ | ~200% **[OVERLOAD]** |

#### TLS

| Workers | Throughput | vs Sequential | 1 Gbps CPU | 10 Gbps CPU |
|---------|------------|---------|------------|-------------|
| 1 (seq) | ~86K pps | 1.00x | ~95% ✓ | ~945% **[OVERLOAD]** |
| 2 | ~87K pps | 1.01x | ~94% ✓ | ~939% **[OVERLOAD]** |
| 4 | ~153K pps | 1.78x | ~53% ✓ | ~530% **[OVERLOAD]** |
| 8 | ~263K pps | 3.06x | ~31% ✓ | ~309% **[OVERLOAD]** |

### Many flows

The Criterion pcaps hold one or a few flows. To see what the pool does with real fan-out, a separate harness (not Criterion) rewrites the IPv4 addresses of every repetition of the pcap, so each one is a different flow and different hosts, and processes every packet. Median of 15 runs, same machine and power state. Sequential is `analyze_pcap` on the rewritten pcap (including reading it); the pool columns are dispatch plus processing.

| Packets per second | Sequential | 1 worker | 2 workers | 4 workers | 8 workers |
|---|---|---|---|---|---|
| TLS (50k packets, 50k flows) | 74K | 69K | 127K | 182K | **302K** (4.1× sequential) |
| HTTP (80k packets, 5k connections) | 535K | 458K | 601K | 689K | **749K** (1.4×) |
| TCP (86k packets, 2k host pairs) | **1.57M** | 0.97M | 1.10M | 1.19M | 0.99M |

- **TLS** scales almost linearly: a ClientHello costs ~14 µs, so handing a packet to a worker is negligible next to it.
- **HTTP** gains up to ~1.4× with 8 workers.
- **TCP** does not beat sequential: processing a TCP packet costs about as much as dispatching it (routing, copy into the queue, hand-off to another core), and one thread dispatches every packet, so that thread is the limit. On this machine, sequential is the better choice for TCP.

## Key Insights

### Protocol Ranking by Throughput

1. **TCP** — ~2.55M pps sequential. 10 Gbps **projects** on a single core (~32% CPU) even in power-saver mode.
2. **HTTP** — ~699K pps sequential. 1 Gbps projects to ~12% CPU; 10 Gbps to ~116%, just over one core in power-saver mode.
3. **TLS** — ~86K pps sequential. 1 Gbps projects to ~95% CPU sequential and ~31% with 8 workers in power-saver mode. 10 Gbps **not projected feasible** on this hardware; JA4 calculation and TCP reassembly dominate the cost.

### Feature Overhead

| Protocol | Feature | Without | With | Overhead |
|----------|---------|---------|------|----------|
| TCP | OS matching | ~373 ns (2.68M pps) | ~392 ns (2.55M pps) | ~5% |
| TCP | MTU/link matching | ~379 ns (2.64M pps) | ~392 ns (2.55M pps) | ~3% |
| HTTP | Browser matching | ~1.24 µs (809K pps) | ~1.43 µs (698K pps) | ~16% |
| HTTP | Server matching | ~1.26 µs (792K pps) | ~1.48 µs (677K pps) | ~17% |

> **Matching cost** — OS/MTU/browser/server matching perform database lookups on successful detection. Disable matching for use cases that only need flow tracking / header capture without OS/UA fingerprinting.

### Parallel Scaling Behavior

- **TCP**: 1.07–1.14M pps with 2–8 workers, against 2.55M pps sequential. The pcap comes from few source IPs, so one worker does most of the work, and each packet also pays a copy and a queue hop. Even with many hosts the pool stays below sequential (see [Many flows](#many-flows)): TCP processing is as cheap as the dispatch itself.
- **HTTP**: ~410K pps with any worker count: the pcap is one connection, so one worker processes everything. With many connections, 8 workers reach ~1.4× sequential.
- **TLS**: 1,000 connections: ~1.8× sequential with 4 workers, ~3.1× with 8; with 2 workers the cost of reaching a worker and of starting and stopping the pool cancels the gain. With every packet its own flow, 8 workers reach ~4.1× sequential; reassembly and JA4 dominate the cost, so the dispatch is cheap next to it.

## Detailed Analysis Reports

- **[TCP Analysis](README-TCP.md)** — OS fingerprinting, MTU detection, uptime calculation
- **[HTTP Analysis](README-HTTP.md)** — Browser/server detection, flow tracking
- **[TLS Analysis](README-TLS.md)** — JA4 fingerprinting, TCP reassembly architecture

---

*Hardware: x86_64, 14 CPUs, `power-saver` profile. Optimal worker counts and absolute throughput are hardware-specific.*
