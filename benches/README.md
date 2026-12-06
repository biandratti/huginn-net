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
| **HTTP** | ~911 ns | ~1.10M pps | ~7.4% ✓ | ~74% ✓ |
| **TLS** | ~12.0 µs | ~83K pps | ~98% ✓ | ~979% **[OVERLOAD]** |

### Parallel Mode

Each iteration starts a worker pool, dispatches every packet (each packet is cloned into its worker's queue), waits until all of them are processed and stops the pool. Each queue holds the whole set, so **no packet is dropped** and the time covers all the work. (Before 2026-12-06 the benches used a 100-packet queue: packets that did not fit were dropped and never processed, which inflated the parallel numbers.)

Routing keeps a flow on one worker: TCP by source IP, HTTP and TLS by connection (both directions on one worker). The benchmark pcaps repeat one or a few flows, so most packets land on one worker and these numbers show the pool's cost, not its scaling. With many distinct flows the pool does scale for TLS and HTTP, but not for TCP: see [Many flows](#many-flows).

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
| 1 (seq) | ~1.10M pps | 1.00x | ~7.4% ✓ | ~74% ✓ |
| 2 | ~541K pps | 0.49x | ~15% ✓ | ~150% **[OVERLOAD]** |
| 4 | ~540K pps | 0.49x | ~15% ✓ | ~151% **[OVERLOAD]** |
| 8 | ~538K pps | 0.49x | ~15% ✓ | ~151% **[OVERLOAD]** |

#### TLS

| Workers | Throughput | vs Sequential | 1 Gbps CPU | 10 Gbps CPU |
|---------|------------|---------|------------|-------------|
| 1 (seq) | ~83K pps | 1.00x | ~98% ✓ | ~979% **[OVERLOAD]** |
| 2 | ~49K pps | 0.60x | ~164% **[OVERLOAD]** | ~1640% **[OVERLOAD]** |
| 4 | ~49K pps | 0.59x | ~167% **[OVERLOAD]** | ~1670% **[OVERLOAD]** |
| 8 | ~53K pps | 0.64x | ~153% **[OVERLOAD]** | ~1530% **[OVERLOAD]** |

### Many flows

The Criterion pcaps hold one or a few flows. To see what the pool does with real fan-out, a separate harness (not Criterion) rewrites the IPv4 addresses of every repetition of the pcap, so each one is a different flow and different hosts, and processes every packet. Median of 15 runs, same machine and power state. Sequential is `analyze_pcap` on the rewritten pcap (including reading it); the pool columns are dispatch plus processing.

| Packets per second | Sequential | 1 worker | 2 workers | 4 workers | 8 workers |
|---|---|---|---|---|---|
| TLS (50k packets, 50k flows) | 71K | 66K | 117K | 172K | **296K** (4.2× sequential) |
| HTTP (80k packets, 5k connections) | 557K | 480K | 593K | 662K | **718K** (1.3×) |
| TCP (86k packets, 2k host pairs) | **1.57M** | 0.97M | 1.10M | 1.19M | 0.99M |

- **TLS** scales almost linearly: a ClientHello costs ~14 µs, so handing a packet to a worker is negligible next to it.
- **HTTP** gains up to ~1.3× with 8 workers (median of 3 runs, measured after the HTTP flow-tracking fix, which made sequential faster).
- **TCP** does not beat sequential: processing a TCP packet costs about as much as dispatching it (routing, copy into the queue, hand-off to another core), and one thread dispatches every packet, so that thread is the limit. On this machine, sequential is the better choice for TCP.

### Against the previous release (same machine, same conditions)

A separate run compared the analyzers end to end against the previous release (`master`), in the same power state, with every packet processed in both (the old pool discarded its queues on shutdown, so its own parallel benches timed partly skipped work): sequential `analyze_pcap` is ~87% faster for TCP, ~23% for HTTP and unchanged for TLS; the worker pool processes 9–41% (TCP), 33–38% (HTTP) and ~26% (TLS) more packets per second. Most of the gain comes from no longer sending a result for every packet (empty results are not sent) and from a simpler pool (no batch and timeout loop).

## Key Insights

### Protocol Ranking by Throughput

1. **TCP** — ~2.55M pps sequential. 10 Gbps **projects** on a single core (~32% CPU) even in power-saver mode.
2. **HTTP** — ~1.10M pps sequential. 10 Gbps projects to ~74% CPU sequential.
3. **TLS** — ~83K pps sequential. 1 Gbps projects to ~98% CPU in power-saver mode. 10 Gbps **not projected feasible** on this hardware; JA4 calculation and TCP reassembly dominate the cost.

### Feature Overhead

| Protocol | Feature | Without | With | Overhead |
|----------|---------|---------|------|----------|
| TCP | OS matching | ~373 ns (2.68M pps) | ~392 ns (2.55M pps) | ~5% |
| TCP | MTU/link matching | ~379 ns (2.64M pps) | ~392 ns (2.55M pps) | ~3% |
| HTTP | Browser matching | ~810 ns (1.23M pps) | ~873 ns (1.15M pps) | ~8% |
| HTTP | Server matching | ~862 ns (1.16M pps) | ~935 ns (1.07M pps) | ~8% |

> **Matching cost** — OS/MTU/browser/server matching perform database lookups on successful detection. Disable matching for use cases that only need flow tracking / header capture without OS/UA fingerprinting.

### Parallel Scaling Behavior

- **TCP**: 1.07–1.14M pps with 2–8 workers, against 2.55M pps sequential. The pcap comes from few source IPs, so one worker does most of the work, and each packet also pays a copy and a queue hop. Even with many hosts the pool stays below sequential (see [Many flows](#many-flows)): TCP processing is as cheap as the dispatch itself.
- **HTTP**: ~540K pps with any worker count: the pcap is one connection, so one worker processes everything. With many connections, 8 workers reach ~1.3× sequential.
- **TLS**: 49–53K pps: the pcap is a single flow, so one worker processes everything. With many flows, 8 workers reach ~4.2× sequential; reassembly and JA4 dominate the cost, so the dispatch is negligible.

## Detailed Analysis Reports

- **[TCP Analysis](README-TCP.md)** — OS fingerprinting, MTU detection, uptime calculation
- **[HTTP Analysis](README-HTTP.md)** — Browser/server detection, flow tracking
- **[TLS Analysis](README-TLS.md)** — JA4 fingerprinting, TCP reassembly architecture

---

*Hardware: x86_64, 14 CPUs, `power-saver` profile. Optimal worker counts and absolute throughput are hardware-specific.*
