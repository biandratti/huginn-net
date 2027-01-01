# Huginn-Net Benchmarks

Performance benchmarks for all Huginn-Net protocol libraries.

> **Numbers source**: Criterion.rs medians across 5 runs (`./benches/run_bench.sh <proto>`), 2027-01-01. Per-packet values are criterion median ÷ packets per iteration (TCP: 43,000 · HTTP: 16,000 · TLS: 1,000). The inline `measure_average_time` summary printed at the end of each run uses 3–10 iterations and no warmup; only Criterion output is authoritative.

> **What these numbers are for**: they measure how long each stage takes, so that a change can be compared with the code before it on the same machine. To choose a mode, see [Live capture](#live-capture).

> **Measured in power-saver mode**: these numbers come from a laptop running the `power-saver` profile (CPU around 1 GHz on average). Absolute values are well below what the same code does in a performance profile or on a server; ratios between rows hold. Do not compare them with earlier versions of this page: packet parsing was measured without all its work, and the parallel benches of TCP and HTTP repeated one connection.

> **About CPU percentages**: All "1 Gbps CPU" / "10 Gbps CPU" values are **projections** derived from measured throughput (`CPU% = target_pps / measured_pps × 100`), not measurements under sustained packet load on a real NIC. They assume linear scaling and ignore kernel networking stack overhead, NIC IRQ handling, memory contention at line rate, and CPU clock stability. Treat as planning estimates.

## Available Benchmarks

| Protocol | Benchmark File | Library | Command |
|----------|---------------|---------|---------|
| **TLS** | `bench_tls.rs` | `huginn-net-tls` | `cargo bench -p huginn-net-tls` |
| **TLS s1** | `bench_ja4s1.rs` | `huginn-net-tls` | `cargo bench -p huginn-net-tls --bench bench_ja4s1 --features stable-v1` |
| **TCP** | `bench_tcp.rs` | `huginn-net-tcp` | `cargo bench -p huginn-net-tcp --features full` |
| **HTTP** | `bench_http.rs` | `huginn-net-http` | `cargo bench -p huginn-net-http --features full` |
| **Live capture** | `bench_live.rs` | the three | `./benches/run_live.sh` (Linux) |

## Performance Summary

### Sequential Mode (Single-Thread)

| Protocol | Time/Packet | Throughput | 1 Gbps CPU | 10 Gbps CPU |
|----------|-------------|------------|------------|-------------|
| **TCP** | ~373 ns | ~2.68M pps | ~3.0% ✓ | ~30% ✓ |
| **HTTP** | ~832 ns | ~1.20M pps | ~6.8% ✓ | ~68% ✓ |
| **TLS** | ~11.2 µs | ~89K pps | ~91% ✓ | ~909% **[OVERLOAD]** |

HTTP here is HTTP/1. In HTTP/2 the cost is in each connection: about 0.70 ms with the request of Chrome, 0.61 ms with the one of Firefox and 0.07 ms with the one of curl (see [HTTP Analysis](README-HTTP.md#http2)).

### Live capture

`./benches/run_live.sh` measures what an analyzer reads from a network interface, with `analyze_network`. Four threads send 10,000 connections again and again through a virtual cable (`veth`), faster than they can be read. It needs no root, and it does not touch the network of the machine.

On Linux each worker reads its own packets from the interface, and the kernel shares the connections between them (`PACKET_FANOUT`).

It fails if something is lost without being counted:

- First it sends 10,000 packets slowly enough to read them all. Each mode must process all of them, and give the same results as sequential mode.
- Then it sends without a pause. Every packet sent must be processed, or counted in `dropped`.

| Protocol | Workers | Packets read | vs Sequential | Dropped |
|----------|---------|--------------|---------------|---------|
| **TCP** | 1 (seq) | 671K pps | 1.00x | 73% |
| | 2 | 1,179K pps | 1.76x | 43% |
| | 4 | 1,856K pps | 2.76x | 3% |
| | 8 | 1,797K pps | 2.68x | 0.4% |
| **HTTP/1** | 1 (seq) | 565K pps | 1.00x | 79% |
| | 2 | 881K pps | 1.56x | 58% |
| | 4 | 1,529K pps | 2.70x | 19% |
| | 8 | 1,584K pps | 2.80x | 2% |
| **TLS** | 1 (seq) | 61K pps | 1.00x | 98% |
| | 2 | 115K pps | 1.88x | 95% |
| | 4 | 204K pps | 3.33x | 89% |
| | 8 | 294K pps | 4.78x | 79% |

- Medians of 3 rounds of one second, 2027-01-01, with the `balanced` profile: do not compare them with the tables in `power-saver` mode. They change from one run to the next: sequential TCP read from 671K to 961K pps.
- The bench sends more than can be read on purpose, so what is dropped says how far each mode is from that, not what to expect in a network.
- With 8 workers, TCP and HTTP/1 read almost all that the four threads can send, so the limit is the bench. The senders also use the same CPUs.
- In TLS every packet is a ClientHello, the most expensive one. Real traffic has few.

### Parallel Mode with queues

Files, and live capture on other systems than Linux.

Each iteration starts the workers, queues every packet to its worker (a copy), and waits until all of them are processed. When a queue is full, the reader waits. Each iteration fails if it does not process **every packet** and send **as many results** as sequential mode.

The tables were measured with queues that held all the packets. With the queues of now, 1,000 packets for each worker, the times are the same: within the noise of the bench, 2027-01-01.

Each repetition of the pcap has its own client address and port, so it is another connection, and the 1,000 connections spread across the workers. `1 (seq)` is the same packets without a pool. The pool sends every packet of a connection, in both directions, to the same worker.

#### TCP

| Workers | Throughput | vs Sequential | 1 Gbps CPU | 10 Gbps CPU |
|---------|------------|---------|------------|-------------|
| 1 (seq) | ~2.43M pps | 1.00x | ~3.3% ✓ | ~33% ✓ |
| 2 | ~1.09M pps | 0.45x | ~7.4% ✓ | ~74% ✓ |
| 4 | ~1.09M pps | 0.45x | ~7.5% ✓ | ~75% ✓ |
| 8 | ~1.03M pps | 0.42x | ~7.9% ✓ | ~79% ✓ |

#### HTTP

| Workers | Throughput | vs Sequential | 1 Gbps CPU | 10 Gbps CPU |
|---------|------------|---------|------------|-------------|
| 1 (seq) | ~1.22M pps | 1.00x | ~6.7% ✓ | ~67% ✓ |
| 2 | ~834K pps | 0.68x | ~9.7% ✓ | ~97% ✓ |
| 4 | ~1.07M pps | 0.88x | ~7.6% ✓ | ~76% ✓ |
| 8 | ~1.01M pps | 0.83x | ~8.0% ✓ | ~80% ✓ |

#### TLS

| Workers | Throughput | vs Sequential | 1 Gbps CPU | 10 Gbps CPU |
|---------|------------|---------|------------|-------------|
| 1 (seq) | ~87K pps | 1.00x | ~93% ✓ | ~930% **[OVERLOAD]** |
| 2 | ~89K pps | 1.02x | ~92% ✓ | ~915% **[OVERLOAD]** |
| 4 | ~158K pps | 1.81x | ~51% ✓ | ~514% **[OVERLOAD]** |
| 8 | ~269K pps | 3.08x | ~30% ✓ | ~302% **[OVERLOAD]** |

- **TLS** gains the most: a ClientHello costs ~11 µs, so handing a packet to a worker is cheap next to it.
- **HTTP** (HTTP/1) and **TCP** stay below sequential, also with many connections. One thread dispatches every packet (routing, copy into the queue, hand-off to another core), and that costs as much as processing it, or more.
- HTTP/2 in parallel is not measured.

These ratios make the pool look worse than it is: its threads are new in each iteration, and on this laptop a new thread starts on a slow core. With the `balanced` profile, the same arithmetic takes 2.6 times longer in a new thread.

### Parallel Mode without the interface

The benches `readers_*` of each protocol run what each worker does in live capture on Linux, but from memory: the packets are shared by connection before the measurement, as the kernel does it before they are read. They have the same control of packets and results. To compare changes of the code, they are more stable than the live bench. The base is one worker, which is also a new thread.

| Workers | TCP | HTTP/1 | TLS |
|---------|-----|--------|-----|
| 1 | 22.3 ms (1.00x) | 21.0 ms (1.00x) | 17.8 ms (1.00x) |
| 2 | 13.7 ms (1.62x) | 13.2 ms (1.58x) | 11.5 ms (1.55x) |
| 4 | 6.8 ms (3.26x) | 6.9 ms (3.02x) | 5.5 ms (3.22x) |
| 8 | 4.0 ms (5.51x) | 3.4 ms (6.20x) | 3.1 ms (5.70x) |

Time to process the 1,000 connections, 2027-01-01, `balanced` profile.

## Key Insights

### Protocol Ranking by Throughput

1. **TCP** — ~2.68M pps sequential. 10 Gbps **projects** on a single core (~30% CPU) even in power-saver mode.
2. **HTTP** — ~1.20M pps sequential for HTTP/1. 10 Gbps projects to ~68% of one core in power-saver mode.
3. **TLS** — ~89K pps sequential. 1 Gbps projects to ~91% CPU sequential and ~30% with 8 workers in power-saver mode. 10 Gbps **not projected feasible** on this hardware; JA4 calculation and TCP reassembly dominate the cost.

### Feature Overhead

| Protocol | Feature | Without | With | Overhead |
|----------|---------|---------|------|----------|
| TCP | OS matching | ~357 ns (2.80M pps) | ~373 ns (2.68M pps) | ~4% |
| TCP | MTU/link matching | ~374 ns (2.67M pps) | ~380 ns (2.63M pps) | ~2% |
| HTTP | Browser matching | ~681 ns (1.47M pps) | ~791 ns (1.26M pps) | ~16% |
| HTTP | Server matching | ~692 ns (1.44M pps) | ~842 ns (1.19M pps) | ~22% |

> **Matching cost** — OS/MTU/browser/server matching perform database lookups on successful detection. Disable matching for use cases that only need flow tracking / header capture without OS/UA fingerprinting.

### Parallel Scaling Behavior, with queues

- **TCP**: 1.03-1.09M pps with 2-8 workers, against 2.43M pps sequential. More workers change nothing: the limit is the thread that dispatches.
- **HTTP**: up to 1.07M pps with 4 workers, against 1.22M pps sequential.
- **TLS**: ~1.8x sequential with 4 workers, ~3.1x with 8. With 2 workers, what it costs to reach a worker and to start and stop the pool cancels the gain.

## Detailed Analysis Reports

- **[TCP Analysis](README-TCP.md)** — OS fingerprinting, MTU detection, uptime calculation
- **[HTTP Analysis](README-HTTP.md)** — Browser/server detection, flow tracking, HTTP/2
- **[TLS Analysis](README-TLS.md)** — JA4 fingerprinting, TCP reassembly architecture

---

*Hardware: x86_64, 14 CPUs, `power-saver` profile. Optimal worker counts and absolute throughput are hardware-specific.*
