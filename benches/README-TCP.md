# TCP Benchmark Analysis

Performance analysis of `huginn-net-tcp` library for OS fingerprinting, MTU detection, and uptime calculation.

> **Numbers source**: Criterion.rs medians across 5 runs of `bench_tcp` (per-run throughput = run total ÷ 43,000 packets). The inline `measure_average_time` summary printed at the end of each run uses 3–10 iterations with no warmup and can diverge from Criterion; only Criterion output is authoritative.

> **Measured in power-saver mode** (laptop `power-saver` profile, CPU around 1 GHz on average, 2027-01-01): absolute values are well below what the same code does in a performance profile or on a server; ratios between rows hold. See the [master README](README.md).

## Test Data

PCAP dataset: `macos_tcp_flags.pcap` repeated 1000x for statistical stability.

| Metric | Value |
|--------|-------|
| Total packets per iteration | 43,000 (43 original × 1,000) |
| SYN packets | 1,000 |
| SYN-ACK packets | 1,000 |
| MTU detections | 2,000 (client and server) |
| Uptime calculations | 2,000 (client and server) |

## Performance Results

### Sequential Mode (Single-Thread)

| Operation | Time/Packet | Throughput | Notes |
|-----------|-------------|------------|-------|
| Packet Parsing | ~18 ns | ~55M pps | Ethernet/IP/TCP header parsing |
| Full TCP Analysis | ~373 ns | ~2.68M pps | Complete flow processing |
| With OS Matching | ~373 ns | ~2.68M pps | p0f SYN/SYN-ACK database lookup |
| Without OS Matching | ~357 ns | ~2.80M pps | Skip OS database |
| With MTU Matching | ~380 ns | ~2.63M pps | MTU-to-link-type database lookup |
| Without MTU Matching | ~374 ns | ~2.67M pps | Skip link-type lookup |

> Numbers are medians across 5 Criterion sessions. Per-run variance is typically ±5–10%; outlier runs are filtered out by taking the median.

### Feature-Specific Performance

| Feature | Without | With | Overhead | Notes |
|---------|---------|------|----------|-------|
| OS Matching | ~357 ns (2.80M pps) | ~373 ns (2.68M pps) | ~4% | p0f database lookup per SYN/SYN-ACK |
| MTU/Link Matching | ~374 ns (2.67M pps) | ~380 ns (2.63M pps) | ~2% | MTU database scan |

### Uptime Cache Size Impact

| Cache Size | Time/Packet | Throughput | Notes |
|------------|-------------|------------|-------|
| Small (100) | ~362 ns | ~2.76M pps | The pcap is one connection, repeated |
| Large (10K) | ~361 ns | ~2.77M pps | The same |

**Note**: with one connection repeated, the size of the cache makes no difference. Traffic with many connections at once is not measured here.

### Parallel Mode (Multi-Worker)

This is the pool with queues: files, and live capture on other systems than Linux. On Linux each worker reads from the interface: see [Live capture](README.md#live-capture).

Each repetition of the pcap has its own client address and port, so it is another connection, and the 1,000 connections spread across the workers. `1 (seq)` is the same packets without a pool. Each iteration starts the pool, queues all 43,000 packets, waits until every packet is processed and stops the pool. It fails if a packet or a result is lost.

| Workers | Time/Packet | Throughput | vs Sequential | 1 Gbps CPU | 10 Gbps CPU |
|---------|-------------|------------|---------|------------|-------------|
| 1 (seq) | ~411 ns | ~2.43M pps | 1.00x | ~3.3% ✓ | ~33% ✓ |
| 2 | ~916 ns | ~1.09M pps | 0.45x | ~7.4% ✓ | ~74% ✓ |
| 4 | ~920 ns | ~1.09M pps | 0.45x | ~7.5% ✓ | ~75% ✓ |
| 8 | ~975 ns | ~1.03M pps | 0.42x | ~7.9% ✓ | ~79% ✓ |

**Key Insight**: TCP stays below sequential, whatever the number of workers. Processing a packet costs less than dispatching it (a clone, its route, a queue hop), and one thread dispatches every packet.

### Network Capacity

> **Projections, not measurements** — CPU values below are `target_pps / measured_pps × 100`, not run under sustained packet load; see the [master README](README.md) for methodology details.

| Scenario | Sequential | 2 Workers | 4 Workers | 8 Workers |
|----------|-----------|-----------|-----------|-----------|
| 1 Gbps (81,274 pps) | ~3.3% ✓ | ~7.4% ✓ | ~7.5% ✓ | ~7.9% ✓ |
| 10 Gbps (812,740 pps) | ~33% ✓ | ~74% ✓ | ~75% ✓ | ~79% ✓ |

**TCP projects to handle 10 Gbps in all modes, even in power-saver mode.**

## Key Findings

### Performance Characteristics

1. **Sequential**: ~2.68M pps full analysis; 10 Gbps projects to ~30% CPU on a single core
2. **OS matching overhead**: ~4%
3. **MTU matching overhead**: ~2%
4. **Parallel**: 1.03-1.09M pps with 2-8 workers and 1,000 connections, below sequential, because dispatching a packet costs more than processing it
5. **Capacity**: 10 Gbps projects in every mode

### Architectural Insights

The pool routes packets by connection, so both directions of a connection always reach the same worker, which keeps its state in its own table (the SYN's MSS for the SYN+ACK, uptime). `max_connections` applies per worker.

## Running Benchmarks

```bash
cargo bench -p huginn-net-tcp --features full --bench bench_tcp
```

For multi-run statistical analysis (5 sessions, median across runs):

```bash
./benches/run_bench.sh tcp
```

Use **Criterion output** for analysis, not the inline summary report (which uses fewer iterations and includes construction overhead per iteration).

---

*Hardware: x86_64, 14 CPUs, `power-saver` profile. Absolute numbers are hardware-specific; ratios and overheads transfer across machines.*
