# TCP Benchmark Analysis

Performance analysis of `huginn-net-tcp` library for OS fingerprinting, MTU detection, and uptime calculation.

> **Numbers source**: Criterion.rs medians across 5 runs of `bench_tcp` (per-run throughput = run total ÷ 43,000 packets). The inline `measure_average_time` summary printed at the end of each run uses 3–10 iterations with no warmup and can diverge from Criterion; only Criterion output is authoritative.

> **Measured in power-saver mode** (laptop `power-saver` profile, CPU around 1 GHz on average, 2026-12-06): absolute values are well below what the same code does in a performance profile or on a server; ratios between rows hold. See the [master README](README.md).

## Test Data

PCAP dataset: `macos_tcp_flags.pcap` repeated 1000x for statistical stability.

| Metric | Value |
|--------|-------|
| Total packets per iteration | 43,000 (43 original × 1,000) |
| SYN packets | 1,000 |
| SYN-ACK packets | 1,000 |
| MTU detections | 1,000 |
| Uptime calculations | 0 (no TCP timestamp options in this PCAP) |

## Performance Results

### Sequential Mode (Single-Thread)

| Operation | Time/Packet | Throughput | Notes |
|-----------|-------------|------------|-------|
| Packet Parsing | ~9 ns | ~109M pps | Ethernet/IP/TCP header parsing |
| Full TCP Analysis | ~392 ns | ~2.55M pps | Complete flow processing |
| With OS Matching | ~392 ns | ~2.55M pps | p0f SYN/SYN-ACK database lookup |
| Without OS Matching | ~373 ns | ~2.68M pps | Skip OS database |
| With MTU Matching | ~392 ns | ~2.55M pps | MTU-to-link-type database lookup |
| Without MTU Matching | ~379 ns | ~2.64M pps | Skip link-type lookup |

> Numbers are medians across 5 Criterion sessions. Per-run variance is typically ±5–10%; outlier runs are filtered out by taking the median.

### Feature-Specific Performance

| Feature | Without | With | Overhead | Notes |
|---------|---------|------|----------|-------|
| OS Matching | ~373 ns (2.68M pps) | ~392 ns (2.55M pps) | ~5% | p0f database lookup per SYN/SYN-ACK |
| MTU/Link Matching | ~379 ns (2.64M pps) | ~392 ns (2.55M pps) | ~3% | MTU database scan |

### Uptime Cache Size Impact

| Cache Size | Time/Packet | Throughput | Notes |
|------------|-------------|------------|-------|
| Small (100) | ~378 ns | ~2.65M pps | Sufficient for this PCAP (0 uptime hits) |
| Large (10K) | ~377 ns | ~2.66M pps | Better under real uptime tracking load |

**Note**: This PCAP has 0 uptime calculations (no TCP timestamp options), so cache size differences are minimal here. Expect a larger gap in real traffic with uptime-bearing flows.

### Parallel Mode (Multi-Worker)

Each iteration starts the pool, dispatches all 43,000 packets (queues large enough that none is dropped), waits until every packet is processed and stops the pool.

| Workers | Time/Packet | Throughput | vs Sequential | 1 Gbps CPU | 10 Gbps CPU |
|---------|-------------|------------|---------|------------|-------------|
| 1 (seq) | ~392 ns | ~2.55M pps | 1.00x | ~3.2% ✓ | ~32% ✓ |
| 2 | ~881 ns | ~1.14M pps | 0.44x | ~7.2% ✓ | ~72% ✓ |
| 4 | ~903 ns | ~1.11M pps | 0.43x | ~7.3% ✓ | ~73% ✓ |
| 8 | ~937 ns | ~1.07M pps | 0.42x | ~7.6% ✓ | ~76% ✓ |

**Key Insight**: packets are routed by source IP, and this pcap comes from few hosts, so one worker does most of the work while each packet also pays a clone, a queue hop and the pool start/stop. On this workload sequential is faster, and it stays faster with many hosts too: with the addresses rewritten so 2,000 host pairs share the load, 4 workers reach ~1.19M pps against ~1.57M pps sequential (see [Many flows](README.md#many-flows)). TCP processing costs about as much as dispatching a packet to a worker, and one thread dispatches every packet. Prefer sequential mode for TCP.

### Network Capacity

> **Projections, not measurements** — CPU values below are `target_pps / measured_pps × 100`, not run under sustained packet load; see the [master README](README.md) for methodology details.

| Scenario | Sequential | 2 Workers | 4 Workers | 8 Workers |
|----------|-----------|-----------|-----------|-----------|
| 1 Gbps (81,274 pps) | ~3.2% ✓ | ~7.2% ✓ | ~7.3% ✓ | ~7.6% ✓ |
| 10 Gbps (812,740 pps) | ~32% ✓ | ~72% ✓ | ~73% ✓ | ~76% ✓ |

**TCP projects to handle 10 Gbps in all modes, even in power-saver mode.**

## Key Findings

### Performance Characteristics

1. **Sequential**: ~2.55M pps full analysis; 10 Gbps projects to ~32% CPU on a single core
2. **OS matching overhead**: ~5%
3. **MTU matching overhead**: ~3%
4. **Parallel**: 1.07–1.14M pps with 2–8 workers on this pcap; below sequential even with many hosts, because dispatch costs as much as TCP processing
5. **Capacity**: 10 Gbps projects in every mode

### Architectural Insights

The pool routes packets by source IP, so the packets of one host always reach the same worker, which keeps their connection state in its own `TtlCache` (SYN/SYN-ACK correlation, uptime). `max_connections` applies per worker.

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
