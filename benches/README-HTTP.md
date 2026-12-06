# HTTP Benchmark Analysis

Performance benchmarks for `huginn-net-http` library measuring browser detection, web server identification, and HTTP protocol analysis.

> **Numbers source**: Criterion.rs medians across 5 runs of `bench_http` (per-run throughput = run total ÷ 16,000 packets). The inline `measure_average_time` summary printed at the end of each run uses 3–10 iterations with no warmup and can drift 10–50% from Criterion; only Criterion output is authoritative.

> **Measured in power-saver mode** (laptop `power-saver` profile, CPU around 1 GHz on average, 2026-12-06): absolute values are well below what the same code does in a performance profile or on a server; ratios between rows hold. See the [master README](README.md).

## Test Data

PCAP dataset: `http-simple-get.pcap` repeated 1000x for statistical stability.

| Metric | Value |
|--------|-------|
| Total packets per iteration | 16,000 (16 original × 1,000) |
| HTTP requests | 1,000 |
| HTTP responses | 1,000 |
| Browser detections | 1,000 (100% success rate) |
| Server detections | 1,000 (100% success rate) |
| HTTP/1.x requests | 1,000 |
| HTTP/2 requests | 0 |
| Effectiveness | 12.5% (only HTTP packets matter) |

> Each repetition of the pcap is a new connection (new SYN) on the same addresses and ports, and every one is reported: 1,000 requests and 1,000 responses per run, about 23 µs of processing per connection.

## Performance Results

### Sequential Mode (Single-Thread)

| Operation | Time/Packet | Throughput | Notes |
|-----------|-------------|------------|-------|
| Packet Parsing | ~6 ns | ~165M pps | Ethernet/IP/TCP header parsing |
| Full HTTP Analysis | ~1.43 µs | ~699K pps | Complete flow processing (request + response + matching) |
| With Browser Matching | ~1.43 µs | ~698K pps | UA → browser DB lookup |
| Without Browser Matching | ~1.24 µs | ~809K pps | Skip UA lookup |
| With Server Matching | ~1.48 µs | ~677K pps | Server header → server DB lookup |
| Without Server Matching | ~1.26 µs | ~792K pps | Skip server lookup |

> **Matching cost** — browser and server matching perform DB lookups on successful detection. Disable matching for use cases that only need flow tracking / header capture without UA fingerprinting.

### Feature-Specific Performance

| Feature | Without | With | Delta | Notes |
|---------|---------|------|-------|-------|
| Browser Matching | ~1.24 µs (809K pps) | ~1.43 µs (698K pps) | ~16% | UA → browser DB lookup |
| Server Matching | ~1.26 µs (792K pps) | ~1.48 µs (677K pps) | ~17% | Response header scan + DB lookup |
| Protocol Detection | — | ~1.22 µs (822K pps) | — | Fast-reject heuristic + parser dispatch |
| Header Analysis | — | ~1.23 µs (815K pps) | — | Per-packet header extraction |

### Cache Size Impact

| Cache Size | Time/Packet | Throughput | Notes |
|------------|-------------|------------|-------|
| Small (100) | ~1.20 µs | ~836K pps | Frequent evictions under load |
| Large (10K) | ~1.20 µs | ~837K pps | Better flow retention |

**Note**: Cache size difference is small for this workload. The PCAP keeps few concurrent flows, so the 100-slot cache rarely evicts.

### Parallel Mode (Multi-Worker)

Each iteration starts the pool, dispatches all 16,000 packets (queues large enough that none is dropped), waits until every packet is processed and stops the pool.

| Workers | Time/Packet | Throughput | vs Sequential | 1 Gbps CPU | 10 Gbps CPU |
|---------|-------------|------------|---------|------------|-------------|
| 1 (seq) | ~1.43 µs | ~699K pps | 1.00x | ~12% ✓ | ~116% **[OVERLOAD]** |
| 2 | ~2.44 µs | ~410K pps | 0.59x | ~20% ✓ | ~198% **[OVERLOAD]** |
| 4 | ~2.43 µs | ~412K pps | 0.59x | ~20% ✓ | ~197% **[OVERLOAD]** |
| 8 | ~2.46 µs | ~406K pps | 0.58x | ~20% ✓ | ~200% **[OVERLOAD]** |

**Key Insight**: the pcap is a single connection, and both directions of a connection go to the same worker, so one worker processes everything whatever the worker count; each packet also pays a clone, a queue hop and the pool start/stop. With many connections the pool helps: with the addresses rewritten so 5,000 connections share the load, 8 workers reach ~749K pps against ~535K pps sequential, ~1.4× (see [Many flows](README.md#many-flows)).

### Network Capacity

> **Projections, not measurements** — CPU values below are `target_pps / measured_pps × 100`, not run under sustained packet load; see the [master README](README.md) for methodology details.

| Scenario | Sequential | 2 Workers | 4 Workers | 8 Workers |
|----------|-----------|-----------|-----------|-----------|
| 1 Gbps (81,274 pps) | ~12% ✓ | ~20% ✓ | ~20% ✓ | ~20% ✓ |
| 10 Gbps (812,740 pps) | ~116% **[OVERLOAD]** | ~198% **[OVERLOAD]** | ~197% **[OVERLOAD]** | ~200% **[OVERLOAD]** |

**1 Gbps projects comfortably in every mode; 10 Gbps projects just over one core sequential** (~116% CPU in power-saver mode; single-connection pcap, with many connections the pool spreads the load).

## Key Findings

### Performance Characteristics

1. **Fast parsing**: HTTP packet structure validation in ~6 nanoseconds
2. **Flow processing**: Complete analysis in ~1.43 µs per packet (sequential, full analysis with matching)
3. **Matching cost**: browser matching ~16%; server matching ~17%
4. **Parallel**: ~410K pps with any worker count on this pcap (one connection, one worker); ~1.4× sequential with 8 workers and many connections
5. **10 Gbps capacity**: sequential projects to ~116% CPU, just over one core in power-saver mode

### Architectural Insights

HTTP processing relies on stateful flow tracking (per-connection `TtlCache`); the pool routes both directions of a connection to the same worker, which is required to pair a request with its response.

## Running Benchmarks

```bash
cargo bench -p huginn-net-http --features full --bench bench_http
```

For multi-run statistical analysis (5 sessions, median across runs):

```bash
./benches/run_bench.sh http
```

Use **Criterion output** for analysis, not the inline summary report (which uses fewer iterations and includes construction overhead).

---

*Hardware: x86_64, 14 CPUs, `power-saver` profile. Absolute numbers are hardware-specific; ratios and overheads transfer across machines.*
