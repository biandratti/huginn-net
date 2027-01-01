# HTTP Benchmark Analysis

Performance benchmarks for `huginn-net-http` library measuring browser detection, web server identification, and HTTP protocol analysis.

> **Numbers source**: Criterion.rs medians across 5 runs of `bench_http` (per-run throughput = run total ÷ 16,000 packets). The inline `measure_average_time` summary printed at the end of each run uses 3–10 iterations with no warmup and can drift 10–50% from Criterion; only Criterion output is authoritative.

> **Measured in power-saver mode** (laptop `power-saver` profile, CPU around 1 GHz on average, 2027-01-01): absolute values are well below what the same code does in a performance profile or on a server; ratios between rows hold. See the [master README](README.md).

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

> Each repetition of the pcap is a new connection (new SYN) on the same addresses and ports, and every one is reported: 1,000 requests and 1,000 responses per run, about 13 µs of processing per connection. The parallel benches also change the address and port of each client, and the HTTP/2 ones use other pcaps.

## Performance Results

### Sequential Mode (Single-Thread)

| Operation | Time/Packet | Throughput | Notes |
|-----------|-------------|------------|-------|
| Packet Parsing | ~17 ns | ~60M pps | Ethernet/IP/TCP header parsing |
| Full HTTP Analysis | ~832 ns | ~1.20M pps | Complete flow processing (request + response + matching) |
| With Browser Matching | ~791 ns | ~1.26M pps | UA → browser DB lookup |
| Without Browser Matching | ~681 ns | ~1.47M pps | Skip UA lookup |
| With Server Matching | ~842 ns | ~1.19M pps | Server header → server DB lookup |
| Without Server Matching | ~692 ns | ~1.44M pps | Skip server lookup |

> **Matching cost** — browser and server matching perform DB lookups on successful detection. Disable matching for use cases that only need flow tracking / header capture without UA fingerprinting.

### Feature-Specific Performance

| Feature | Without | With | Delta | Notes |
|---------|---------|------|-------|-------|
| Browser Matching | ~681 ns (1.47M pps) | ~791 ns (1.26M pps) | ~16% | UA → browser DB lookup |
| Server Matching | ~692 ns (1.44M pps) | ~842 ns (1.19M pps) | ~22% | Response header scan + DB lookup |
| Protocol Detection | — | ~679 ns (1.47M pps) | — | Fast-reject heuristic + parser dispatch |
| Header Analysis | — | ~675 ns (1.48M pps) | — | Per-packet header extraction |

### Cache Size Impact

| Cache Size | Time/Packet | Throughput | Notes |
|------------|-------------|------------|-------|
| Small (100) | ~667 ns | ~1.50M pps | The pcap is one connection, repeated |
| Large (10K) | ~668 ns | ~1.50M pps | The same |

**Note**: with one connection repeated, the size of the cache makes no difference.

### HTTP/2

The request of a real client, without TLS: 200 connections of 8 packets in each iteration (`http2-*.pcap`), without matching.

| Client | Time/Connection | Connections per second |
|--------|-----------------|------------------------|
| curl 8.5 | ~0.07 ms | ~14,000 |
| Firefox 159 | ~0.61 ms | ~1,640 |
| Chromium 156 | ~0.70 ms | ~1,430 |
| Chrome 157 | ~0.70 ms | ~1,420 |

Most of it is the HPACK decoder (`loona-hpack`), which builds its Huffman table again for each string. The fix is waiting upstream: [loona#249](https://github.com/bearcove/loona/pull/249).

### Parallel Mode (Multi-Worker)

This is the pool with queues: files, and live capture on other systems than Linux. On Linux each worker reads from the interface: see [Live capture](README.md#live-capture).

Each repetition of the pcap has its own client address and port, so it is another connection, and the 1,000 connections spread across the workers. `1 (seq)` is the same packets without a pool. Each iteration starts the pool, queues all 16,000 packets, waits until every packet is processed and stops the pool. It fails if a packet or a result is lost.

| Workers | Time/Packet | Throughput | vs Sequential | 1 Gbps CPU | 10 Gbps CPU |
|---------|-------------|------------|---------|------------|-------------|
| 1 (seq) | ~819 ns | ~1.22M pps | 1.00x | ~6.7% ✓ | ~67% ✓ |
| 2 | ~1.20 µs | ~834K pps | 0.68x | ~9.7% ✓ | ~97% ✓ |
| 4 | ~932 ns | ~1.07M pps | 0.88x | ~7.6% ✓ | ~76% ✓ |
| 8 | ~989 ns | ~1.01M pps | 0.83x | ~8.0% ✓ | ~80% ✓ |

**Key Insight**: HTTP/1 is a little below sequential, also with 1,000 connections. Dispatching a packet (a clone, its route, a queue hop) costs about as much as processing it, and one thread dispatches every packet. HTTP/2 in parallel is not measured.

### Network Capacity

> **Projections, not measurements** — CPU values below are `target_pps / measured_pps × 100`, not run under sustained packet load; see the [master README](README.md) for methodology details.

| Scenario | Sequential | 2 Workers | 4 Workers | 8 Workers |
|----------|-----------|-----------|-----------|-----------|
| 1 Gbps (81,274 pps) | ~6.7% ✓ | ~9.7% ✓ | ~7.6% ✓ | ~8.0% ✓ |
| 10 Gbps (812,740 pps) | ~67% ✓ | ~97% ✓ | ~76% ✓ | ~80% ✓ |

**HTTP/1 projects to handle 10 Gbps in all modes, even in power-saver mode.** With HTTP/2 it depends on the number of new connections, not of packets.

## Key Findings

### Performance Characteristics

1. **Fast parsing**: HTTP packet structure validation in ~17 nanoseconds
2. **Flow processing**: Complete analysis in ~832 ns per packet (sequential, full analysis with matching)
3. **Matching cost**: browser matching ~16%; server matching ~22%
4. **Parallel**: up to ~1.07M pps with 4 workers and 1,000 connections, against ~1.22M pps sequential
5. **10 Gbps capacity**: sequential projects to ~68% of one core in power-saver mode
6. **HTTP/2**: up to ~0.70 ms per connection, most of it HPACK

### Architectural Insights

HTTP processing relies on stateful flow tracking (`HttpFlows`); the pool routes both directions of a connection to the same worker, which is required to pair a request with its response.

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
