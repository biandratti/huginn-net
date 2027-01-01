# TLS Benchmark Analysis

Performance analysis of `huginn-net-tls` library for JA4 fingerprinting with sequential and parallel processing modes.

> **Numbers source**: Criterion.rs medians across 5 runs of `bench_tls` (per-run throughput = run total ÷ 1,000 packets). The inline `measure_average_time` summary printed at the end of each run uses 3–10 iterations with no warmup and can diverge from Criterion; only Criterion output is authoritative.

> **Measured in power-saver mode** (laptop `power-saver` profile, CPU around 1 GHz on average, 2027-01-01): absolute values are well below what the same code does in a performance profile or on a server; ratios between rows hold. See the [master README](README.md).

## Test Data

PCAP dataset: `tls12.pcap` repeated 1000x for statistical stability.

| Metric | Value |
|--------|-------|
| Total packets per iteration | 1,000 (`tls12.pcap` × 1,000, each repetition with its own client address and port) |
| TLS handshakes | per-PCAP, dominated by ClientHello |
| Effectiveness | JA4 computed once per flow (TCP reassembly required) |

## Performance Results

### Sequential Mode (Single-Thread)

| Operation | Time/Packet | Throughput | Notes |
|-----------|-------------|------------|-------|
| TLS Detection | ~15 ns | ~68M pps | `is_tls_traffic` first-byte check only |
| Packet Parsing | ~17 ns | ~59M pps | Ethernet/IP/TCP header parsing |
| Full TLS Processing | ~11.2 µs | ~89K pps | ClientHello parse + JA4 calculation via `TlsFlows` |

> **TLS is ~30× slower than TCP per packet** because ClientHello processing dominates: TCP reassembly across multiple segments, ALPN/cipher/extension parsing, and JA4 string assembly. Detection (`is_tls_traffic`) is cheap; full processing is expensive.

### Parallel Mode (Multi-Worker)

This is the pool with queues: files, and live capture on other systems than Linux. On Linux each worker reads from the interface: see [Live capture](README.md#live-capture).

`1 (seq)` is the same packets without a pool. Each iteration starts the pool, queues all 1,000 packets, waits until every packet is processed and stops the pool. It fails if a packet or a result is lost.

| Workers | Time/Packet | Throughput | vs Sequential | 1 Gbps CPU | 10 Gbps CPU |
|---------|-------------|------------|---------|------------|-------------|
| 1 (seq) | ~11.4 µs | ~87K pps | 1.00x | ~93% ✓ | ~930% **[OVERLOAD]** |
| 2 | ~11.3 µs | ~89K pps | 1.02x | ~92% ✓ | ~915% **[OVERLOAD]** |
| 4 | ~6.3 µs | ~158K pps | 1.81x | ~51% ✓ | ~514% **[OVERLOAD]** |
| 8 | ~3.7 µs | ~269K pps | 3.08x | ~30% ✓ | ~302% **[OVERLOAD]** |

**Key Insight**: each repetition of `tls12.pcap` is its own connection, so the 1,000 ClientHellos spread across the workers: ~1.8× sequential with 4 workers, ~3.1× with 8. With 2 workers what each packet pays to reach a worker (a clone, a queue hop) and the pool start/stop cancel the gain. Reassembly and JA4 dominate the per-packet cost, so the dispatch is cheap next to it.

### Network Capacity

> **Projections, not measurements** — CPU values below are `target_pps / measured_pps × 100`, not run under sustained packet load; see the [master README](README.md) for methodology details.

| Scenario | Sequential | 2 Workers | 4 Workers | 8 Workers |
|----------|-----------|-----------|-----------|-----------|
| 1 Gbps (81,274 pps) | ~93% ✓ | ~92% ✓ | ~51% ✓ | ~30% ✓ |
| 10 Gbps (812,740 pps) | ~930% **[OVERLOAD]** | ~915% **[OVERLOAD]** | ~514% **[OVERLOAD]** | ~302% **[OVERLOAD]** |

**1 Gbps projects within one core in power-saver mode** (~93% CPU sequential, ~30% with 8 workers). **10 Gbps projects out of reach** on this hardware, even with 8 workers (~302%).

## Key Findings

### Performance Characteristics

1. **Fast detection**: TLS byte-level validation in ~15 nanoseconds per packet, cheap to filter non-TLS flows
2. **Processing**: complete JA4 fingerprinting in ~11.2 µs per packet (sequential), dominated by TCP reassembly state management
3. **Detection-to-processing ratio**: ~760×, large headroom for filtering before paying the JA4 cost
4. **Parallel**: ~1.8× sequential with 4 workers and ~3.1× with 8 (1,000 connections)
5. **1 Gbps**: sequential projects to ~91% CPU, ~30% with 8 workers, in power-saver mode
6. **10 Gbps not projected feasible** on this hardware

### Architectural Insights

The pool routes both directions of a connection to the same worker (`packet_hash::hash_connection`): every segment of a ClientHello, and the connection's FIN or RST, reach the worker that tracks it. Each worker keeps its own `TlsFlows` for in-flight handshakes; a packet that is not TCP is not queued, and is counted as `ignored`.

Unlike TCP and HTTP, TLS cost is dominated by per-flow reassembly rather than dispatch overhead: more workers help only when there are more flows.

## JA4_s1 list cost

Signature-level (`bench_ja4s1.rs`, not packet TLS). Command and numbers:
[huginn-net-tls/JA4S1.md](../huginn-net-tls/JA4S1.md).

```bash
cargo bench -p huginn-net-tls --bench bench_ja4s1 --features stable-v1
```

## Running Benchmarks

```bash
cargo bench -p huginn-net-tls --bench bench_tls
```

For multi-run statistical analysis (5 sessions, median across runs):

```bash
./benches/run_bench.sh tls
```

Use **Criterion output** for analysis, not the inline summary report (which uses fewer iterations and includes construction overhead per iteration).

---

*Hardware: x86_64, 14 CPUs, `power-saver` profile. Absolute numbers are hardware-specific; ratios and overheads transfer across machines.*
