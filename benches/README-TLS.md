# TLS Benchmark Analysis

Performance analysis of `huginn-net-tls` library for JA4 fingerprinting with sequential and parallel processing modes.

> **Numbers source**: Criterion.rs medians across 5 runs of `bench_tls` (per-run throughput = run total ÷ 1,000 packets). The inline `measure_average_time` summary printed at the end of each run uses 3–10 iterations with no warmup and can diverge from Criterion; only Criterion output is authoritative.

> **Measured in power-saver mode** (laptop `power-saver` profile, CPU around 1 GHz on average, 2026-12-06): absolute values are well below what the same code does in a performance profile or on a server; ratios between rows hold. See the [master README](README.md).

## Test Data

PCAP dataset: `tls12.pcap` repeated 1000x for statistical stability.

| Metric | Value |
|--------|-------|
| Total packets per iteration | 1,000 (`tls12.pcap` × 1,000, each repetition its own connection) |
| TLS handshakes | per-PCAP, dominated by ClientHello |
| Effectiveness | JA4 computed once per flow (TCP reassembly required) |

## Performance Results

### Sequential Mode (Single-Thread)

| Operation | Time/Packet | Throughput | Notes |
|-----------|-------------|------------|-------|
| TLS Detection | ~11 ns | ~88M pps | `is_tls_traffic` first-byte check only |
| Packet Parsing | ~5.5 ns | ~183M pps | Ethernet/IP/TCP header parsing |
| Full TLS Processing | ~11.6 µs | ~86K pps | ClientHello parse + JA4 calculation via `TtlCache` |

> **TLS is ~30× slower than TCP per packet** because ClientHello processing dominates: TCP reassembly across multiple segments, ALPN/cipher/extension parsing, and JA4 string assembly. Detection (`is_tls_traffic`) is cheap; full processing is expensive.

### Parallel Mode (Multi-Worker)

Each iteration starts the pool, dispatches all 1,000 packets (queues large enough that none is dropped), waits until every packet is processed and stops the pool.

| Workers | Time/Packet | Throughput | vs Sequential | 1 Gbps CPU | 10 Gbps CPU |
|---------|-------------|------------|---------|------------|-------------|
| 1 (seq) | ~11.6 µs | ~86K pps | 1.00x | ~95% ✓ | ~945% **[OVERLOAD]** |
| 2 | ~11.6 µs | ~87K pps | 1.01x | ~94% ✓ | ~939% **[OVERLOAD]** |
| 4 | ~6.5 µs | ~153K pps | 1.78x | ~53% ✓ | ~530% **[OVERLOAD]** |
| 8 | ~3.8 µs | ~263K pps | 3.06x | ~31% ✓ | ~309% **[OVERLOAD]** |

**Key Insight**: each repetition of `tls12.pcap` is its own connection, so the 1,000 ClientHellos spread across the workers: ~1.8× sequential with 4 workers, ~3.1× with 8. With 2 workers what each packet pays to reach a worker (a clone, a queue hop) and the pool start/stop cancel the gain. With more flows the gain grows: with the addresses rewritten so every packet is its own flow, 8 workers reach ~302K pps against ~74K pps sequential, ~4.1× (see [Many flows](README.md#many-flows)). Reassembly and JA4 dominate the per-packet cost, so the dispatch is cheap next to it.

### Network Capacity

> **Projections, not measurements** — CPU values below are `target_pps / measured_pps × 100`, not run under sustained packet load; see the [master README](README.md) for methodology details.

| Scenario | Sequential | 2 Workers | 4 Workers | 8 Workers |
|----------|-----------|-----------|-----------|-----------|
| 1 Gbps (81,274 pps) | ~95% ✓ | ~94% ✓ | ~53% ✓ | ~31% ✓ |
| 10 Gbps (812,740 pps) | ~945% **[OVERLOAD]** | ~939% **[OVERLOAD]** | ~530% **[OVERLOAD]** | ~309% **[OVERLOAD]** |

**1 Gbps projects within one core in power-saver mode** (~95% CPU sequential, ~31% with 8 workers). **10 Gbps projects out of reach** on this hardware, even with 8 workers (~309%).

## Key Findings

### Performance Characteristics

1. **Fast detection**: TLS byte-level validation in ~11 nanoseconds per packet, cheap to filter non-TLS flows
2. **Processing**: complete JA4 fingerprinting in ~11.6 µs per packet (sequential), dominated by TCP reassembly state management
3. **Detection-to-processing ratio**: ~1,000×, large headroom for filtering before paying the JA4 cost
4. **Parallel**: ~1.8× sequential with 4 workers and ~3.1× with 8 on this pcap (1,000 connections); ~4.1× with 8 workers when every packet is its own flow
5. **1 Gbps**: sequential projects to ~95% CPU, ~31% with 8 workers, in power-saver mode
6. **10 Gbps not projected feasible** on this hardware

### Architectural Insights

The pool routes both directions of a connection to the same worker (`packet_hash::hash_flow`), required for correct stateful TCP reassembly of fragmented ClientHello messages. Each worker keeps its own `TtlCache<FlowKey, TlsFlow>` for in-flight handshakes; packets without a flow (not IP, too short) go to worker 0, which finds nothing in them.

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
