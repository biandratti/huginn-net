# Benchmarks

Measured on a laptop (x86_64, 14 CPUs) with the `power-saver` profile, 2027-01-01. The numbers are low on purpose: a server or another profile is faster. Each one is the median of 5 runs.

## Live capture

What an analyzer reads from a network interface on Linux, where each worker reads its own packets:

| Protocol | Workers | Without loss | Most it reads | vs Sequential |
|----------|---------|--------------|---------------|---------------|
| **TCP** | 1 (seq) | 189K pps | 322K pps | 1.00x |
| | 2 | 292K pps | 624K pps | 1.94x |
| | 4 | 442K pps | 1,011K pps | 3.14x |
| | 8 | 615K pps | 979K pps | 3.04x |
| **HTTP/1** | 1 (seq) | 147K pps | 293K pps | 1.00x |
| | 2 | 260K pps | 474K pps | 1.62x |
| | 4 | 401K pps | 811K pps | 2.77x |
| | 8 | 621K pps | 952K pps | 3.25x |
| **TLS** | 1 (seq) | 25K pps | 29K pps | 1.00x |
| | 2 | 51K pps | 58K pps | 2.00x |
| | 4 | 108K pps | 124K pps | 4.28x |
| | 8 | 109K pps | 224K pps | 7.72x |

- **Without loss**: the highest rate at which no packet is dropped. Use this one to choose a mode.
- **Most it reads**: when packets come faster than it can read, so many are dropped. "vs Sequential" compares this one.
- 1 Gbps with packets of the usual size is 81K pps: TCP and HTTP/1 read it without loss with one thread. 10 Gbps is 813K pps: no mode read it without loss on this laptop.
- In TLS every packet is a ClientHello, the most expensive one. Real traffic has few.
- "Without loss" changes from one run to the next: sequential TCP gave from 111K to 243K pps.

The bench sends 10,000 connections again and again through a virtual cable. It needs no root, and does not touch the network of the machine. It fails if a packet is neither processed nor counted in `dropped`, or if parallel mode does not give the results of sequential mode. In its report, the high `dropped` is on purpose: it sends much more than can be read.

## Analysis only, from memory

What it costs to process a packet, without reading it from the interface. Use these to compare a change with the code before it.

| Protocol | Time/Packet | Throughput | Details |
|----------|-------------|------------|---------|
| **TCP** | ~373 ns | ~2.68M pps | [TCP](README-TCP.md) |
| **HTTP/1** | ~832 ns | ~1.20M pps | [HTTP](README-HTTP.md) |
| **TLS** | ~11.2 us | ~89K pps | [TLS](README-TLS.md) |

Parallel mode from memory, against sequential mode or one reader:

| Workers | TCP | HTTP/1 | TLS |
|---------|-----|--------|-----|
| **Queues** (files, macOS and Windows): 2 | 0.45x | 0.68x | 1.02x |
| 4 | 0.45x | 0.88x | 1.81x |
| 8 | 0.42x | 0.83x | 3.08x |
| **Readers** (live capture on Linux): 2 | 1.62x | 1.58x | 1.55x |
| 4 | 3.26x | 3.02x | 3.22x |
| 8 | 5.51x | 6.20x | 5.70x |

- With queues, one thread reads for all the workers. To hand a packet to a worker costs as much as to process it, or more, except in TLS.
- The readers were measured with the `balanced` profile.
- Each run fails if a packet or a result is lost.

## Run them

```bash
./benches/run_bench.sh live   # Linux, about 15 minutes
./benches/run_bench.sh tcp    # also http and tls
RUNS=1 ./benches/run_bench.sh live   # one run, not five
```

The reports go to `benches/reports/`. For `tcp`, `http` and `tls`, use the numbers of Criterion: the summary at the end of each run has few iterations.
