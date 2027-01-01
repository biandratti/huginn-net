# TLS benchmarks

The cost of each part, from memory and in one thread. For live capture and parallel mode, and how it was measured, see [the main page](README.md).

Each iteration is `tls12.pcap` 1,000 times, each one from another client: 1,000 packets, all of them a ClientHello.

| Operation | Time/Packet | Throughput |
|-----------|-------------|------------|
| TLS detection | ~15 ns | ~68M pps |
| Packet parsing | ~17 ns | ~59M pps |
| **Full analysis (JA4)** | ~11.2 us | ~89K pps |

- A ClientHello costs ~30 times more than a TCP packet: it is put together, parsed, and made into a JA4. That is why TLS gains the most with more workers.
- To see that a packet is not TLS is ~760 times cheaper.

The cost of the `JA4_s1` lists (`bench_ja4s1.rs`) is in [JA4S1.md](../huginn-net-tls/JA4S1.md):

```bash
cargo bench -p huginn-net-tls --bench bench_ja4s1 --features stable-v1
```
