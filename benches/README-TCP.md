# TCP benchmarks

The cost of each part, from memory and in one thread. For live capture and parallel mode, and how it was measured, see [the main page](README.md).

Each iteration is `macos_tcp_flags.pcap` 1,000 times: 43,000 packets, with 1,000 SYN, 1,000 SYN+ACK, 2,000 MTU and 2,000 uptime results.

| Operation | Time/Packet | Throughput |
|-----------|-------------|------------|
| Packet parsing | ~18 ns | ~55M pps |
| **Full analysis** | ~373 ns | ~2.68M pps |
| Without OS matching | ~357 ns | ~2.80M pps |
| With MTU matching | ~380 ns | ~2.63M pps |
| Without MTU matching | ~374 ns | ~2.67M pps |

- OS matching costs ~4%, and MTU matching ~2%.
- The size of the connection table (100 or 10,000) makes no difference here: it is one connection, repeated.
