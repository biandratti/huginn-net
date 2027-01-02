# TLS benchmarks

1,000 ClientHellos from 1,000 clients, read from memory. See [how to run them](README.md).

| ClientHellos/s | 1 thread | 2 workers | 4 workers | 8 workers |
|---|---|---|---|---|
| Live capture on Linux | 45.8K | 77.5K | 144K | 248K |
| Files, macOS and Windows | 74.7K | 77.7K | 142K | 231K |

In the first row, 1 thread is parallel mode with one worker; in the second, sequential mode. Both were measured on Linux.

| Time per ClientHello | |
|---|---|
| Read the headers of IP and TCP | 4.7 ns |
| Full analysis | 11.7 us |
| Full analysis, with ALPN | 17.1 us |

For `JA4_s1`, see [JA4S1.md](../huginn-net-tls/JA4S1.md).
