# TLS benchmarks

1,000 ClientHellos from 1,000 clients, read from memory. See [how to run them](README.md).

| ClientHellos/s | 1 thread | 2 workers | 4 workers | 8 workers |
|---|---|---|---|---|
| Live capture on Linux | 47.2K | 79.4K | 144K | 238K |
| Files, macOS and Windows | 72.9K | 79.3K | 143K | 227K |

In the first row, 1 thread is parallel mode with one worker; in the second, sequential mode. Both were measured on Linux.

| Time per ClientHello | |
|---|---|
| Read the headers of IP and TCP | 4.7 ns |
| Full analysis | 12.0 us |
| Full analysis, with ALPN | 17.6 us |

For `JA4_s1`, see [JA4S1.md](../huginn-net-tls/JA4S1.md).
