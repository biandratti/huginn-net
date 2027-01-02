# TCP benchmarks

43,000 packets from 1,000 clients, read from memory. See [how to run them](README.md).

| Packets/s | 1 thread | 2 workers | 4 workers | 8 workers |
|---|---|---|---|---|
| Live capture on Linux | 1.30M | 1.95M | 3.43M | 6.13M |
| Files, macOS and Windows | 1.94M | 1.03M | 1.03M | 752K |

In the first row, 1 thread is parallel mode with one worker; in the second, sequential mode. Both were measured on Linux.

For files, use one thread.

| Time per packet | |
|---|---|
| Read the headers | 7.6 ns |
| Without the database | 358 ns |
| Full analysis | 371 ns |
