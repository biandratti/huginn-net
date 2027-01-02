# TCP benchmarks

43,000 packets from 1,000 clients, read from memory. See [how to run them](README.md).

| Packets/s | 1 thread | 2 workers | 4 workers | 8 workers |
|---|---|---|---|---|
| Live capture on Linux | 1.29M | 1.91M | 3.23M | 5.99M |
| Files, macOS and Windows | 1.97M | 1.09M | 1.07M | 766K |

In the first row, 1 thread is parallel mode with one worker; in the second, sequential mode. Both were measured on Linux.

For files, use one thread.

| Time per packet | |
|---|---|
| Read the headers | 7.7 ns |
| Without the database | 351 ns |
| Full analysis | 362 ns |
