# HTTP benchmarks

16,000 packets from 1,000 clients, read from memory. See [how to run them](README.md).

## HTTP/1

| Packets/s | 1 thread | 2 workers | 4 workers | 8 workers |
|---|---|---|---|---|
| Live capture on Linux | 587K | 910K | 1.44M | 2.57M |
| Files, macOS and Windows | 933K | 715K | 1.01M | 813K |

In the first row, 1 thread is parallel mode with one worker; in the second, sequential mode. Both were measured on Linux.

For files, one thread is enough.

| Time per packet | |
|---|---|
| Read the headers of IP and TCP | 16.3 ns |
| Without the database | 689 ns |
| Full analysis | 784 ns |

## HTTP/2

| Time per connection | |
|---|---|
| curl 8.5 | 0.07 ms |
| Firefox 159 | 0.58 ms |
| Chromium 156 | 0.67 ms |
| Chrome 157 | 0.68 ms |

Most of it is the HPACK decoder. The fix is waiting upstream: [loona#249](https://github.com/bearcove/loona/pull/249).
