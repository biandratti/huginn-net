# HTTP benchmarks

The cost of each part, from memory and in one thread. For live capture and parallel mode, and how it was measured, see [the main page](README.md).

## HTTP/1

Each iteration is `http-simple-get.pcap` 1,000 times: 16,000 packets, with 1,000 requests and 1,000 responses. Only 1 packet in 8 has HTTP headers.

| Operation | Time/Packet | Throughput |
|-----------|-------------|------------|
| Packet parsing | ~17 ns | ~60M pps |
| **Full analysis** | ~832 ns | ~1.20M pps |
| With browser matching | ~791 ns | ~1.26M pps |
| Without browser matching | ~681 ns | ~1.47M pps |
| With server matching | ~842 ns | ~1.19M pps |
| Without server matching | ~692 ns | ~1.44M pps |

- Browser matching costs ~16%, and server matching ~22%.
- The size of the connection table (100 or 10,000) makes no difference here: it is one connection, repeated.

## HTTP/2

The request of a real client, without TLS and without matching: 200 connections of 8 packets in each iteration (`http2-*.pcap`). In parallel it is not measured.

| Client | Time/Connection | Connections per second |
|--------|-----------------|------------------------|
| curl 8.5 | ~0.07 ms | ~14,000 |
| Firefox 159 | ~0.61 ms | ~1,640 |
| Chromium 156 | ~0.70 ms | ~1,430 |
| Chrome 157 | ~0.70 ms | ~1,420 |

Most of it is the HPACK decoder (`loona-hpack`), which builds its Huffman table again for each string. The fix is waiting upstream: [loona#249](https://github.com/bearcove/loona/pull/249).
