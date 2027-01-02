# Benchmarks

```bash
powerprofilesctl set power-saver   # the profile of the numbers below
./benches/run_bench.sh
powerprofilesctl set balanced
```

Takes about 30 minutes and leaves a report in `benches/reports/`. Add `tcp`, `http` or `tls` to run only one.

## Live capture

Correct fingerprints reading from a network interface on Linux:

| | 1 thread | 2 workers | 4 workers | 8 workers |
|---|---|---|---|---|
| TCP, 81K packets/s | 100% | 100% | 100% | 100% |
| TCP, 406K packets/s | 74.1% | 99.8% | 100% | 100% |
| TCP, 813K packets/s | 29.0% | 78.6% | 99.9% | 99.9% |
| HTTP/1, 81K packets/s | 100% | 100% | 100% | 100% |
| HTTP/1, 406K packets/s | 38.8% | 98.0% | 99.7% | 100% |
| HTTP/1, 813K packets/s | 16.6% | 40.4% | 97.4% | 99.0% |
| TLS, 10K handshakes/s | 100% | 100% | 100% | 100% |
| TLS, 50K handshakes/s | 76.0% | 99.5% | 100% | 100% |
| TLS, 100K handshakes/s | 46.6% | 72.3% | 98.1% | 99.2% |

Median of 3 runs on a 14-CPU laptop in power-saver mode, January 2027.
81K, 406K and 813K packets/s are 1, 5 and 10 Gbps with full-size packets (1,500 bytes). The ones sent are smaller.

The results depend on the machine, and this laptop also sends the traffic. Expect fewer losses on a server with
faster or more free cores. To check yours, see [lost packets](../huginn-net-tcp/README.md#lost-packets).

Speed without the network: [TCP](README-TCP.md), [HTTP](README-HTTP.md), [TLS](README-TLS.md).
