# Benchmarks

```bash
powerprofilesctl set power-saver               # the profile of the numbers below
sudo sysctl -w net.core.rmem_default=8388608   # their buffer, 8 MB
./benches/run_bench.sh
powerprofilesctl set balanced
```

Takes about 30 minutes and leaves a report in `benches/reports/`. Add `live`, `tcp`, `http` or `tls` to run only that.

## Live capture

Correct fingerprints reading from a network interface on Linux:

| | 1 thread | 2 workers | 4 workers | 8 workers |
|---|---|---|---|---|
| TCP, 81K packets/s | 100% | 100% | 100% | 100% |
| TCP, 406K packets/s | 85.3% | 100% | 100% | 100% |
| TCP, 813K packets/s | 25.4% | 58.9% | 100% | 100% |
| HTTP/1, 81K packets/s | 100% | 100% | 100% | 100% |
| HTTP/1, 406K packets/s | 35.4% | 100% | 100% | 100% |
| HTTP/1, 813K packets/s | 15.2% | 39.3% | 99.9% | 100% |
| TLS, 10K handshakes/s | 100% | 100% | 100% | 100% |
| TLS, 50K handshakes/s | 79.3% | 100% | 100% | 100% |
| TLS, 100K handshakes/s | 47.0% | 82.8% | 100% | 100% |
| `HuginnNet`, 81K packets/s | 100% | 100% | 100% | 100% |
| `HuginnNet`, 406K packets/s | 42.9% | 67.0% | 100% | 100% |
| `HuginnNet`, 813K packets/s | 10.8% | 31.2% | 70.6% | 100% |

The lower of 2 runs on a 14-CPU laptop in power-saver mode, with the 8 MB buffer, January 2027.
81K, 406K and 813K packets/s are 1, 5 and 10 Gbps with full-size packets (1,500 bytes). The ones sent are smaller.
`HuginnNet` looks for the three protocols in the HTTP/1 packets.

The results depend on the machine, and this laptop also sends the traffic. Expect fewer losses on a server with
faster or more free cores. To check yours, see [lost packets](../huginn-net-tcp/README.md#lost-packets).

Speed without the network: [TCP](README-TCP.md), [HTTP](README-HTTP.md), [TLS](README-TLS.md).
