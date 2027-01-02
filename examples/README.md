### Get network interface
```
ip link show
```

### Before a live capture, on Linux
```
sudo sysctl -w net.core.rmem_default=8388608   # 8 MB, until the next reboot
```
With the default buffer, 208 KB, packets are lost when many come at once: see `DROPPED` in the [metrics](#metrics).

### Smoke test (PCAP / optional live)

Before a release, or locally after touching examples:

```
# PCAP only (no root)
./scripts/smoke-examples.sh

# Also open a live capture for a few seconds on INTERFACE (may need root)
./scripts/smoke-examples.sh -i eth0
```

### Output

Each event is one line: the observed signature, then the matcher result.

An HTTP/2 client gives two lines: `REQUEST`, with its p0f signature, and `AKAMAI`, with its Akamai fingerprint. The second one
is of the connection, so it comes once, with its first HTTP/2 request. HTTP/2 over TLS is only read with a key log (`--keylog`, in `cli` and `cli-http`).

Analysis events go to **stdout**. Operational messages (`Starting capture...`, stats) go to **stderr** and, with `-l`, to that file. The multi-line block (`[TCP SYN]`, `OS:`, `Sig:`) remains the `Display` of the library types.

### Process packages

Each example builds with `--features full`, or with only the analyses you select. A feature you leave out is omitted from that binary.

#### Full Analysis (TCP, HTTP, TLS)
```
# Build example
cargo build --release --example cli -p huginn-net --features full

# Live capture, one thread
sudo RUST_LOG=info RUST_BACKTRACE=1 ./target/release/examples/cli -l capture.log live single -i <INTERFACE>

# Live capture, 4 workers
sudo RUST_LOG=info RUST_BACKTRACE=1 ./target/release/examples/cli -l capture.log live parallel -i <INTERFACE> -w 4

# pcap or pcapng file
RUST_LOG=info RUST_BACKTRACE=1 ./target/release/examples/cli -l capture.log file -f <CAPTURE_FILE>

# Filtering examples
# Filter by port, in both directions (e.g., HTTPS on port 443)
sudo RUST_LOG=info RUST_BACKTRACE=1 ./target/release/examples/cli -l capture.log -p 443 live single -i <INTERFACE>

# Filter by IP address
sudo RUST_LOG=info RUST_BACKTRACE=1 ./target/release/examples/cli -l capture.log -I 192.168.1.100 live single -i <INTERFACE>

# Filter by both port and IP (both conditions must match)
sudo RUST_LOG=info RUST_BACKTRACE=1 ./target/release/examples/cli -l capture.log -p 443 -I 192.168.1.100 live single -i <INTERFACE>

# Filter a file by port
RUST_LOG=info RUST_BACKTRACE=1 ./target/release/examples/cli -l capture.log -p 80 file -f traffic.pcap
```

#### TLS-Only Analysis
```
# Build example
cargo build --release --example cli-tls -p huginn-net-tls --features full

sudo RUST_LOG=info RUST_BACKTRACE=1 ./target/release/examples/cli-tls -l tls-capture.log live single -i <INTERFACE>

# Live capture - Sequential mode (single-threaded)
sudo RUST_LOG=info RUST_BACKTRACE=1 ./target/release/examples/cli-tls -l tls-capture.log live single -i <INTERFACE>

# Live capture - Parallel mode (multi-threaded)
# -w: number of worker threads
sudo RUST_LOG=info RUST_BACKTRACE=1 ./target/release/examples/cli-tls -l tls-capture.log live parallel -i <INTERFACE> -w 4

# Example for high load scenarios (more workers)
sudo RUST_LOG=info RUST_BACKTRACE=1 ./target/release/examples/cli-tls -l tls-capture.log live parallel -i <INTERFACE> -w 8

# pcap or pcapng file
RUST_LOG=info RUST_BACKTRACE=1 ./target/release/examples/cli-tls -l tls-capture.log file -f <CAPTURE_FILE>

# Filtering examples
# Filter by port, in both directions (HTTPS only)
sudo RUST_LOG=info RUST_BACKTRACE=1 ./target/release/examples/cli-tls -l tls-capture.log -p 443 live single -i <INTERFACE>

# Filter by IP address
sudo RUST_LOG=info RUST_BACKTRACE=1 ./target/release/examples/cli-tls -l tls-capture.log -I 192.168.1.100 live single -i <INTERFACE>

# Filter by both port and IP (both conditions must match)
sudo RUST_LOG=info RUST_BACKTRACE=1 ./target/release/examples/cli-tls -l tls-capture.log -p 443 -I 192.168.1.100 live parallel -i <INTERFACE> -w 4

# File with filtering
RUST_LOG=info RUST_BACKTRACE=1 ./target/release/examples/cli-tls -l tls-capture.log -p 443 file -f <CAPTURE_FILE>
```

#### TCP-Only Analysis
```
# Build example
cargo build --release --example cli-tcp -p huginn-net-tcp --features full

sudo RUST_LOG=info RUST_BACKTRACE=1 ./target/release/examples/cli-tcp -l tcp-capture.log live single -i <INTERFACE>

# Live capture - Parallel mode (multi-threaded, hash-based worker assignment)
# -w: number of worker threads
sudo RUST_LOG=info RUST_BACKTRACE=1 ./target/release/examples/cli-tcp -l tcp-capture.log live parallel -i <INTERFACE> -w 4

# Example for high load scenarios (more workers)
sudo RUST_LOG=info RUST_BACKTRACE=1 ./target/release/examples/cli-tcp -l tcp-capture.log live parallel -i <INTERFACE> -w 8

# pcap or pcapng file
RUST_LOG=info RUST_BACKTRACE=1 ./target/release/examples/cli-tcp -l tcp-capture.log file -f <CAPTURE_FILE>

# Filtering examples
# Filter by port, in both directions (e.g., SSH on port 22)
sudo RUST_LOG=info RUST_BACKTRACE=1 ./target/release/examples/cli-tcp -l tcp-capture.log -p 22 live single -i <INTERFACE>

# Filter by IP address
sudo RUST_LOG=info RUST_BACKTRACE=1 ./target/release/examples/cli-tcp -l tcp-capture.log -I 192.168.1.100 live single -i <INTERFACE>

# Filter by both port and IP (both conditions must match)
sudo RUST_LOG=info RUST_BACKTRACE=1 ./target/release/examples/cli-tcp -l tcp-capture.log -p 443 -I 192.168.1.100 live parallel -i <INTERFACE> -w 4

# File with filtering
RUST_LOG=info RUST_BACKTRACE=1 ./target/release/examples/cli-tcp -l tcp-capture.log -p 22 file -f <CAPTURE_FILE>
```

#### HTTP-Only Analysis
```
# Build example
cargo build --release --example cli-http -p huginn-net-http --features full

sudo RUST_LOG=info RUST_BACKTRACE=1 ./target/release/examples/cli-http -l http-capture.log live single -i <INTERFACE>

# Live capture - Sequential mode (single-threaded)
sudo RUST_LOG=info RUST_BACKTRACE=1 ./target/release/examples/cli-http -l http-capture.log live single -i <INTERFACE>

# Live capture - Parallel mode (multi-threaded, flow-based routing)
# -w: number of worker threads
sudo RUST_LOG=info RUST_BACKTRACE=1 ./target/release/examples/cli-http -l http-capture.log live parallel -i <INTERFACE> -w 2

# Example with more workers
sudo RUST_LOG=info RUST_BACKTRACE=1 ./target/release/examples/cli-http -l http-capture.log live parallel -i <INTERFACE> -w 4

# pcap or pcapng file
RUST_LOG=info RUST_BACKTRACE=1 ./target/release/examples/cli-http -l http-capture.log file -f <CAPTURE_FILE>

# Filtering examples
# Filter by port, in both directions (HTTP on port 80)
sudo RUST_LOG=info RUST_BACKTRACE=1 ./target/release/examples/cli-http -l http-capture.log -p 80 live single -i <INTERFACE>

# Filter by IP address
sudo RUST_LOG=info RUST_BACKTRACE=1 ./target/release/examples/cli-http -l http-capture.log -I 192.168.1.100 live single -i <INTERFACE>

# Filter by both port and IP (both conditions must match)
sudo RUST_LOG=info RUST_BACKTRACE=1 ./target/release/examples/cli-http -l http-capture.log -p 80 -I 192.168.1.100 live parallel -i <INTERFACE> -w 2

# File with filtering
RUST_LOG=info RUST_BACKTRACE=1 ./target/release/examples/cli-http -l http-capture.log -p 80 file -f <CAPTURE_FILE>
```

#### HTTPS with a key log

Shows the requests of HTTPS connections, and the Akamai fingerprint of the HTTP/2 ones, with the secrets that the client writes to the file in `SSLKEYLOGFILE`. Only for test data: the results have the URLs of HTTPS requests.

```
# Build example. For `cli`: --example cli -p huginn-net --features full,http-keylog
cargo build --release --example cli-http -p huginn-net-http --features full,keylog

# A capture of this repository, with its key log
./target/release/examples/cli-http -l http-capture.log --keylog pcap/keylog/tls13-chrome.keys file -f pcap/keylog/tls13-chrome.pcap

# Live: start the capture first. The key log may not exist yet
sudo ./target/release/examples/cli-http -l http-capture.log --keylog $HOME/keys.log -p 443 live single -i <INTERFACE>
```

Then, in another terminal, start one client:

```
SSLKEYLOGFILE=$HOME/keys.log google-chrome --user-data-dir=/tmp/chrome-test --disable-quic

SSLKEYLOGFILE=$HOME/keys.log firefox

SSLKEYLOGFILE=$HOME/keys.log curl -s -o /dev/null https://www.wikipedia.org
```

An HTTP/2 client gives a line like this one, of Chrome 159:

```
HTTP  AKAMAI         127.0.0.1:36790        → 127.0.0.1:8454                1:65536;2:0;4:6291456;6:262144|15663105|0|m,a,s,p         —
```

- The path of the key log has to be absolute.
- Chrome: `--user-data-dir` starts a new Chrome, because one that is already open does not read the variable. `--disable-quic` is for HTTP/3, which is not read.
- Firefox: close it first. The one of snap has its own `/tmp`, so the key log cannot be there.
- `NO KEYS` also counts the other programs of the machine, which write no secrets.
- Delete the key log when you finish: with it, a capture of that traffic can be decrypted.

#### Stopping

Ctrl-C stops the capture. `--drain-delay <SECS>` (default 0), set before the subcommand, keeps capturing and processing for this long after it, so connections in progress can complete. What was read is always processed.

```
# Keep capturing 10 s after Ctrl-C
sudo RUST_LOG=info ./target/release/examples/cli-tcp -l tcp-capture.log --drain-delay 10 live parallel -i <INTERFACE> -w 4
```

#### Metrics

Every CLI reports the analyzer metrics while it runs, and once more, final, when it stops. They do not depend on results, so a quiet or filtered live capture still reports them.

- **On a terminal**, the metrics stay in a table at the bottom, below the results, redrawn every second. Every `--stats-interval <SECS>` seconds (default 10; 0: only at the end) they are also written to the `-l` file.
- **When stdout is not a terminal** (piped or redirected), nothing is drawn: the metrics are logged to stderr and the `-l` file every `--stats-interval` seconds.

The table, built from `stats().snapshot().metrics()` (the same values a Prometheus or OpenTelemetry bridge would export), has one row per protocol and, in parallel mode, one row per worker:

```
── stats · 00:00:31 · parallel, 4 workers ──────────────────────────────────────────────
        PROCESSED     RATE    IGNORED  FILTERED  ERRORS  REPEATED  EVICTED  DROPPED   RESULTS
TCP        48,000  16.0K/s      9,000         0       3         9        0       12   SYN 600  SYNACK 132  MTU-CLIENT 600  MTU-SERVER 132  UPTIME-CLIENT 410  UPTIME-SERVER 98
  w0        4,800   1.6K/s          -         0       0         2        0        0
  w1        9,600   3.2K/s          -         0       0         4        0        0
  w2       14,400   4.8K/s          -         0       3         3        0        0
  w3       19,200   6.4K/s          -         0       0         0        0       12
```

- `RATE` is packets processed per second since the previous redraw.
- `IGNORED` counts the packets that are not TCP, such as UDP. They are not processed and reach no worker.
- `REPEATED` counts the copies of a SYN or SYN+ACK, which are not reported again. Only TCP has it.
- `EVICTED` counts the connections dropped for lack of room with results pending.
- `INCOMPLETE` counts the requests, responses and ClientHellos that started to arrive, but whose connection ended before they were complete. Only HTTP and TLS have it.
- `DROPPED` counts the packets that the system dropped before they were read: make [the buffer](#before-a-live-capture-on-linux) larger, or use more workers. Only Linux says it.
- `ERRORS`, `EVICTED` and `DROPPED` turn bold red above zero.
- Each result kind has the color of its rows above.
- `NO KEYS` counts the TLS connections whose secrets are not in the key log. Only HTTP has it, in a build with the key log. It is 0 without `--keylog`.
- A column is shown if some row has its metric. `-` is a metric that the row does not have.
- The worker rows appear in parallel mode only. `cli` has them for each protocol (`TCP`, `HTTP`, `TLS`).

The log lines keep the text form:

```
tcp: packets=43 ignored=0 processed=43 filtered=0 errors=0 dropped=0 repeated=0 evicted=0 results[syn=1 syn_ack=1 client_mtu=1 server_mtu=1 client_uptime=1 server_uptime=1]
```

In parallel mode, one more line per worker.

```
# Metrics below the results, and in tcp-capture.log every 5 s, during a parallel live capture
sudo RUST_LOG=info ./target/release/examples/cli-tcp -l tcp-capture.log --stats-interval 5 live parallel -i <INTERFACE> -w 4
```

#### Differences between examples:
- **`cli`**: Full analysis (TCP fingerprinting, HTTP analysis, TLS JA4, database matching, supports sequential and parallel modes with routing by connection)
- **`cli-tls`**: TLS-only analysis (JA4 fingerprinting, supports sequential and parallel modes with flow-based routing)
- **`cli-tcp`**: TCP-only analysis (OS fingerprinting, MTU detection, uptime estimation, requires database, supports sequential and parallel modes with routing by connection)
- **`cli-http`**: HTTP-only analysis (browser fingerprinting, web server detection, language detection, requires database, supports sequential and parallel modes with flow-based routing)
