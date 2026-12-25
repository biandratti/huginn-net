#!/usr/bin/env bash
#
# Capture real connections on the loopback interface with the unified CLI and check that their
# TCP, HTTP and TLS fingerprints are reported. Runs on Linux and macOS.
#
# Usage:
#   cargo build --example cli -p huginn-net --features full
#   sudo scripts/live-loopback.sh
#
# Needs python3 and an interface the process can open (root / CAP_NET_RAW).
#
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CLI="${CLI:-$ROOT/target/debug/examples/cli}"
case "$(uname -s)" in
    Darwin) INTERFACE=lo0 ;;
    *) INTERFACE=lo ;;
esac

echo "Capturing on $INTERFACE with $CLI"

DIR="$(mktemp -d "${TMPDIR:-/tmp}/huginn-live.XXXXXX")"
CLI_PID=""
cleanup() {
    if [[ -n "$CLI_PID" ]]; then
        kill "$CLI_PID" 2>/dev/null || true
        # Without this, bash 3.2 (macOS) prints "Terminated".
        wait "$CLI_PID" 2>/dev/null || true
    fi
    rm -rf "$DIR"
}
trap cleanup EXIT
OUT="$DIR/out.txt"

"$CLI" --log-file "$DIR/cli.log" live -i "$INTERFACE" >"$OUT" 2>&1 &
CLI_PID=$!

# Traffic repeats until everything is seen: there is no signal that the capture has started.
python3 - "$OUT" <<'PY' && status=0 || status=$?
import socket, ssl, sys, time

out = sys.argv[1]
expected = ["TCP   SYN ", "TCP   SYNACK ", "HTTP  REQUEST ", "TLS   JA4 ", "large.test"]

def client_hello():
    incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
    tls = ssl.create_default_context().wrap_bio(incoming, outgoing, server_hostname="live.test")
    try:
        tls.do_handshake()
    except ssl.SSLWantReadError:
        pass
    return outgoing.read()

# Above the 4096 bytes that pnet reads by default.
def large_hello():
    incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
    context = ssl.create_default_context()
    context.set_alpn_protocols(["p%d" % i + "y" * 200 for i in range(28)])
    tls = context.wrap_bio(incoming, outgoing, server_hostname="large.test")
    try:
        tls.do_handshake()
    except ssl.SSLWantReadError:
        pass
    return outgoing.read()

request = b"GET / HTTP/1.1\r\nHost: live.test\r\nUser-Agent: live\r\nAccept: */*\r\n\r\n"

listener = socket.create_server(("127.0.0.1", 0))
deadline = time.monotonic() + 30
while time.monotonic() < deadline:
    for payload in (request, client_hello(), large_hello()):
        client = socket.create_connection(listener.getsockname())
        server, _ = listener.accept()
        client.sendall(payload)
        time.sleep(0.1)
        client.close()
        server.close()
    time.sleep(0.3)
    lines = open(out, encoding="utf-8", errors="replace").read().splitlines()
    first = {name: next((line for line in lines if name in line), None) for name in expected}
    missing = [name for name in expected if first[name] is None]
    if not missing:
        sys.stdout.reconfigure(encoding="utf-8")
        print("\n".join(first.values()))
        print("OK: live capture reported every expected fingerprint")
        sys.exit(0)
print("FAILED, not reported after 30 s:", ", ".join(name.strip() for name in missing))
sys.exit(1)
PY

if [[ "$status" != 0 ]]; then
    echo "--- output on $INTERFACE"
    head -40 "$OUT"
    echo "--- log"
    head -40 "$DIR/cli.log" 2>/dev/null || true
fi
exit "$status"
