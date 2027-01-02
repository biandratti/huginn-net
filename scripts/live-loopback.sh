#!/usr/bin/env bash
#
# Capture real connections on the loopback interface with the example CLIs and check that their
# fingerprints are reported: `cli` in both modes, and the one of each protocol in parallel mode. Runs
# on Linux and macOS.
#
# Usage:
#   cargo build --examples --workspace --all-features
#   sudo scripts/live-loopback.sh
#
# Needs python3 and an interface the process can open (root / CAP_NET_RAW).
#
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
EXAMPLES="${EXAMPLES:-$ROOT/target/debug/examples}"
case "$(uname -s)" in
    Darwin) INTERFACE=lo0 ;;
    *) INTERFACE=lo ;;
esac

DIR="$(mktemp -d "${TMPDIR:-/tmp}/huginn-live.XXXXXX")"
CLI_PID=""
stop_cli() {
    if [[ -n "$CLI_PID" ]]; then
        kill "$CLI_PID" 2>/dev/null || true
        # Without this, bash 3.2 (macOS) prints "Terminated".
        wait "$CLI_PID" 2>/dev/null || true
        CLI_PID=""
    fi
}
cleanup() {
    stop_cli
    rm -rf "$DIR"
}
trap cleanup EXIT

# Sends traffic until every one of the texts is in the file.
cat >"$DIR/traffic.py" <<'PY'
import socket, ssl, sys, time

out, expected = sys.argv[1], sys.argv[2:]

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

# Args: cli live_mode expected_text... (live_mode is split in words)
failed=0
check() {
    local cli="$1" mode="$2" out="$DIR/$1.txt" log="$DIR/$1.log"
    shift 2
    echo
    echo "== $cli $mode on $INTERFACE"
    # shellcheck disable=SC2086
    "$EXAMPLES/$cli" --log-file "$log" $mode -i "$INTERFACE" >"$out" 2>&1 &
    CLI_PID=$!
    # Traffic repeats until everything is seen: there is no signal that the capture has started.
    if ! python3 "$DIR/traffic.py" "$out" "$@"; then
        failed=1
        echo "--- output"
        head -40 "$out"
        echo "--- log"
        head -40 "$log" 2>/dev/null || true
    fi
    stop_cli
}

for mode in "live single" "live parallel -w 4"; do
    check cli "$mode" "TCP   SYN " "TCP   SYNACK " "HTTP  REQUEST " "TLS   JA4 " "large.test"
done
check cli-tcp "live parallel -w 4" "TCP   SYN " "TCP   SYNACK "
check cli-http "live parallel -w 4" "HTTP  REQUEST "
check cli-tls "live parallel -w 4" "TLS   JA4 " "large.test"
exit "$failed"
