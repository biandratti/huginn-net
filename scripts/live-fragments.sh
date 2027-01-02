#!/usr/bin/env bash
#
# Capture connections whose packets were split by a router, with `cli` in both modes, and check that every
# HTTP request and TLS ClientHello is reported. Only on Linux. The network of the test is a
# private one: client - router - server, with a smaller MTU after the router.
#
# Usage:
#   cargo build --examples --workspace --all-features
#   scripts/live-fragments.sh
#
# Needs openssl. Root only if the system does not let users make network namespaces.
#
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CLI="${EXAMPLES:-$ROOT/target/debug/examples}/cli"
CONNECTIONS=20
SERVER=10.0.2.2
PORT=443

if [[ "${1:-}" != "--inside" ]]; then
    # When it ends, so does every process of the test.
    exec unshare --user --map-root-user --net --mount --pid --fork --kill-child --mount-proc \
        "$0" --inside
fi

DIR="$(mktemp -d "${TMPDIR:-/tmp}/huginn-fragments.XXXXXX")"
trap 'rm -rf "$DIR"' EXIT

unshare --net sleep infinity &
CLIENT_NET=$!
unshare --net sleep infinity &
SERVER_NET=$!
client() { nsenter -t "$CLIENT_NET" -n "$@"; }
server() { nsenter -t "$SERVER_NET" -n "$@"; }
# Until both have their own network.
for net in "$CLIENT_NET" "$SERVER_NET"; do
    while [[ "$(readlink "/proc/$net/ns/net")" == "$(readlink /proc/self/ns/net)" ]]; do sleep 0.01; done
done

ip link add to-client type veth peer name eth0 netns "$CLIENT_NET"
# Only this end is smaller: the server still tells the client that it takes large segments.
ip link add to-server mtu 600 type veth peer name eth0 mtu 1500 netns "$SERVER_NET"
ip addr add 10.0.1.1/24 dev to-client
ip addr add 10.0.2.1/24 dev to-server
ip link set to-client up
ip link set to-server up
echo 1 >/proc/sys/net/ipv4/ip_forward
client ip addr add 10.0.1.2/24 dev eth0
client ip link set eth0 up
client ip route add default via 10.0.1.1
server ip addr add "$SERVER/24" dev eth0
server ip link set eth0 up
server ip route add default via 10.0.2.1
# Without it the client forbids to split its packets.
client sh -c 'echo 1 >/proc/sys/net/ipv4/ip_no_pmtu_disc'

# It only has to take the connections: what the client sends first is enough.
server openssl s_server -quiet -nocert -accept "$PORT" >"$DIR/server.txt" 2>&1 &

# Args: name padding
http() {
    client timeout 5 bash -c "exec 3<>/dev/tcp/$SERVER/$PORT
        printf 'GET / HTTP/1.1\r\nHost: test\r\nX-Id: $1.\r\nX-Pad: $2\r\n\r\n' >&3; read -r <&3" 2>/dev/null || true
}
tls() {
    client timeout 5 openssl s_client -connect "$SERVER:$PORT" -servername "$1.test" \
        -alpn "$2,$2,$2,$2,$2,$2" </dev/null >/dev/null 2>&1 || true
}
# Datagrams that the router has split.
split() { awk '$1 == "Ip:" && !n { n = split($0, name); next } $1 == "Ip:" {
    for (i = 2; i <= n; i++) if (name[i] == "FragOKs") print $i }' /proc/net/snmp; }
# Sets `missing` to the connections that are not reported yet.
find_missing() {
    missing=()
    for ((i = 0; i < CONNECTIONS; i++)); do
        grep -qF "http-$i." "$DIR/out.txt" || missing+=("http-$i")
        grep -qF "tls-$i.test" "$DIR/out.txt" || missing+=("tls-$i")
    done
}

padding="$(printf 'a%.0s' {1..200})"
# Args: live_mode (split in words)
check() {
    local before pid
    echo "== cli live $1"
    : >"$DIR/out.txt"
    # shellcheck disable=SC2086
    nsenter -t "$SERVER_NET" -n "$CLI" --log-file "$DIR/log.txt" live $1 -i eth0 >"$DIR/out.txt" 2>&1 &
    pid=$!
    # There is no signal that the capture has started.
    missing=("the first request, which is not split")
    for _ in {1..10}; do
        http ready ""
        if grep -qF "ready." "$DIR/out.txt"; then missing=() && break; fi
        sleep 0.5
    done
    if ((${#missing[@]} == 0)); then
        before="$(split)"
        for ((i = 0; i < CONNECTIONS; i++)); do
            http "http-$i" "$padding$padding$padding$padding$padding$padding"
            tls "tls-$i" "$padding"
        done
        if (($(split) - before < 2 * CONNECTIONS)); then
            echo "FAILED: the router has to split a packet of each connection"
            exit 1
        fi
        for _ in {1..50}; do
            find_missing
            if ((${#missing[@]} == 0)); then break; fi
            sleep 0.1
        done
    fi
    kill -KILL "$pid"
    # Without this, bash prints "Killed".
    wait "$pid" 2>/dev/null || true
    if ((${#missing[@]} > 0)); then
        echo "FAILED, not reported: ${missing[*]}"
        tail -20 "$DIR/log.txt"
        exit 1
    fi
    echo "OK: live capture reported $CONNECTIONS requests and $CONNECTIONS ClientHellos"
}

check "single"
check "parallel -w 4"
