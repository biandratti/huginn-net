#!/usr/bin/env bash
#
# Live capture bench (Linux): sends connections through a virtual cable (veth) and captures them
# with the analyzers, sequential and parallel. `run_bench.sh` runs it too.
#
# The cable is in a network namespace of its own, which ends with the script: no root, and the
# network of the machine is not touched. If the system does not let users make namespaces, run it
# with sudo.
#
# Usage: ./benches/run_live.sh [check] [tcp] [http] [tls] [all]
#
# `check` only looks at whether every mode gives the same fingerprints, and measures nothing.

set -euo pipefail
cd "$(dirname "$0")/.."

BENCH=(cargo bench -q -p huginn-net --features full --bench bench_live)

"${BENCH[@]}" --no-run
# shellcheck disable=SC2016 # expanded by the inner shell
unshare --user --map-root-user --net bash -euc '
    # The largest frames are larger than the usual MTU.
    ip link add live-send mtu 65535 type veth peer name live-read mtu 65535
    for interface in live-send live-read; do
        # Without IPv6, the system sends no packets of its own.
        sysctl -qw "net.ipv6.conf.$interface.disable_ipv6=1"
        ip link set "$interface" up
    done
    LIVE_SEND=live-send LIVE_READ=live-read "$@"
' bash "${BENCH[@]}" --offline -- "$@"
