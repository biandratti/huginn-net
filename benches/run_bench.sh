#!/usr/bin/env bash
#
# Runs all the benches some times, and makes one report with the median of each number.
#
# Usage: ./benches/run_bench.sh                     # everything
#        ./benches/run_bench.sh live                # only live capture (Linux)
#        ./benches/run_bench.sh tcp                 # only one protocol: tcp, http or tls
#        RUNS=1 ./benches/run_bench.sh              # one run, not three
#
# The numbers of the READMEs are with `powerprofilesctl set power-saver`.
#
# In benches/reports/, with the branch, the commit and the time in the name:
#   .txt  the report
#   .tsv  every number of every run
#   .log  what the benches print, to look for a failure

set -euo pipefail
cd "$(dirname "$0")/.."

RUNS="${RUNS:-3}"
PROTOCOLS=(tcp http tls)
LIVE=(tcp http tls all)
case "$*" in
    "") ;;
    live) PROTOCOLS=() ;;
    tcp | http | tls)
        PROTOCOLS=("$1")
        LIVE=("$1")
        ;;
    *)
        echo "Usage: $0 [live|tcp|http|tls]" >&2
        exit 1
        ;;
esac

BENCHES=()
if [[ "$(uname -s)" == Linux ]]; then
    BENCHES+=(live)
else
    echo "Live capture is only measured on Linux."
    if [[ "$*" == live ]]; then
        exit 1
    fi
fi
# The `+` is for bash 3.2 (macOS), where an empty list is an error.
for protocol in ${PROTOCOLS[@]+"${PROTOCOLS[@]}"}; do
    BENCHES+=("$protocol")
    if [[ "$protocol" == tls ]]; then
        BENCHES+=(ja4s1)
    fi
done

bench() {
    case "$1" in
        live) ./benches/run_live.sh "${LIVE[@]}" ;;
        ja4s1) cargo bench -q -p huginn-net-tls --features stable-v1 --bench bench_ja4s1 ;;
        tls) cargo bench -q -p huginn-net-tls --bench bench_tls ;;
        *) cargo bench -q -p "huginn-net-$1" --features full --bench "bench_$1" ;;
    esac
}

branch="$(git rev-parse --abbrev-ref HEAD)"
commit="$(git rev-parse --short HEAD)"
if ! git diff --quiet HEAD; then
    commit="$commit, with changes"
fi
mkdir -p benches/reports
name="$PWD/benches/reports/bench_${branch//\//-}_${commit%%,*}_$(date +%Y%m%d_%H%M%S)"
export BENCH_RESULTS="$name.tsv"

if [[ -t 1 ]]; then
    export CLICOLOR_FORCE=1
fi
no_colors() {
    sed $'s/\x1b\\[[0-9;]*[A-Za-z]//g' "$@"
}
ticker=
trap 'stop_seconds; rm -f "$name.tables"; if [[ -f "$name.log" ]]; then no_colors "$name.log" >"$name.plain"; mv "$name.plain" "$name.log"; fi' EXIT

# Counts the seconds after $1 on the screen, until stop_seconds.
start_seconds() {
    if [[ -t 1 ]]; then
        while printf '\r%s %s s' "$1" "$SECONDS"; do sleep 1; done &
        ticker=$!
    fi
}
stop_seconds() {
    if [[ -n "$ticker" ]]; then
        kill "$ticker"
        wait "$ticker" 2>/dev/null || true
        ticker=
    fi
}

# Live capture shows its tables while it runs. The others only have the output of Criterion.
run() {
    if [[ "$1" == live ]]; then
        bench live 2>&1 | tee -a "$name.log"
    else
        bench "$1" >>"$name.log" 2>&1
    fi
}

# The report of the runs that are done.
report() {
    echo "huginn-net benches"
    echo
    echo "  Code    $branch, $commit"
    echo "  Date    $(date '+%Y-%m-%d %H:%M')"
    echo "  CPU     $(nproc 2>/dev/null || sysctl -n hw.ncpu) threads, $(powerprofilesctl get 2>/dev/null || echo unknown) profile"
    if [[ "$(uname -s)" == Linux ]]; then
        echo "  Buffer  $(sysctl -n net.core.rmem_default) bytes (net.core.rmem_default)"
    fi
    echo "  Runs    $1 (each number is the median)"
    echo
    cat "$name.tables"
}

for run in $(seq "$RUNS"); do
    for each in "${BENCHES[@]}"; do
        title="$(printf 'Run %s of %s: %-6s' "$run" "$RUNS" "$each")"
        SECONDS=0
        if [[ "$each" == live ]]; then
            echo "$title"
        else
            start_seconds "$title"
        fi
        if ! run "$each"; then
            stop_seconds
            echo
            echo "$title failed"
            tail -n 20 "$name.log"
            exit 1
        fi
        stop_seconds
        printf '\r%s %s s\n' "$title" "$SECONDS"
    done
    report "$run" | no_colors >"$name.txt"
    echo
    cat "$name.tables"
done

echo "Report: $name.txt"
