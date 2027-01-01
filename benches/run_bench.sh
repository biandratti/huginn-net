#!/usr/bin/env bash
set -euo pipefail

# ---------------------------------------------------------------------------
# run_bench.sh — Run a huginn-net benchmark 5 times and save output to .txt
#
# Usage:
#   ./benches/run_bench.sh <tls|http|tcp|live>
#
#   live: capture from an interface, with the three protocols (Linux, about 3 minutes each run)
#   RUNS=1 ./benches/run_bench.sh live   # only one run
#
# Output:
#   benches/reports/bench_<type>_<branch>_<commit>_<timestamp>.txt
# ---------------------------------------------------------------------------

BENCH_TYPE="${1:-}"

if [[ -z "$BENCH_TYPE" ]]; then
    echo "Usage: $0 <tls|http|tcp|live>"
    exit 1
fi

# Bench targets declare required-features; cargo skips them unless enabled.
case "$BENCH_TYPE" in
    tcp)
        PACKAGE="huginn-net-tcp"
        FEATURES="full"
        ;;
    http)
        PACKAGE="huginn-net-http"
        FEATURES="full"
        ;;
    tls)
        PACKAGE="huginn-net-tls"
        FEATURES=""
        ;;
    live)
        PACKAGE="huginn-net"
        FEATURES="full"
        ;;
    *)
        echo "Error: unknown bench type '$BENCH_TYPE'. Must be one of: tls, http, tcp, live"
        exit 1
        ;;
esac

RUNS="${RUNS:-5}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPORTS_DIR="${SCRIPT_DIR}/reports"
mkdir -p "$REPORTS_DIR"

GIT_BRANCH=$(git -C "$SCRIPT_DIR" rev-parse --abbrev-ref HEAD 2>/dev/null || echo "no-branch")
GIT_COMMIT=$(git -C "$SCRIPT_DIR" rev-parse --short HEAD 2>/dev/null || echo "no-commit")
TIMESTAMP=$(date +"%Y%m%d_%H%M%S")

# Sanitize branch name for use in filename (replace / and spaces)
SAFE_BRANCH="${GIT_BRANCH//\//-}"
SAFE_BRANCH="${SAFE_BRANCH// /_}"

OUTPUT_FILE="${REPORTS_DIR}/bench_${BENCH_TYPE}_${SAFE_BRANCH}_${GIT_COMMIT}_${TIMESTAMP}.txt"

CARGO_BENCH=(cargo bench -p "$PACKAGE")
if [[ -n "$FEATURES" ]]; then
    CARGO_BENCH+=(--features "$FEATURES")
fi
if [[ "$BENCH_TYPE" == live ]]; then
    CARGO_BENCH=("${SCRIPT_DIR}/run_live.sh")
fi

# ---------------------------------------------------------------------------
# Header
# ---------------------------------------------------------------------------
{
    echo "==============================================================================="
    echo "  huginn-net benchmark report"
    echo "==============================================================================="
    echo "  Type      : ${BENCH_TYPE}"
    echo "  Package   : ${PACKAGE}"
    echo "  Features  : ${FEATURES:-"(none)"}"
    echo "  Branch    : ${GIT_BRANCH}"
    echo "  Commit    : ${GIT_COMMIT}"
    echo "  Date      : $(date '+%Y-%m-%d %H:%M:%S')"
    echo "  Runs      : ${RUNS}"
    echo "  CPU       : $(powerprofilesctl get 2>/dev/null || echo "unknown") profile"
    echo "==============================================================================="
    echo ""
} | tee "$OUTPUT_FILE"

# ---------------------------------------------------------------------------
# Runs
# ---------------------------------------------------------------------------
for i in $(seq 1 "$RUNS"); do
    {
        echo "-------------------------------------------------------------------------------"
        echo "  RUN ${i} / ${RUNS}  —  $(date '+%H:%M:%S')"
        echo "-------------------------------------------------------------------------------"
        echo ""
    } | tee -a "$OUTPUT_FILE"

    "${CARGO_BENCH[@]}" 2>&1 | tee -a "$OUTPUT_FILE"

    echo "" | tee -a "$OUTPUT_FILE"
done

# ---------------------------------------------------------------------------
# Footer
# ---------------------------------------------------------------------------
{
    echo "==============================================================================="
    echo "  All ${RUNS} runs completed"
    echo "  Report saved to: ${OUTPUT_FILE}"
    echo "==============================================================================="
} | tee -a "$OUTPUT_FILE"
