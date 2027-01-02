#!/usr/bin/env bash
#
# Fuzz one parser, starting from fuzz/seeds. `capture` also starts from pcap.
#
# Usage: scripts/fuzz.sh <capture|fragments|http1|http2|keylog|tcp|tls> [seconds, 60 by default]
#
# Needs nightly Rust and `cargo install cargo-fuzz`. The input that fails is printed, and kept in
# fuzz/artifacts.
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."

target="$1"
seconds="${2:-60}"
seeds=("fuzz/seeds/$target")
if [[ "$target" == capture ]]; then
    seeds+=(pcap)
fi

mkdir -p "fuzz/corpus/$target"
cargo +nightly fuzz run "$target" "fuzz/corpus/$target" "${seeds[@]}" -- \
    -max_total_time="$seconds" -max_len=16384
