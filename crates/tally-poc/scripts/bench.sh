#!/usr/bin/env bash
# The README's measurement grid, one configuration at a time, each in a memory-capped scope.
# Growth in n stops at the first size whose estimated LDE passes --max-gb.
set -euo pipefail
cd "$(dirname "$0")/../../.."
out=${OUT:-target/bench/results.txt}
mkdir -p target/bench
cargo build --release -p tally-poc --features parallel --bin tally-bench
run() {
  systemd-run --user --scope -q -p MemoryMax=22G -p MemorySwapMax=0 "$@" 2>&1 | tee -a "$out"
  return "${PIPESTATUS[0]}"
}
for n in 64 128 256 512 680; do
  run target/release/tally-bench --n "$n" --lanes 2 --threads 32 --max-gb 20 || break
  run target/release/tally-bench --n "$n" --lanes 2 --threads 1 --max-gb 20
done
for t in 32 1; do
  run target/release/tally-bench --n 680 --lanes 6 --threads "$t" --max-gb 20
done
