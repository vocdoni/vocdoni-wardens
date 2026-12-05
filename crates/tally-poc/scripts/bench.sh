#!/usr/bin/env bash
# The README's measurement grid, one configuration at a time, each in a memory-capped scope.
# Growth in n stops at the first size whose estimated LDE passes --max-gb.
set -euo pipefail
cd "$(dirname "$0")/../../.."
out=${OUT:-target/bench/results.txt}
mkdir -p target/bench
for prof in p16 p8; do
  feats=parallel
  [ "$prof" = p8 ] && feats=parallel,fri-p8
  cargo build --release -p tally-poc --features "$feats" --bin tally-bench
  cp target/release/tally-bench "target/bench/tally-bench-$prof"
done
run() {
  systemd-run --user --scope -q -p MemoryMax=22G -p MemorySwapMax=0 "$@" 2>&1 | tee -a "$out"
  return "${PIPESTATUS[0]}"
}
for prof in p16 p8; do
  for n in 64 128 256 512 1024 2048 4096; do
    run "target/bench/tally-bench-$prof" --n "$n" --lanes 2 --threads 32 --max-gb 20 || break
    run "target/bench/tally-bench-$prof" --n "$n" --lanes 2 --threads 1 --max-gb 20
  done
done
for t in 32 1; do
  run target/bench/tally-bench-p16 --n 512 --lanes 6 --threads "$t" --max-gb 20
done
