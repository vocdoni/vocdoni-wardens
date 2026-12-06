#!/usr/bin/env bash
# The README's measurement grid, one configuration at a time, each in a memory-capped scope.
set -euo pipefail
cd "$(dirname "$0")/../../.."
out=${OUT:-target/bench/selection.txt}
mkdir -p target/bench
for prof in p16 p8; do
  feats=parallel
  [ "$prof" = p8 ] && feats=parallel,fri-p8
  cargo build --release -p selection --features "$feats" --bin selection-bench
  cp target/release/selection-bench "target/bench/selection-bench-$prof"
done
run() {
  systemd-run --user --scope -q -p MemoryMax=22G -p MemorySwapMax=0 "$@" 2>&1 | tee -a "$out"
  return "${PIPESTATUS[0]}"
}
for prof in p16 p8; do
  for shape in "5 3" "16 9"; do
    set -- $shape
    for n in 256 1024 4096 16384; do
      run "target/bench/selection-bench-$prof" --n "$n" --nu "$1" --theta "$2" --threads 32
    done
    run "target/bench/selection-bench-$prof" --n 256 --nu "$1" --theta "$2" --threads 1
  done
done
