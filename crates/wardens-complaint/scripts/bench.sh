#!/usr/bin/env bash
# The README's measurement grid, one configuration at a time, each in a memory-capped scope.
set -euo pipefail
cd "$(dirname "$0")/../../.."
out=${OUT:-target/bench/complaint.txt}
mkdir -p target/bench
for prof in p16 p8; do
  feats=parallel
  [ "$prof" = p8 ] && feats=parallel,fri-p8
  cargo build --release -p complaint --features "$feats" --bin complaint-bench
  cp target/release/complaint-bench "target/bench/complaint-bench-$prof"
done
run() {
  systemd-run --user --scope -q -p MemoryMax=8G -p MemorySwapMax=0 "$@" 2>&1 | tee -a "$out"
  return "${PIPESTATUS[0]}"
}
for prof in p16 p8; do
  for t in 1 32; do
    for kind in wrong-h garbage; do
      run "target/bench/complaint-bench-$prof" --threads "$t" --kind "$kind" --runs 5
    done
  done
done
