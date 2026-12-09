#!/usr/bin/env bash
# The README's measurement grid, one configuration at a time, each in a memory-capped scope.
set -euo pipefail
cd "$(dirname "$0")/../../.."
out=${OUT:-target/bench/complaint.txt}
mkdir -p target/bench
cargo build --release -p wardens-complaint --features parallel --bin complaint-bench
run() {
  systemd-run --user --scope -q -p MemoryMax=8G -p MemorySwapMax=0 "$@" 2>&1 | tee -a "$out"
  return "${PIPESTATUS[0]}"
}
for t in 1 32; do
  for kind in seed malformed; do
    run target/release/complaint-bench --threads "$t" --kind "$kind" --runs 5
  done
done
