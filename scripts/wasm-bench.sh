#!/usr/bin/env bash
# Ballot prove time in WASM (Node 22 = V8, one thread, simd128 + BLAKE3 wasm SIMD) and natively,
# on the same prover (crates/wardens-wasm). Usage: scripts/wasm-bench.sh ballot [runs] [nu] [theta] [n]
# [config] (defaults 3 5 3 8 bench; configs in the fixture example). Fails if the cold WASM call
# exceeds WASM_BENCH_MAX_COLD_MS (15000), the proof exceeds 4 MiB or mem_bytes (the WASM linear
# memory after the last call, its peak) exceeds WASM_BENCH_MAX_MEM_BYTES (1 GiB);
# WASM_BENCH_REPORT_ONLY=1 reports instead.
set -euo pipefail

usage() {
  echo "usage: $0 ballot [runs] [nu] [theta] [n] [config]" >&2
  exit 2
}
[ "${1:-}" = ballot ] || usage
runs=${2:-3}
nu=${3:-5}
theta=${4:-3}
n=${5:-8}
config=${6:-bench}
max_cold_ms=${WASM_BENCH_MAX_COLD_MS:-15000}
max_proof_bytes=$((4 << 20))
max_mem_bytes=${WASM_BENCH_MAX_MEM_BYTES:-$((1 << 30))}
root=$(cd "$(dirname "$0")/.." && pwd)
cd "$root"
target=${CARGO_TARGET_DIR:-$root/target}
# run.mjs resolves the package path from its own directory.
case $target in /*) ;; *) target=$root/$target ;; esac

want=$(grep -A1 '^name = "wasm-bindgen"$' Cargo.lock | sed -n 's/version = "\(.*\)"/\1/p')
have=$(wasm-bindgen --version 2>/dev/null | awk '{print $2}' || true)
if [ "$have" != "$want" ]; then
  echo "wasm-bindgen $want needed (found '${have:-none}'): cargo install wasm-bindgen-cli --version $want" >&2
  exit 1
fi

CARGO_TARGET_WASM32_UNKNOWN_UNKNOWN_RUSTFLAGS="-C target-feature=+simd128" \
  cargo build --release --locked -p wardens-wasm --lib --target wasm32-unknown-unknown
pkg=$target/wasm-pkg
wasm-bindgen --target nodejs --out-dir "$pkg" \
  "$target/wasm32-unknown-unknown/release/ballot_stark_wasm.wasm"

fixture=$target/wasm-fixture
cargo run --release --locked -q -p wardens-wasm --example fixture -- "$fixture" "$nu" "$theta" "$n" "$config"
summary=$(node crates/wardens-wasm/run.mjs "$pkg/ballot_stark_wasm.js" "$fixture" "$runs" |
  tee /dev/stderr | tail -n 1)
cargo run --release --locked -q -p wardens-wasm --example verify -- "$fixture"
cargo run --release --locked -q -p wardens-wasm --example native -- "$fixture" "$runs"

cold=$(sed -n 's/.*"cold_ms":\([0-9.]*\).*/\1/p' <<<"$summary")
size=$(sed -n 's/.*"proof_bytes":\([0-9]*\).*/\1/p' <<<"$summary")
mem=$(sed -n 's/.*"mem_bytes":\([0-9]*\).*/\1/p' <<<"$summary")
report=${WASM_BENCH_REPORT_ONLY:-0}
if awk -v c="$cold" -v m="$max_cold_ms" 'BEGIN { exit !(c > m) }'; then
  echo "FAIL: cold WASM prove ${cold} ms > ${max_cold_ms} ms" >&2
  [ "$report" = 1 ] || exit 1
fi
if [ "$size" -gt "$max_proof_bytes" ]; then
  echo "FAIL: proof ${size} bytes > ${max_proof_bytes}" >&2
  [ "$report" = 1 ] || exit 1
fi
if [ "$mem" -gt "$max_mem_bytes" ]; then
  echo "FAIL: WASM memory ${mem} bytes > ${max_mem_bytes}" >&2
  [ "$report" = 1 ] || exit 1
fi
