#!/usr/bin/env bash
# Single-thread prove time of a batch in WASM (Node 22 = V8, simd128 + BLAKE3 wasm SIMD) and
# natively. Usage: scripts/wasm-bench.sh [shape] [runs]; shape syntax in BenchShape::parse.
set -euo pipefail

shape=${1:-target}
runs=${2:-3}
root=$(cd "$(dirname "$0")/.." && pwd)
cd "$root"

command -v wasm-bindgen >/dev/null || {
  echo "wasm-bindgen not found: cargo install wasm-bindgen-cli --version \
$(grep -A1 'name = "wasm-bindgen"' Cargo.lock | sed -n 's/version = "\(.*\)"/\1/p')" >&2
  exit 1
}

CARGO_TARGET_WASM32_UNKNOWN_UNKNOWN_RUSTFLAGS="-C target-feature=+simd128" \
  cargo build --release -p wasm --lib --target wasm32-unknown-unknown
pkg=target/wasm-pkg
wasm-bindgen --target nodejs --out-dir "$pkg" \
  target/wasm32-unknown-unknown/release/ballot_stark_wasm.wasm
ls -l target/wasm32-unknown-unknown/release/ballot_stark_wasm.wasm "$pkg/ballot_stark_wasm_bg.wasm"

node crates/wasm/run.mjs "$root/$pkg/ballot_stark_wasm.js" "$shape" "$runs"
cargo run --release -q -p circuit --example bench -- "$shape" "$runs"
