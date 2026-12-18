#!/usr/bin/env bash
# Lattice known answers under wasm32: build the wasm lib, wrap it for Node with
# wasm-bindgen and run the KAT harness against it. Usage: scripts/wasm-kat.sh
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
cd "$root"
target=${CARGO_TARGET_DIR:-$root/target}

want=$(grep -A1 '^name = "wasm-bindgen"$' Cargo.lock | sed -n 's/version = "\(.*\)"/\1/p')
have=$(wasm-bindgen --version 2>/dev/null | awk '{print $2}' || true)
if [ "$have" != "$want" ]; then
  echo "wasm-bindgen $want needed (found '${have:-none}'): cargo install wasm-bindgen-cli --version $want" >&2
  exit 1
fi

cargo build --release -p wardens-wasm --lib --target wasm32-unknown-unknown --locked
wasm-bindgen --target nodejs --out-dir "$target/wasm-pkg" "$target/wasm32-unknown-unknown/release/ballot_stark_wasm.wasm"
node crates/wardens-wasm/kat.mjs "$target/wasm-pkg/ballot_stark_wasm.js"