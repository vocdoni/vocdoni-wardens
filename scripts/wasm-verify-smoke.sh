#!/usr/bin/env bash
# The browser verifier under wasm32: build wardens-sdk-wasm, wrap it for Node with wasm-bindgen
# and check a recorded verified election with it. Usage: scripts/wasm-verify-smoke.sh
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

cargo build --release -p wardens-sdk-wasm --lib --target wasm32-unknown-unknown --locked
wasm-bindgen --target nodejs --out-dir "$target/wasm-pkg-sdk" "$target/wasm32-unknown-unknown/release/wardens_sdk_wasm.wasm"
node crates/wardens-sdk-wasm/smoke.mjs "$target/wasm-pkg-sdk/wardens_sdk_wasm.js"
