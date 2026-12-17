#!/usr/bin/env bash
# Builds wasm/ for the tests and `pnpm build`: wardens-sdk-wasm for wasm32, its wasm-bindgen
# glue (--target web, at the Cargo.lock version) and a manifest.json with the file's sha256.
set -euo pipefail

pkg=$(cd "$(dirname "$0")/.." && pwd)
root=$(cd "$pkg/../.." && pwd)
target=${CARGO_TARGET_DIR:-$root/target}

want=$(grep -A1 '^name = "wasm-bindgen"$' "$root/Cargo.lock" | sed -n 's/version = "\(.*\)"/\1/p')
have=$(wasm-bindgen --version 2>/dev/null | awk '{print $2}' || true)
if [ "$have" != "$want" ]; then
  echo "wasm-bindgen $want needed (found '${have:-none}'): cargo install wasm-bindgen-cli --version $want" >&2
  exit 1
fi

(cd "$root" && cargo build --release -p wardens-sdk-wasm --lib --target wasm32-unknown-unknown --locked)
rm -rf "$pkg/wasm"
wasm-bindgen --target web --out-dir "$pkg/wasm" "$target/wasm32-unknown-unknown/release/wardens_sdk_wasm.wasm"
node "$pkg/scripts/wasm-manifest.mjs"
