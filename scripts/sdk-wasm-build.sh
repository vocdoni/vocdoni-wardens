#!/usr/bin/env bash
# Builds the SDK's wasm artifacts: production into packages/wardens-sdk-js/wasm/ (shipped, its
# sha256 is the pin compiled into the JS) and test-hooks into wasm-test-hooks/ (e2e helper only).
# Each directory gets the wasm-bindgen glue (--target web) and a manifest.json.
# Usage: scripts/sdk-wasm-build.sh [production|test-hooks|all]   (default: all)
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
cd "$root"
pkg=$root/packages/wardens-sdk-js
target=${CARGO_TARGET_DIR:-$root/target}
which=${1:-all}

want=$(grep -A1 '^name = "wasm-bindgen"$' Cargo.lock | sed -n 's/version = "\(.*\)"/\1/p')
have=$(wasm-bindgen --version 2>/dev/null | awk '{print $2}' || true)
if [ "$have" != "$want" ]; then
  echo "wasm-bindgen $want needed (found '${have:-none}'): cargo install wasm-bindgen-cli --version $want" >&2
  exit 1
fi

build() { # variant out-dir [cargo features]
  local variant=$1 out=$2
  shift 2
  RUSTFLAGS="${RUSTFLAGS:-} -C target-feature=+simd128" \
    cargo build --release --locked -p wardens-sdk-wasm --lib --target wasm32-unknown-unknown "$@"
  rm -rf "$out"
  wasm-bindgen --target web --out-dir "$out" "$target/wasm32-unknown-unknown/release/wardens_sdk_wasm.wasm"
  node "$root/scripts/sdk-wasm-manifest.mjs" "$out" "$variant" "$want"
}

case "$which" in
  production | all) build production "$pkg/wasm" ;;
esac
case "$which" in
  test-hooks | all) build test-hooks "$pkg/wasm-test-hooks" --features test-hooks ;;
esac
case "$which" in production | test-hooks | all) ;; *) echo "usage: $0 [production|test-hooks|all]" >&2; exit 2 ;; esac
