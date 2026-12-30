#!/usr/bin/env bash
# SDK conformance (SDK spec §11): the Rust vector tests (two regenerations identical, committed
# files current), the TypeScript suite on the shipped .wasm, then `check-js` over the randomized
# outputs the suite wrote. A missing output file fails the run.
# Usage: scripts/sdk-conformance.sh [--rust-only]   env: PNPM (command), SKIP_WASM_BUILD=1
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
cd "$root"
pkg=$root/packages/wardens-sdk-js
target=${CARGO_TARGET_DIR:-$root/target}
out=$target/sdk-conformance
pnpm=${PNPM:-pnpm}

cargo test --release --locked -p wardens-sdk-wasm --test vectors
cargo test --release --locked -p wardens-sdk --test metadata_vectors
cargo test --release --locked -p wardens-sdk --test group_vectors
cargo test --release --locked -p wardens-sdk-wasm --test group

if [ "${1:-}" = "--rust-only" ]; then
  exit 0
fi
if [ ! -f "$pkg/vitest.conformance.config.ts" ]; then
  echo "no $pkg/vitest.conformance.config.ts: the TypeScript suite is missing (use --rust-only)" >&2
  exit 1
fi

if [ -z "${SKIP_WASM_BUILD:-}" ]; then
  scripts/sdk-wasm-build.sh all
fi
rm -rf "$out"
mkdir -p "$out"
(cd "$pkg" && WARDENS_CONFORMANCE_OUT="$out" $pnpm exec vitest run --config vitest.conformance.config.ts)
cargo run --release --locked -p wardens-sdk-wasm --example check-js -- "$out"
