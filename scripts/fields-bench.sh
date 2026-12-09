#!/usr/bin/env bash
# Ballot proof cost per shape, sequentially: `scripts/fields-bench.sh <out.jsonl> <point>...`, each
# point `nu:theta:n:config` (config as in crates/wardens-wasm/examples/fixture.rs). Per point: the
# fixture, `RUNS` WASM calls in one Node process (1 cold, the rest warm), `RUNS` native calls (same),
# `VERIFY_RUNS` native verifies; one JSON line with the medians of the warm runs.
set -euo pipefail
out=$1
shift
runs=${RUNS:-4}
verify_runs=${VERIFY_RUNS:-5}
root=$(cd "$(dirname "$0")/.." && pwd)
cd "$root"

CARGO_TARGET_WASM32_UNKNOWN_UNKNOWN_RUSTFLAGS="-C target-feature=+simd128" \
  cargo build --release --locked -q -p wardens-wasm --lib --target wasm32-unknown-unknown
pkg=target/wasm-pkg
wasm-bindgen --target nodejs --out-dir "$pkg" \
  target/wasm32-unknown-unknown/release/ballot_stark_wasm.wasm
cargo build --release --locked -q -p wardens-wasm --examples
bin=target/release/examples
mkdir -p "$(dirname "$out")"

for point in "$@"; do
  IFS=: read -r nu theta n config <<<"$point"
  dir=target/fields-bench/fixture
  log=target/fields-bench/$(tr ':,=/' '____' <<<"$point").log
  {
    "$bin/fixture" "$dir" "$nu" "$theta" "$n" "$config"
    node crates/wardens-wasm/run.mjs "$root/$pkg/ballot_stark_wasm.js" "$root/$dir" "$runs"
    "$bin/verify" "$dir" "$verify_runs"
    "$bin/native" "$dir" "$runs"
  } >"$log" 2>&1
  python3 -I - "$log" "$point" >>"$out" <<'EOF'
import json, statistics, sys
log, point = sys.argv[1], sys.argv[2]
rows = [json.loads(l) for l in open(log) if l.startswith('{')]
fx = next(r for r in rows if 'fixture' in r)
wasm = [r for r in rows if r.get('target') == 'wasm']
native = [r for r in rows if r.get('target') == 'native']
ver = [r for r in rows if r.get('target') == 'native-verify']
med = lambda xs: round(statistics.median(xs), 2)
print(json.dumps({
    'point': point, 'n': fx['n'], 'nu': fx['nu'], 'theta': fx['theta'], 'B': fx['B'], 'k': fx['k'],
    'L': fx['L'], 'package_bytes': fx['package_bytes'],
    'wasm_cold_ms': wasm[0]['wall_ms'], 'wasm_warm_ms': med([r['wall_ms'] for r in wasm[1:]]),
    'wasm_warm_all': [r['wall_ms'] for r in wasm[1:]],
    'wasm_mem_bytes': max(r['mem_bytes'] for r in wasm),
    'native_cold_ms': native[0]['wall_ms'], 'native_warm_ms': med([r['wall_ms'] for r in native[1:]]),
    'native_warm_all': [r['wall_ms'] for r in native[1:]],
    'verify_ms': med([r['verify_ms'] for r in ver]), 'verify_all': [r['verify_ms'] for r in ver],
    'proof_bytes': ver[0]['proof_bytes'],
}))
EOF
  tail -n 1 "$out"
done
