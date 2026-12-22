#!/usr/bin/env bash
# Bench of the sumcheck prover (ballot-sumcheck-proof, every PCS backend and profile) and the
# STARK (wardens-circuit) on the same `bench` fixture at ν = 5 θ = 3 n = 8 and ν = 16 θ = 9
# n = 8. Writes a Markdown report.
# Usage: scripts/sumcheck-bench.sh [out-file]  (default crates/ballot-sumcheck-proof/BENCHMARK.md)
# All measured runs are serial (one prover at a time) with `RAYON_NUM_THREADS=1` so the
# "native, one thread" comparison is apples to apples.
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
cd "$root"

out=${1:-crates/ballot-sumcheck-proof/BENCHMARK.md}
runs=6
provers=(stark fri-b16 fri-b4 basefold-b16 basefold-b4 ligero-b16 ligero-b4 whir-b16 whir-b4 whir-w6 whir-w5)

workdir=${SUMCHECK_BENCH_DIR:-$HOME/.cache/vocdoni-wardens/sumcheck-bench}
bindir=${SUMCHECK_BENCH_BIN:-$HOME/.cache/vocdoni-wardens/bin}
mkdir -p "$workdir" "$bindir"

short_sha=$(git rev-parse --short HEAD)
full_sha=$(git rev-parse HEAD)
dirty=""
[[ -n "$(git status --porcelain --untracked-files=no -- crates/ballot-sumcheck-proof crates/wardens-circuit)" ]] && dirty=", with uncommitted changes in the measured crates"
target_dir=${CARGO_TARGET_DIR:-$root/target}

echo "building pinned release binaries (commit $short_sha$dirty)"
cargo build --release -q --locked -p ballot-sumcheck-proof --example compare
cargo build --release -q --locked -p wardens-wasm --example fixture
compare_bin="$bindir/compare-$short_sha"
fixture_bin="$bindir/fixture-$short_sha"
cp -f "$target_dir/release/examples/compare" "$compare_bin"
cp -f "$target_dir/release/examples/fixture" "$fixture_bin"

build_fixture() {
    local nu=$1 theta=$2 n=$3
    local dir="$workdir/fixture-$nu-$theta-$n-bench"
    if [[ ! -f "$dir/policy.bin" ]]; then
        "$fixture_bin" "$dir" "$nu" "$theta" "$n" bench >/dev/null
    fi
    echo "$dir"
}

# Parses the JSON output of the pinned compare binary. The binary self-reports `peak_rss_kb`
# from `/proc/self/status` (`VmHWM`) so this works on hosts without GNU `/usr/bin/time`.
# Writes `warm_median_ms cold_ms proof_bytes peak_rss_kb verify_ms_median` to stdout.
run_one() {
    local prover=$1 fixture=$2
    local tmpout="$workdir/out.json"
    RAYON_NUM_THREADS=1 "$compare_bin" "$fixture" "$prover" "$runs" >"$tmpout"
    python3 -I - "$tmpout" <<'PY'
import json, sys, statistics
path = sys.argv[1]
warm, cold, bytes_, verify, rss = [], None, None, None, 0
with open(path) as fh:
    for line in fh:
        d = json.loads(line)
        if "run" in d:
            if d["kind"] == "cold":
                cold = d["prove_ms"]
            else:
                warm.append(d["prove_ms"])
            bytes_ = d["proof_bytes"]
        else:
            verify = d["verify_ms_median"]
            rss = d.get("peak_rss_kb", 0)
warm_med = statistics.median(warm) if warm else float("nan")
print(f"{warm_med:.1f} {cold:.1f} {bytes_} {rss} {verify:.2f}")
PY
}

row_md() {
    # fmt: label warm cold bytes rss_kb verify_ms
    local label=$1 warm=$2 cold=$3 bytes_=$4 rss_kb=$5 verify_ms=$6
    local rss_mb
    rss_mb=$(awk -v kb="$rss_kb" 'BEGIN { printf "%.0f", kb / 1024 }')
    local bytes_kb
    bytes_kb=$(awk -v b="$bytes_" 'BEGIN { printf "%.1f", b / 1024 }')
    printf '| %s | %s ms | %s ms | %s (%s KB) | %s MB | %s ms |\n' \
        "$label" "$warm" "$cold" "$bytes_" "$bytes_kb" "$rss_mb" "$verify_ms"
}

# Summary row from the two fixtures' results: prover, ν = 5 prove and proof, ν = 16 prove,
# proof and verify. The B16 rows come first, then B4, as the detailed tables' backends.
summary_md() {
    local label=$1
    local w5=$2 b5=$3 w16=$4 b16=$5 v16=$6
    local kb5 kb16
    kb5=$(awk -v b="$b5" 'BEGIN { printf "%.0f", b / 1024 }')
    kb16=$(awk -v b="$b16" 'BEGIN { printf "%.0f", b / 1024 }')
    printf '| %s | %.0f ms | %s KB | %.0f ms | %s KB | %.1f ms |\n' \
        "$label" "$w5" "$kb5" "$w16" "$kb16" "$v16"
}

label_of() {
    case $1 in
        stark) echo "STARK (P16x4)" ;;
        *) echo "sumcheck $1" ;;
    esac
}

cpu_model=$(lscpu | awk -F: '/Model name/ {gsub(/^ +/,"",$2); print $2; exit}')
cpu_cores=$(nproc)
rustc_ver=$(rustc --version)
date_iso=$(date -u +%Y-%m-%d)

fix5=$(build_fixture 5 3 8)
fix16=$(build_fixture 16 9 8)

declare -A r5 r16
for p in "${provers[@]}"; do
    echo "benchmarking ν = 5: $p"
    r5[$p]=$(run_one "$p" "$fix5")
done
for p in "${provers[@]}"; do
    echo "benchmarking ν = 16: $p"
    r16[$p]=$(run_one "$p" "$fix16")
done

{
cat <<HDR
# Benchmark: sumcheck (four PCS backends) vs. STARK, native

Measured on ${date_iso} at commit \`${short_sha}\` (\`${full_sha}\`${dirty}). The sumcheck prover of
this crate, once per PCS backend and profile (STATEMENT.md §PCS backends, §Profiles), and
the deployed STARK of \`wardens-circuit\` prove the same ballot STATEMENT (crate STATEMENT.md
§Statement); this table compares them on the same fixtures with the same toolchain, binary,
thread setting and harness.

## Machine and method

| Item | Value |
|---|---|
| CPU | ${cpu_model} (${cpu_cores} cores) |
| Toolchain | ${rustc_ver} (release profile, \`lto = "fat"\`) |
| Threads | \`RAYON_NUM_THREADS=1\`, one process per prover; peak RSS from \`/proc/self/status\` \`VmHWM\` |
| Fixtures | \`crates/wardens-wasm/examples/fixture.rs\` config \`bench\` at ν = 5 θ = 3 n = 8 and ν = 16 θ = 9 n = 8 |
| Prove runs | ${runs} per (fixture, prover): run 1 cold, the rest warm. Table gives warm median. |
| Verify | 7 verify calls on the last proof per (fixture, prover); table gives median |

Commands (\`scripts/sumcheck-bench.sh\`; the pinned binaries and fixtures live under
\`SUMCHECK_BENCH_BIN\` and \`SUMCHECK_BENCH_DIR\`, by default under \`~/.cache/vocdoni-wardens\`):

\`\`\`sh
cargo build --release --locked -p ballot-sumcheck-proof --example compare
cargo build --release --locked -p wardens-wasm --example fixture
fixture <dir>/fixture-5-3-8-bench  5  3 8 bench
fixture <dir>/fixture-16-9-8-bench 16 9 8 bench
for p in ${provers[*]}; do
  RAYON_NUM_THREADS=1 compare <dir>/fixture-5-3-8-bench \$p ${runs}
done
# repeat for ν = 16
\`\`\`

## Results

Summary (warm prove median, proof size, verify median; the full tables with cold prove and
peak RSS follow):

| Prover | ν = 5 prove | ν = 5 proof | ν = 16 prove | ν = 16 proof | ν = 16 verify |
|---|---|---|---|---|---|
HDR
for p in stark fri-b16 basefold-b16 ligero-b16 whir-b16 fri-b4 basefold-b4 ligero-b4 whir-b4 whir-w6 whir-w5; do
    read -r w5 _ b5 _ _ <<<"${r5[$p]}"
    read -r w16 _ b16 _ v16 <<<"${r16[$p]}"
    label=$p
    [[ $p == stark ]] && label="STARK (P16x4)"
    summary_md "$label" "$w5" "$b5" "$w16" "$b16" "$v16"
done

cat <<HDR

ν = 5, θ = 3, n = 8 (\`bench\` fixture, \`N = 2^15\`):

| Prover | Prove (warm median) | Prove (cold) | Proof bytes | Peak RSS | Verify (median) |
|---|---|---|---|---|---|
HDR
for p in "${provers[@]}"; do
    row_md "$(label_of "$p")" ${r5[$p]}
done

cat <<HDR

ν = 16, θ = 9, n = 8 (\`bench\` fixture, \`N = 2^17\`):

| Prover | Prove (warm median) | Prove (cold) | Proof bytes | Peak RSS | Verify (median) |
|---|---|---|---|---|---|
HDR
for p in "${provers[@]}"; do
    row_md "$(label_of "$p")" ${r16[$p]}
done

cat <<HDR

## Ratios against the STARK

Prove time and proof size of every profile over the STARK's, at each size (warm medians):

| Prover | ν = 5 prove | ν = 5 proof | ν = 16 prove | ν = 16 proof |
|---|---|---|---|---|
HDR
for p in fri-b16 basefold-b16 ligero-b16 whir-b16 fri-b4 basefold-b4 ligero-b4 whir-b4 whir-w6 whir-w5; do
    read -r sw5 _ sb5 _ _ <<<"${r5[stark]}"
    read -r sw16 _ sb16 _ _ <<<"${r16[stark]}"
    read -r w5 _ b5 _ _ <<<"${r5[$p]}"
    read -r w16 _ b16 _ _ <<<"${r16[$p]}"
    awk -v p="$p" -v w5="$w5" -v sw5="$sw5" -v b5="$b5" -v sb5="$sb5" -v w16="$w16" -v sw16="$sw16" -v b16="$b16" -v sb16="$sb16" \
        'BEGIN { printf "| %s | %.2fx | %.2fx | %.2fx | %.2fx |\n", p, w5 / sw5, b5 / sb5, w16 / sw16, b16 / sb16 }'
done

cat <<'MD'

## Security

The `B16` and `B4` rows run at the same proximity dial: the STARK at Plonky3's `P16x4` (46
queries, log blowup 4, 16-bit query PoW), the sumcheck's `B16` profiles at that rate, query
count and PoW for every backend, and `B4` at log blowup 2 with 93 queries. The dial is
equal; the proven security is not. The STARK has 100.18 proven Johnson bits at its own trace
shape; FRI on the flat witness of `N ∈ {2^15, 2^17}` has 94.6 to 97.9 proven Johnson bits,
the equal-dial WHIR profiles 86 to 95 with every round accounted, and Basefold and Ligero are
accounted by their query phase only (STATEMENT.md §Profiles, §Security status). Read those
ratios as a comparison at equal dial, not at equal proven security. The `whir-w6` and
`whir-w5` rows are the two profiles proven at 100 bits in both readings of STATEMENT.md
§Profiles, grinding included; their ratios are the cost of the proven bar: about 4.5 million
single-threaded Blake3 evaluations of grinding per proof (query, fold and batch grinds of 12
to 20 bits) and a codeword domain 4× (`W6`) or 2× (`W5`) larger than `B16`'s.

Caveat. Neither prover is constant time; both are proofs of concept. The sumcheck prover is
not wired into the protocol, the hub, the wardens, the SDK or `PROOF_SUITE`. The BENCHMARK.md
at the repository root is the measured cost of the deployed proof on the reference machine.
MD
} > "$out.tmp"
mv -f "$out.tmp" "$out"

echo "wrote $out"
