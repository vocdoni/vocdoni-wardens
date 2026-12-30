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

echo "building pinned release binaries (commit $short_sha)"
cargo build --release -q --locked -p ballot-sumcheck-proof --example compare
cargo build --release -q --locked -p wardens-wasm --example fixture
compare_bin="$bindir/compare-$short_sha"
fixture_bin="$bindir/fixture-$short_sha"
cp -f "$root/target/release/examples/compare" "$compare_bin"
cp -f "$root/target/release/examples/fixture" "$fixture_bin"

# A fixture is regenerated when another commit built it: the package and witness formats
# change between commits, and the `bench` config is deterministic, so the ballot is the same.
build_fixture() {
    local nu=$1 theta=$2 n=$3
    local dir="$workdir/fixture-$nu-$theta-$n-bench"
    if [[ ! -f "$dir/policy.bin" || "$(cat "$dir/.commit" 2>/dev/null)" != "$short_sha" ]]; then
        "$fixture_bin" "$dir" "$nu" "$theta" "$n" bench >/dev/null
        echo "$short_sha" >"$dir/.commit"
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
# Weakest proven security figure per prover: the STARK under BCHKS25 (SPEC.md "STARK
# security"), the sumcheck rows the proven Johnson bits at N = 2^17 printed by
# `security::bits_table_every_backend`; `*` marks a query-phase-only figure, not a proven one.
declare -A proven_bits=(
    [stark]=101.4 [fri-b16]=94.6 [fri-b4]=96.2
    [basefold-b16]='97.8*' [basefold-b4]='96.2*' [ligero-b16]='96.3*' [ligero-b4]='94.7*'
    [whir-b16]=86.4 [whir-b4]=90.4 [whir-w6]=100.4 [whir-w5]=100.4
)

summary_md() {
    local label=$1 bits=$2
    local w5=$3 b5=$4 w16=$5 b16=$6 v16=$7
    local kb5 kb16
    kb5=$(awk -v b="$b5" 'BEGIN { printf "%.0f", b / 1024 }')
    kb16=$(awk -v b="$b16" 'BEGIN { printf "%.0f", b / 1024 }')
    printf '| %s | %s | %.0f ms | %s KB | %.0f ms | %s KB | %.1f ms |\n' \
        "$label" "$bits" "$w5" "$kb5" "$w16" "$kb16" "$v16"
}

# Ratio row: prove time and proof size over the STARK's at both sizes.
ratio_md() {
    local label=$1 w5=$2 b5=$3 w16=$4 b16=$5 sw5=$6 sb5=$7 sw16=$8 sb16=$9
    awk -v l="$label" -v w5="$w5" -v b5="$b5" -v w16="$w16" -v b16="$b16" \
        -v sw5="$sw5" -v sb5="$sb5" -v sw16="$sw16" -v sb16="$sb16" \
        'BEGIN { printf "| %s | %.2fx | %.2fx | %.2fx | %.2fx |\n", l, w5 / sw5, b5 / sb5, w16 / sw16, b16 / sb16 }'
}

label_of() {
    case $1 in
        stark) echo "STARK (P64x4q29)" ;;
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

Measured on ${date_iso} at commit \`${short_sha}\` (\`${full_sha}\`). The sumcheck prover of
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

Summary (weakest proven security bits, warm prove median, proof size, verify median; the
full tables with cold prove and peak RSS follow):

| Prover | Proven bits | ν = 5 prove | ν = 5 proof | ν = 16 prove | ν = 16 proof | ν = 16 verify |
|---|---|---|---|---|---|---|
HDR
for p in stark fri-b16 basefold-b16 ligero-b16 whir-b16 fri-b4 basefold-b4 ligero-b4 whir-b4 whir-w6 whir-w5; do
    read -r w5 _ b5 _ _ <<<"${r5[$p]}"
    read -r w16 _ b16 _ v16 <<<"${r16[$p]}"
    label=$p
    [[ $p == stark ]] && label="STARK (P64x4q29)"
    summary_md "$label" "${proven_bits[$p]}" "$w5" "$b5" "$w16" "$b16" "$v16"
done

cat <<'MD'

\* Basefold and Ligero are accounted by their query phase only; the figure is recorded, not
proven (STATEMENT.md §Security status). The sumcheck figures are the proven Johnson bits at
`N = 2^17`, the weaker of the two sizes (`security::bits_table_every_backend`); the STARK's is
the weakest of its three accountings, BCHKS25 (SPEC.md "STARK security").
MD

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

read -r sw5 _ sb5 _ _ <<<"${r5[stark]}"
read -r sw16 _ sb16 _ _ <<<"${r16[stark]}"
cat <<HDR

## Ratios against the STARK

Prove time and proof size of every profile over the STARK's, at each size (warm medians):

| Prover | ν = 5 prove | ν = 5 proof | ν = 16 prove | ν = 16 proof |
|---|---|---|---|---|
HDR
for p in fri-b16 basefold-b16 ligero-b16 whir-b16 fri-b4 basefold-b4 ligero-b4 whir-b4 whir-w6 whir-w5; do
    read -r w5 _ b5 _ _ <<<"${r5[$p]}"
    read -r w16 _ b16 _ _ <<<"${r16[$p]}"
    ratio_md "$p" "$w5" "$b5" "$w16" "$b16" "$sw5" "$sb5" "$sw16" "$sb16"
done

cat <<'MD'

## Security

The STARK row is the deployed ballot proof, suite `0xB7`: Plonky3 FRI at profile `P64x4q29`
(log blowup 6, 29 queries, 22-bit query PoW, 23-bit batch PoW, 12-bit commit PoW, compact
openings), at least 104.88 proven bits under DKT26 and 101.37 under BCHKS25 (SPEC.md "STARK
security"). The sumcheck's `B16` profiles keep the dial of the STARK's earlier profile
`P16x4` (log blowup 4, 46 queries, 16-bit query PoW; the `0xB5` ballots) for every backend,
and `B4` is the low-blowup dial (log blowup 2, 93 queries). Neither reaches the proven bar on
the flat witness of `N ∈ {2^15, 2^17}`: FRI has 94.6 to 97.9 proven Johnson bits, the
equal-dial WHIR profiles 86 to 95 with every round accounted, and Basefold and Ligero are
accounted by their query phase only (STATEMENT.md §Profiles, §Security status). Read the
`B16` and `B4` ratios as the cost of each backend at a lighter dial than the STARK's, not as a
comparison at equal proven security. The `whir-w6` and `whir-w5` rows are the two profiles
proven at 100 bits in both readings of STATEMENT.md §Profiles, grinding included, and the
rows to set against the STARK at the project's proven bar. Their cost over the equal-dial
WHIR profiles is that bar: about 4.5 million single-threaded Blake3 evaluations of grinding
per proof (query, fold and batch grinds of 12 to 20 bits) and a codeword domain 4× (`W6`) or
2× (`W5`) larger than `B16`'s.

Caveat. Neither prover is constant time; both are proofs of concept. The sumcheck prover is
not wired into the protocol, the hub, the wardens, the SDK or `PROOF_SUITE`. The BENCHMARK.md
at the repository root is the measured cost of the deployed proof on the reference machine.
MD
} > "$out.tmp"
mv -f "$out.tmp" "$out"

echo "wrote $out"
