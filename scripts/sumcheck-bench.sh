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
provers=(stark fri-b16 fri-b4 basefold-b16 basefold-b4 ligero-b16 ligero-b4 whir-b16 whir-b4)

workdir=${SUMCHECK_BENCH_DIR:-$HOME/.cache/vocdoni-wardens/sumcheck-bench}
bindir=${SUMCHECK_BENCH_BIN:-$HOME/.cache/vocdoni-wardens/bin}
mkdir -p "$workdir" "$bindir"

short_sha=$(git rev-parse --short HEAD)
full_sha=$(git rev-parse HEAD)

echo "building pinned release binaries (commit $short_sha)"
cargo build --release -q -p ballot-sumcheck-proof --example compare
cargo build --release -q -p wardens-wasm --example fixture
compare_bin="$bindir/compare-$short_sha"
fixture_bin="$bindir/fixture-$short_sha"
cp -f "$root/target/release/examples/compare" "$compare_bin"
cp -f "$root/target/release/examples/fixture" "$fixture_bin"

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
    rss_mb=$(python3 -I -c "print(f'{int('$rss_kb')/1024:.0f}')")
    local bytes_kb
    bytes_kb=$(python3 -I -c "print(f'{int('$bytes_')/1024:.1f}')")
    printf '| %s | %s ms | %s ms | %s (%s KB) | %s MB | %s ms |\n' \
        "$label" "$warm" "$cold" "$bytes_" "$bytes_kb" "$rss_mb" "$verify_ms"
}

# Summary row from the two fixtures' results: prover, ν = 5 prove and proof, ν = 16 prove,
# proof and verify. The B16 rows come first, then B4, as the detailed tables' backends.
summary_md() {
    local label=$1
    local w5=$2 b5=$3 w16=$4 b16=$5 v16=$6
    local kb5 kb16
    kb5=$(python3 -I -c "print(f'{int('$b5')/1024:.0f}')")
    kb16=$(python3 -I -c "print(f'{int('$b16')/1024:.0f}')")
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

Commands (pinned binaries in \`${bindir}\`):

\`\`\`sh
cargo build --release -p ballot-sumcheck-proof --example compare
cargo build --release -p wardens-wasm --example fixture
cp target/release/examples/compare "${bindir}/compare-${short_sha}"
cp target/release/examples/fixture "${bindir}/fixture-${short_sha}"
${bindir}/fixture-${short_sha} ${workdir}/fixture-5-3-8-bench  5  3 8 bench
${bindir}/fixture-${short_sha} ${workdir}/fixture-16-9-8-bench 16 9 8 bench
for p in ${provers[*]}; do
  RAYON_NUM_THREADS=1 ${bindir}/compare-${short_sha} \\
    ${workdir}/fixture-5-3-8-bench \$p ${runs}
done
# repeat for ν = 16
\`\`\`

## Results

Summary (warm prove median, proof size, verify median; the full tables with cold prove and
peak RSS follow):

| Prover | ν = 5 prove | ν = 5 proof | ν = 16 prove | ν = 16 proof | ν = 16 verify |
|---|---|---|---|---|---|
HDR
for p in stark fri-b16 basefold-b16 ligero-b16 whir-b16 fri-b4 basefold-b4 ligero-b4 whir-b4; do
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

cat <<'MD'

## Security

Every prover targets the same statement and the same proximity dial. The STARK uses
Plonky3's `P16x4` FRI profile (46 queries, log blowup 4, 16-bit query PoW): 100.18 proven
Johnson bits at its own trace shape (log height ≈ 10). The sumcheck's `B16` profiles keep
that rate, query count and PoW for every backend and `B4` is the low-blowup dial (log
blowup 2, 93 queries); FRI's batched opening covers eleven base columns at one point `ζ`
and the multilinear backends open five at the collapse point, on a flat witness of length
`N ∈ {2^15, 2^17}`. FRI's proven Johnson bits sit at ≈ 96.6
(B16) and ≈ 97.9 (B4) at `N = 2^15` because the LDR commit-phase line count grows with
`N`; conjectured bits are ≈ 197. Basefold, Ligero and WHIR are accounted with the same
Johnson per-query term (`src/security.rs::bits_table_every_backend`); WHIR's later rounds
run at better rates and draw fewer queries. STATEMENT.md §Profiles has the full table and
the assumptions behind each backend's figure.

## Reading the numbers

Proof size is the PCS's. WHIR is the smallest at both sizes (the domain halves per
round, later rounds draw fewer queries, and queried values fold into the next sumcheck
instead of being re-opened), Basefold sits under p3's FRI (the same fold schedule without
the quotient batching, and five opened columns instead of eleven), and Ligero is the
largest (two row-length `K` vectors in the clear plus `m` symbols per opened column,
growing with `N`). Every backend stays two to six times under the STARK at either ν.

Prover time and peak RSS follow the committed data. The multilinear backends bind the
linear claims with one cheap sumcheck and open five columns at its point, while FRI
needs the univariate decomposition and six more committed columns, so Basefold, Ligero
and WHIR are two to four times faster than FRI at the same rate. `B4` encodes every
column at blowup 4 and `B16` at blowup 16, so `B4` is three to four times faster and
leaner at the cost of twice the queries. At `B4`, Ligero, WHIR and Basefold all prove
faster than the STARK at both sizes (Ligero in under half the STARK's time, WHIR in about
three quarters) with a fraction of its memory; at `B16` only Ligero stays under the
STARK at ν = 5, and none does at ν = 16, where the blowup-16 codeword of the flat witness
dominates. FRI is the slowest sumcheck prover at both rates.

Verification stays in the milliseconds for every backend, within three milliseconds of
the STARK at ν = 5 and two to three times slower at ν = 16; the multilinear backends
verify faster than FRI (five opened columns, no round 3), and Ligero's verifier, which
evaluates two row-length polynomials at every opened position, is the slowest at `B4`.

Caveat. Neither prover is constant time; both are proofs of concept. The sumcheck
prover is not wired into the protocol, the hub, the wardens, the SDK or
`PROOF_SUITE`. Do not read these numbers as a production benchmark; the BENCHMARK.md
at the repo root is the measured cost on the project's reference machine.
MD
} > "$out"

echo "wrote $out"
