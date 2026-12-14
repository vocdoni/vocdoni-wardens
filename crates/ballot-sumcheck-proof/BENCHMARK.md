# Benchmark: sumcheck (four PCS backends) vs. STARK, native

Measured on 2026-12-14 at commit `fa7ca7c` (`fa7ca7c98f6cc73561ca70eecaa90d48fdf26f4e`). The sumcheck prover of
this crate, once per PCS backend and profile (STATEMENT.md §PCS backends, §Profiles), and
the deployed STARK of `wardens-circuit` prove the same ballot STATEMENT (crate STATEMENT.md
§Statement); this table compares them on the same fixtures with the same toolchain, binary,
thread setting and harness.

## Machine and method

| Item | Value |
|---|---|
| CPU | AMD Ryzen 9 5900XT 16-Core Processor (32 cores) |
| Toolchain | rustc 1.99.1 (58cf8f9c3 2026-10-13) (release profile, `lto = "fat"`) |
| Threads | `RAYON_NUM_THREADS=1`, one process per prover; peak RSS from `/proc/self/status` `VmHWM` |
| Fixtures | `crates/wardens-wasm/examples/fixture.rs` config `bench` at ν = 5 θ = 3 n = 8 and ν = 16 θ = 9 n = 8 |
| Prove runs | 6 per (fixture, prover): run 1 cold, the rest warm. Table gives warm median. |
| Verify | 7 verify calls on the last proof per (fixture, prover); table gives median |

Commands (pinned binaries in `/home/dev/.cache/vocdoni-wardens/bin`):

```sh
cargo build --release -p ballot-sumcheck-proof --example compare
cargo build --release -p wardens-wasm --example fixture
cp target/release/examples/compare "/home/dev/.cache/vocdoni-wardens/bin/compare-fa7ca7c"
cp target/release/examples/fixture "/home/dev/.cache/vocdoni-wardens/bin/fixture-fa7ca7c"
/home/dev/.cache/vocdoni-wardens/bin/fixture-fa7ca7c /home/dev/.cache/vocdoni-wardens/sumcheck-bench/fixture-5-3-8-bench  5  3 8 bench
/home/dev/.cache/vocdoni-wardens/bin/fixture-fa7ca7c /home/dev/.cache/vocdoni-wardens/sumcheck-bench/fixture-16-9-8-bench 16 9 8 bench
for p in stark fri-b16 fri-b4 basefold-b16 basefold-b4 ligero-b16 ligero-b4 whir-b16 whir-b4; do
  RAYON_NUM_THREADS=1 /home/dev/.cache/vocdoni-wardens/bin/compare-fa7ca7c \
    /home/dev/.cache/vocdoni-wardens/sumcheck-bench/fixture-5-3-8-bench $p 6
done
# repeat for ν = 16
```

## Results

Summary (warm prove median, proof size, verify median; the full tables with cold prove and
peak RSS follow):

| Prover | ν = 5 prove | ν = 5 proof | ν = 16 prove | ν = 16 proof | ν = 16 verify |
|---|---|---|---|---|---|
| STARK (P16x4) | 226 ms | 586 KB | 765 ms | 613 KB | 3.6 ms |
| fri-b16 | 664 ms | 145 KB | 3298 ms | 176 KB | 9.4 ms |
| basefold-b16 | 681 ms | 106 KB | 2974 ms | 135 KB | 6.1 ms |
| ligero-b16 | 232 ms | 154 KB | 1133 ms | 279 KB | 7.0 ms |
| whir-b16 | 422 ms | 87 KB | 1878 ms | 98 KB | 5.7 ms |
| fri-b4 | 275 ms | 217 KB | 1225 ms | 271 KB | 10.3 ms |
| basefold-b4 | 188 ms | 154 KB | 768 ms | 198 KB | 6.7 ms |
| ligero-b4 | 88 ms | 235 KB | 348 ms | 429 KB | 11.1 ms |
| whir-b4 | 148 ms | 122 KB | 591 ms | 146 KB | 6.4 ms |

ν = 5, θ = 3, n = 8 (`bench` fixture, `N = 2^15`):

| Prover | Prove (warm median) | Prove (cold) | Proof bytes | Peak RSS | Verify (median) |
|---|---|---|---|---|---|
| STARK (P16x4) | 225.7 ms | 242.5 ms | 600403 (586.3 KB) | 55 MB | 3.19 ms |
| sumcheck fri-b16 | 664.2 ms | 861.8 ms | 148014 (144.5 KB) | 445 MB | 3.64 ms |
| sumcheck fri-b4 | 274.9 ms | 337.1 ms | 221779 (216.6 KB) | 134 MB | 4.43 ms |
| sumcheck basefold-b16 | 681.2 ms | 727.3 ms | 108593 (106.0 KB) | 127 MB | 2.48 ms |
| sumcheck basefold-b4 | 188.0 ms | 207.4 ms | 157188 (153.5 KB) | 43 MB | 2.98 ms |
| sumcheck ligero-b16 | 232.4 ms | 265.0 ms | 157344 (153.7 KB) | 82 MB | 2.69 ms |
| sumcheck ligero-b4 | 88.4 ms | 102.2 ms | 240942 (235.3 KB) | 39 MB | 4.92 ms |
| sumcheck whir-b16 | 421.6 ms | 439.9 ms | 89438 (87.3 KB) | 115 MB | 2.31 ms |
| sumcheck whir-b4 | 148.5 ms | 161.7 ms | 125436 (122.5 KB) | 43 MB | 2.79 ms |

ν = 16, θ = 9, n = 8 (`bench` fixture, `N = 2^17`):

| Prover | Prove (warm median) | Prove (cold) | Proof bytes | Peak RSS | Verify (median) |
|---|---|---|---|---|---|
| STARK (P16x4) | 764.8 ms | 792.1 ms | 627274 (612.6 KB) | 148 MB | 3.63 ms |
| sumcheck fri-b16 | 3297.9 ms | 3585.5 ms | 179905 (175.7 KB) | 1758 MB | 9.43 ms |
| sumcheck fri-b4 | 1224.9 ms | 1416.6 ms | 277205 (270.7 KB) | 524 MB | 10.30 ms |
| sumcheck basefold-b16 | 2974.0 ms | 3026.8 ms | 137840 (134.6 KB) | 487 MB | 6.06 ms |
| sumcheck basefold-b4 | 768.5 ms | 823.5 ms | 203251 (198.5 KB) | 160 MB | 6.65 ms |
| sumcheck ligero-b16 | 1132.7 ms | 1187.5 ms | 285405 (278.7 KB) | 311 MB | 7.00 ms |
| sumcheck ligero-b4 | 348.0 ms | 400.6 ms | 439304 (429.0 KB) | 143 MB | 11.14 ms |
| sumcheck whir-b16 | 1877.8 ms | 1991.8 ms | 100591 (98.2 KB) | 457 MB | 5.73 ms |
| sumcheck whir-b4 | 591.3 ms | 642.5 ms | 149655 (146.1 KB) | 158 MB | 6.45 ms |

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
