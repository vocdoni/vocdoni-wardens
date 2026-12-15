# Benchmark: sumcheck (four PCS backends) vs. STARK, native

Measured on 2026-12-15 at commit `b3e4a6b` (`b3e4a6bf76ce07b44bb3df0083193afc7f184f1e`). The sumcheck prover of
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
cp target/release/examples/compare "/home/dev/.cache/vocdoni-wardens/bin/compare-b3e4a6b"
cp target/release/examples/fixture "/home/dev/.cache/vocdoni-wardens/bin/fixture-b3e4a6b"
/home/dev/.cache/vocdoni-wardens/bin/fixture-b3e4a6b /home/dev/.cache/vocdoni-wardens/sumcheck-bench/fixture-5-3-8-bench  5  3 8 bench
/home/dev/.cache/vocdoni-wardens/bin/fixture-b3e4a6b /home/dev/.cache/vocdoni-wardens/sumcheck-bench/fixture-16-9-8-bench 16 9 8 bench
for p in stark fri-b16 fri-b4 basefold-b16 basefold-b4 ligero-b16 ligero-b4 whir-b16 whir-b4; do
  RAYON_NUM_THREADS=1 /home/dev/.cache/vocdoni-wardens/bin/compare-b3e4a6b \
    /home/dev/.cache/vocdoni-wardens/sumcheck-bench/fixture-5-3-8-bench $p 6
done
# repeat for ν = 16
```

## Results

Summary (warm prove median, proof size, verify median; the full tables with cold prove and
peak RSS follow):

| Prover | ν = 5 prove | ν = 5 proof | ν = 16 prove | ν = 16 proof | ν = 16 verify |
|---|---|---|---|---|---|
| STARK (P16x4) | 224 ms | 585 KB | 794 ms | 611 KB | 3.6 ms |
| fri-b16 | 651 ms | 145 KB | 3285 ms | 177 KB | 7.8 ms |
| basefold-b16 | 640 ms | 108 KB | 2758 ms | 133 KB | 4.6 ms |
| ligero-b16 | 211 ms | 155 KB | 1140 ms | 278 KB | 5.8 ms |
| whir-b16 | 397 ms | 88 KB | 1812 ms | 102 KB | 4.4 ms |
| fri-b4 | 274 ms | 215 KB | 1194 ms | 262 KB | 8.6 ms |
| basefold-b4 | 185 ms | 154 KB | 749 ms | 198 KB | 5.3 ms |
| ligero-b4 | 85 ms | 223 KB | 362 ms | 410 KB | 7.6 ms |
| whir-b4 | 141 ms | 123 KB | 577 ms | 144 KB | 5.1 ms |

ν = 5, θ = 3, n = 8 (`bench` fixture, `N = 2^15`):

| Prover | Prove (warm median) | Prove (cold) | Proof bytes | Peak RSS | Verify (median) |
|---|---|---|---|---|---|
| STARK (P16x4) | 224.5 ms | 253.0 ms | 599411 (585.4 KB) | 56 MB | 3.13 ms |
| sumcheck fri-b16 | 650.9 ms | 841.2 ms | 148289 (144.8 KB) | 446 MB | 3.43 ms |
| sumcheck fri-b4 | 273.8 ms | 340.4 ms | 220290 (215.1 KB) | 135 MB | 4.10 ms |
| sumcheck basefold-b16 | 640.1 ms | 680.9 ms | 110665 (108.1 KB) | 128 MB | 2.08 ms |
| sumcheck basefold-b4 | 185.4 ms | 197.4 ms | 158162 (154.5 KB) | 43 MB | 2.69 ms |
| sumcheck ligero-b16 | 210.8 ms | 253.6 ms | 158305 (154.6 KB) | 82 MB | 2.36 ms |
| sumcheck ligero-b4 | 84.8 ms | 96.1 ms | 228745 (223.4 KB) | 39 MB | 3.29 ms |
| sumcheck whir-b16 | 397.4 ms | 432.4 ms | 90337 (88.2 KB) | 114 MB | 2.03 ms |
| sumcheck whir-b4 | 141.4 ms | 161.5 ms | 125891 (122.9 KB) | 42 MB | 2.43 ms |

ν = 16, θ = 9, n = 8 (`bench` fixture, `N = 2^17`):

| Prover | Prove (warm median) | Prove (cold) | Proof bytes | Peak RSS | Verify (median) |
|---|---|---|---|---|---|
| STARK (P16x4) | 793.9 ms | 826.9 ms | 626122 (611.4 KB) | 148 MB | 3.57 ms |
| sumcheck fri-b16 | 3284.7 ms | 3562.9 ms | 181080 (176.8 KB) | 1764 MB | 7.85 ms |
| sumcheck fri-b4 | 1194.2 ms | 1401.9 ms | 268602 (262.3 KB) | 524 MB | 8.61 ms |
| sumcheck basefold-b16 | 2757.8 ms | 2871.5 ms | 136457 (133.3 KB) | 460 MB | 4.60 ms |
| sumcheck basefold-b4 | 748.6 ms | 815.4 ms | 202949 (198.2 KB) | 160 MB | 5.27 ms |
| sumcheck ligero-b16 | 1139.8 ms | 1192.5 ms | 285048 (278.4 KB) | 311 MB | 5.79 ms |
| sumcheck ligero-b4 | 361.8 ms | 410.8 ms | 420024 (410.2 KB) | 141 MB | 7.57 ms |
| sumcheck whir-b16 | 1811.9 ms | 1927.0 ms | 103945 (101.5 KB) | 457 MB | 4.38 ms |
| sumcheck whir-b4 | 576.8 ms | 628.1 ms | 147163 (143.7 KB) | 160 MB | 5.06 ms |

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

Proof size is the PCS's. WHIR is the smallest at both sizes (88 KB and 102 KB at `B16`,
about six times under the STARK; the domain halves per round, later rounds draw fewer
queries, and queried values fold into the next sumcheck instead of being re-opened).
Basefold sits under p3's FRI at the same rate (the same fold schedule without the
quotient batching, and five opened columns instead of eleven). Ligero is the largest
sumcheck proof (two row-length `K` vectors in the clear plus `m` symbols per opened
column, growing with `N`): its `B4` proof at ν = 16 is two thirds of the STARK's. Every
backend stays under the STARK at either ν, from 1.5× (`ligero-b4`, ν = 16) to 6.6×.

Prover time and peak RSS follow the committed data. The multilinear backends bind the
linear claims with one cheap sumcheck and open five columns at its point, while FRI
needs the univariate decomposition and six more committed columns, so at the same rate
Basefold is 1.2 to 1.6 times faster than FRI, WHIR 1.8 to 2.1 and Ligero 2.9 to 3.3.
`B4` encodes every column at blowup 4 and `B16` at blowup 16, so `B4` is three to four
times faster and leaner at the cost of twice the queries. At `B4` all three multilinear
backends prove faster than the STARK at both sizes: Ligero in well under half its time,
WHIR in about three quarters, Basefold by a small margin (749 ms against 794 ms at
ν = 16), at the STARK's memory (141 to 160 MB against 148 MB at ν = 16). At `B16` only
Ligero at ν = 5 is faster than the STARK, by a small margin; the blowup-16 codeword of
the flat witness dominates everything else, and FRI at `B16` needs twelve times the
STARK's memory. FRI is the slowest sumcheck prover at `B4` and at `B16` for ν = 16.

Verification stays in the milliseconds for every backend: within a millisecond of the
STARK at ν = 5 and 1.2 to 2.4 times slower at ν = 16. The multilinear backends verify
faster than FRI at the same rate (five opened columns, no round 3); among them Ligero,
which evaluates two row-length polynomials at every opened position, is the slowest.

Caveat. Neither prover is constant time; both are proofs of concept. The sumcheck
prover is not wired into the protocol, the hub, the wardens, the SDK or
`PROOF_SUITE`. Do not read these numbers as a production benchmark; the BENCHMARK.md
at the repo root is the measured cost on the project's reference machine.
