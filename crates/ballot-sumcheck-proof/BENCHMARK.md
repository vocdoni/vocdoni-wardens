# Benchmark: sumcheck (four PCS backends) vs. STARK, native

Measured on 2026-12-15 at commit `c12d417` (`c12d417dcfdccf944612d86bcf710c7bc1326544`). The sumcheck prover of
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
cp target/release/examples/compare "/home/dev/.cache/vocdoni-wardens/bin/compare-c12d417"
cp target/release/examples/fixture "/home/dev/.cache/vocdoni-wardens/bin/fixture-c12d417"
/home/dev/.cache/vocdoni-wardens/bin/fixture-c12d417 /home/dev/.cache/vocdoni-wardens/sumcheck-bench/fixture-5-3-8-bench  5  3 8 bench
/home/dev/.cache/vocdoni-wardens/bin/fixture-c12d417 /home/dev/.cache/vocdoni-wardens/sumcheck-bench/fixture-16-9-8-bench 16 9 8 bench
for p in stark fri-b16 fri-b4 basefold-b16 basefold-b4 ligero-b16 ligero-b4 whir-b16 whir-b4; do
  RAYON_NUM_THREADS=1 /home/dev/.cache/vocdoni-wardens/bin/compare-c12d417 \
    /home/dev/.cache/vocdoni-wardens/sumcheck-bench/fixture-5-3-8-bench $p 6
done
# repeat for ν = 16
```

## Results

Summary (warm prove median, proof size, verify median; the full tables with cold prove and
peak RSS follow):

| Prover | ν = 5 prove | ν = 5 proof | ν = 16 prove | ν = 16 proof | ν = 16 verify |
|---|---|---|---|---|---|
| STARK (P16x4) | 216 ms | 584 KB | 766 ms | 613 KB | 3.6 ms |
| fri-b16 | 324 ms | 138 KB | 1586 ms | 164 KB | 8.0 ms |
| basefold-b16 | 302 ms | 98 KB | 1242 ms | 124 KB | 4.5 ms |
| ligero-b16 | 95 ms | 109 KB | 451 ms | 190 KB | 7.4 ms |
| whir-b16 | 200 ms | 83 KB | 782 ms | 93 KB | 4.5 ms |
| fri-b4 | 140 ms | 192 KB | 583 ms | 245 KB | 8.5 ms |
| basefold-b4 | 97 ms | 136 KB | 372 ms | 176 KB | 5.1 ms |
| ligero-b4 | 48 ms | 156 KB | 175 ms | 272 KB | 5.9 ms |
| whir-b4 | 84 ms | 113 KB | 296 ms | 133 KB | 4.9 ms |

ν = 5, θ = 3, n = 8 (`bench` fixture, `N = 2^15`):

| Prover | Prove (warm median) | Prove (cold) | Proof bytes | Peak RSS | Verify (median) |
|---|---|---|---|---|---|
| STARK (P16x4) | 215.9 ms | 233.8 ms | 597715 (583.7 KB) | 55 MB | 3.05 ms |
| sumcheck fri-b16 | 324.1 ms | 421.2 ms | 141425 (138.1 KB) | 220 MB | 3.37 ms |
| sumcheck fri-b4 | 139.9 ms | 182.3 ms | 196349 (191.7 KB) | 68 MB | 3.93 ms |
| sumcheck basefold-b16 | 301.6 ms | 321.8 ms | 100398 (98.0 KB) | 58 MB | 2.03 ms |
| sumcheck basefold-b4 | 97.0 ms | 103.8 ms | 138849 (135.6 KB) | 21 MB | 2.54 ms |
| sumcheck ligero-b16 | 95.4 ms | 130.6 ms | 112086 (109.5 KB) | 37 MB | 3.02 ms |
| sumcheck ligero-b4 | 48.1 ms | 54.7 ms | 160209 (156.5 KB) | 19 MB | 2.49 ms |
| sumcheck whir-b16 | 199.8 ms | 203.6 ms | 84761 (82.8 KB) | 54 MB | 2.01 ms |
| sumcheck whir-b4 | 83.6 ms | 94.6 ms | 115720 (113.0 KB) | 20 MB | 2.42 ms |

ν = 16, θ = 9, n = 8 (`bench` fixture, `N = 2^17`):

| Prover | Prove (warm median) | Prove (cold) | Proof bytes | Peak RSS | Verify (median) |
|---|---|---|---|---|---|
| STARK (P16x4) | 766.4 ms | 799.0 ms | 627274 (612.6 KB) | 147 MB | 3.59 ms |
| sumcheck fri-b16 | 1585.8 ms | 1775.9 ms | 167492 (163.6 KB) | 861 MB | 7.96 ms |
| sumcheck fri-b4 | 582.8 ms | 709.0 ms | 250542 (244.7 KB) | 256 MB | 8.52 ms |
| sumcheck basefold-b16 | 1241.9 ms | 1326.2 ms | 126891 (123.9 KB) | 225 MB | 4.50 ms |
| sumcheck basefold-b4 | 372.3 ms | 401.2 ms | 180607 (176.4 KB) | 71 MB | 5.07 ms |
| sumcheck ligero-b16 | 450.9 ms | 505.7 ms | 194212 (189.7 KB) | 133 MB | 7.41 ms |
| sumcheck ligero-b4 | 175.2 ms | 202.6 ms | 278409 (271.9 KB) | 63 MB | 5.88 ms |
| sumcheck whir-b16 | 781.9 ms | 845.9 ms | 95646 (93.4 KB) | 205 MB | 4.47 ms |
| sumcheck whir-b4 | 295.7 ms | 307.0 ms | 136057 (132.9 KB) | 70 MB | 4.95 ms |

## Security

Every prover targets the same statement and the same proximity dial. The STARK uses
Plonky3's `P16x4` FRI profile (46 queries, log blowup 4, 16-bit query PoW): 100.18 proven
Johnson bits at its own trace shape (log height ≈ 10). The sumcheck's `B16` profiles keep
that rate, query count and PoW for every backend and `B4` is the low-blowup dial (log
blowup 2, 93 queries); FRI's batched opening covers ten base columns at one point `ζ`
and the multilinear backends open four at the collapse point, on a flat witness of length
`N ∈ {2^15, 2^17}`. FRI's proven Johnson bits sit at ≈ 96.6
(B16) and ≈ 97.9 (B4) at `N = 2^15` because the LDR commit-phase line count grows with
`N`; conjectured bits are ≈ 197. Basefold, Ligero and WHIR are accounted with the same
Johnson per-query term (`src/security.rs::bits_table_every_backend`); WHIR's later rounds
run at better rates and draw fewer queries. STATEMENT.md §Profiles has the full table and
the assumptions behind each backend's figure.

## Reading the numbers

Proof size is the PCS's. WHIR is the smallest at both sizes (83 KB and 93 KB at `B16`,
about seven times under the STARK; the domain halves per round, later rounds draw fewer
queries, and queried values fold into the next sumcheck instead of being re-opened).
Basefold sits under p3's FRI at the same rate (the same fold schedule without the
quotient batching, and four opened columns instead of ten). Ligero is the largest
sumcheck proof at ν = 16 (two row-length `K` vectors in the clear plus `m` symbols per
opened column, growing with `N`), still 2.3 times under the STARK at `B4`. Every backend
stays between 2.3 and 7 times under the STARK at either ν.

Prover time and peak RSS follow the committed data: the unpadded `R` prefix keeps `N` at
2^17 for ν = 16, `h` is one column, the multilinear backends bind the linear claims with
one cheap sumcheck and open four columns at its point, while FRI needs the univariate
decomposition and six more committed columns. At `B4` every backend proves faster than
the STARK at both sizes: Ligero in under a quarter of its time, WHIR in about 40 percent,
Basefold in about half, FRI in 75 percent, the multilinear three at half the STARK's
memory (63 to 71 MB against 147 MB at ν = 16). At `B16` Ligero is 1.7 to 2.3 times faster
than the STARK and WHIR is level with it (200 ms against 216 ms at ν = 5, 782 ms against
766 ms at ν = 16); Basefold and FRI at `B16` are 1.4 to 2.1 times slower, and FRI at `B16`
needs six times the STARK's memory. FRI is the slowest sumcheck prover at both rates.

Verification stays in the milliseconds for every backend: at ν = 5 the multilinear
backends verify in 2.0 to 3.0 ms, under the STARK's 3.1 ms, and FRI in 3.4 to 3.9 ms; at
ν = 16 every backend is 1.25 to 2.4 times slower than the STARK's 3.6 ms, the multilinear
ones faster than FRI (four opened columns, no round 3).

Caveat. Neither prover is constant time; both are proofs of concept. The sumcheck
prover is not wired into the protocol, the hub, the wardens, the SDK or
`PROOF_SUITE`. Do not read these numbers as a production benchmark; the BENCHMARK.md
at the repo root is the measured cost on the project's reference machine.
