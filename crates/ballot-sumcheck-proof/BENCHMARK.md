# Benchmark: sumcheck (four PCS backends) vs. STARK, native

Measured on 2026-12-31 at commit `5d37ad9` (`5d37ad9b6d432c43813cb0685fc7c9a088254252`). The sumcheck prover of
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

Commands (`scripts/sumcheck-bench.sh`; the pinned binaries and fixtures live under
`SUMCHECK_BENCH_BIN` and `SUMCHECK_BENCH_DIR`, by default under `~/.cache/vocdoni-wardens`):

```sh
cargo build --release --locked -p ballot-sumcheck-proof --example compare
cargo build --release --locked -p wardens-wasm --example fixture
fixture <dir>/fixture-5-3-8-bench  5  3 8 bench
fixture <dir>/fixture-16-9-8-bench 16 9 8 bench
for p in stark fri-b16 fri-b4 basefold-b16 basefold-b4 ligero-b16 ligero-b4 whir-b16 whir-b4 whir-w6 whir-w5; do
  RAYON_NUM_THREADS=1 compare <dir>/fixture-5-3-8-bench $p 6
done
# repeat for ν = 16
```

## Results

Summary (weakest proven security bits, warm prove median, proof size, verify median; the
full tables with cold prove and peak RSS follow):

| Prover | Proven bits | ν = 5 prove | ν = 5 proof | ν = 16 prove | ν = 16 proof | ν = 16 verify |
|---|---|---|---|---|---|---|
| STARK (P64x4q29) | 101.4 | 1005 ms | 312 KB | 2630 ms | 327 KB | 2.4 ms |
| fri-b16 | 94.6 | 332 ms | 133 KB | 1609 ms | 162 KB | 2.6 ms |
| basefold-b16 | 97.8* | 260 ms | 98 KB | 1063 ms | 120 KB | 1.7 ms |
| ligero-b16 | 96.3* | 57 ms | 110 KB | 305 ms | 190 KB | 2.7 ms |
| whir-b16 | 86.4 | 120 ms | 83 KB | 467 ms | 94 KB | 1.4 ms |
| fri-b4 | 96.2 | 148 ms | 192 KB | 597 ms | 245 KB | 3.2 ms |
| basefold-b4 | 96.2* | 86 ms | 137 KB | 339 ms | 177 KB | 2.1 ms |
| ligero-b4 | 94.7* | 43 ms | 156 KB | 157 ms | 273 KB | 2.5 ms |
| whir-b4 | 90.4 | 67 ms | 113 KB | 237 ms | 133 KB | 1.6 ms |
| whir-w6 | 100.4 | 469 ms | 62 KB | 1721 ms | 70 KB | 1.1 ms |
| whir-w5 | 100.4 | 373 ms | 64 KB | 1166 ms | 80 KB | 1.2 ms |

\* Basefold and Ligero are accounted by their query phase only; the figure is recorded, not
proven (STATEMENT.md §Security status). The sumcheck figures are the proven Johnson bits at
`N = 2^17`, the weaker of the two sizes (`security::bits_table_every_backend`); the STARK's is
the weakest of its three accountings, BCHKS25 (SPEC.md "STARK security").

ν = 5, θ = 3, n = 8 (`bench` fixture, `N = 2^15`):

| Prover | Prove (warm median) | Prove (cold) | Proof bytes | Peak RSS | Verify (median) |
|---|---|---|---|---|---|
| STARK (P64x4q29) | 1004.8 ms | 905.9 ms | 319961 (312.5 KB) | 194 MB | 1.87 ms |
| sumcheck fri-b16 | 331.9 ms | 436.4 ms | 136524 (133.3 KB) | 220 MB | 1.69 ms |
| sumcheck fri-b4 | 147.8 ms | 180.3 ms | 196836 (192.2 KB) | 68 MB | 2.33 ms |
| sumcheck basefold-b16 | 259.8 ms | 276.7 ms | 100023 (97.7 KB) | 59 MB | 1.11 ms |
| sumcheck basefold-b4 | 86.3 ms | 93.2 ms | 139991 (136.7 KB) | 21 MB | 1.47 ms |
| sumcheck ligero-b16 | 57.0 ms | 75.6 ms | 112600 (110.0 KB) | 37 MB | 1.37 ms |
| sumcheck ligero-b4 | 43.4 ms | 47.0 ms | 160084 (156.3 KB) | 19 MB | 1.39 ms |
| sumcheck whir-b16 | 120.1 ms | 140.7 ms | 84761 (82.8 KB) | 54 MB | 0.93 ms |
| sumcheck whir-b4 | 66.7 ms | 66.1 ms | 115899 (113.2 KB) | 21 MB | 1.19 ms |
| sumcheck whir-w6 | 468.6 ms | 445.9 ms | 63562 (62.1 KB) | 138 MB | 0.75 ms |
| sumcheck whir-w5 | 372.7 ms | 310.6 ms | 65580 (64.0 KB) | 82 MB | 0.77 ms |

ν = 16, θ = 9, n = 8 (`bench` fixture, `N = 2^17`):

| Prover | Prove (warm median) | Prove (cold) | Proof bytes | Peak RSS | Verify (median) |
|---|---|---|---|---|---|
| STARK (P64x4q29) | 2630.1 ms | 2877.3 ms | 335069 (327.2 KB) | 543 MB | 2.42 ms |
| sumcheck fri-b16 | 1609.3 ms | 1849.4 ms | 165653 (161.8 KB) | 862 MB | 2.59 ms |
| sumcheck fri-b4 | 597.2 ms | 720.9 ms | 251359 (245.5 KB) | 258 MB | 3.23 ms |
| sumcheck basefold-b16 | 1063.3 ms | 1121.2 ms | 123078 (120.2 KB) | 221 MB | 1.70 ms |
| sumcheck basefold-b4 | 339.4 ms | 380.3 ms | 181040 (176.8 KB) | 70 MB | 2.08 ms |
| sumcheck ligero-b16 | 305.0 ms | 329.2 ms | 194827 (190.3 KB) | 149 MB | 2.74 ms |
| sumcheck ligero-b4 | 156.6 ms | 177.5 ms | 279334 (272.8 KB) | 63 MB | 2.53 ms |
| sumcheck whir-b16 | 466.7 ms | 547.7 ms | 95885 (93.6 KB) | 210 MB | 1.43 ms |
| sumcheck whir-b4 | 236.8 ms | 258.0 ms | 136280 (133.1 KB) | 69 MB | 1.64 ms |
| sumcheck whir-w6 | 1720.6 ms | 1916.7 ms | 71797 (70.1 KB) | 541 MB | 1.14 ms |
| sumcheck whir-w5 | 1166.4 ms | 1055.6 ms | 82038 (80.1 KB) | 303 MB | 1.25 ms |

## Ratios against the STARK

Prove time and proof size of every profile over the STARK's, at each size (warm medians):

| Prover | ν = 5 prove | ν = 5 proof | ν = 16 prove | ν = 16 proof |
|---|---|---|---|---|
| fri-b16 | 0.33x | 0.43x | 0.61x | 0.49x |
| basefold-b16 | 0.26x | 0.31x | 0.40x | 0.37x |
| ligero-b16 | 0.06x | 0.35x | 0.12x | 0.58x |
| whir-b16 | 0.12x | 0.26x | 0.18x | 0.29x |
| fri-b4 | 0.15x | 0.62x | 0.23x | 0.75x |
| basefold-b4 | 0.09x | 0.44x | 0.13x | 0.54x |
| ligero-b4 | 0.04x | 0.50x | 0.06x | 0.83x |
| whir-b4 | 0.07x | 0.36x | 0.09x | 0.41x |
| whir-w6 | 0.47x | 0.20x | 0.65x | 0.21x |
| whir-w5 | 0.37x | 0.20x | 0.44x | 0.24x |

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
