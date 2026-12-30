# Benchmark: sumcheck (four PCS backends) vs. STARK, native

Measured on 2026-12-30 at commit `0806f4a` (`0806f4a1c7d2c8cab9a5084424a744ed96e4021a`). The sumcheck prover of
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
| STARK (P64x4q29) | 101.4 | 1310 ms | 315 KB | 2603 ms | 330 KB | 2.5 ms |
| fri-b16 | 94.6 | 333 ms | 132 KB | 1559 ms | 162 KB | 7.7 ms |
| basefold-b16 | 97.8* | 315 ms | 97 KB | 1236 ms | 121 KB | 4.3 ms |
| ligero-b16 | 96.3* | 99 ms | 109 KB | 441 ms | 190 KB | 7.1 ms |
| whir-b16 | 86.4 | 189 ms | 82 KB | 764 ms | 95 KB | 4.1 ms |
| fri-b4 | 96.2 | 144 ms | 192 KB | 620 ms | 244 KB | 8.4 ms |
| basefold-b4 | 96.2* | 97 ms | 136 KB | 375 ms | 175 KB | 5.0 ms |
| ligero-b4 | 94.7* | 45 ms | 156 KB | 178 ms | 272 KB | 5.5 ms |
| whir-b4 | 90.4 | 85 ms | 114 KB | 281 ms | 133 KB | 4.7 ms |
| whir-w6 | 100.4 | 905 ms | 63 KB | 3211 ms | 70 KB | 3.9 ms |
| whir-w5 | 100.4 | 437 ms | 63 KB | 1640 ms | 79 KB | 4.0 ms |

\* Basefold and Ligero are accounted by their query phase only; the figure is recorded, not
proven (STATEMENT.md §Security status). The sumcheck figures are the proven Johnson bits at
`N = 2^17`, the weaker of the two sizes (`security::bits_table_every_backend`); the STARK's is
the weakest of its three accountings, BCHKS25 (SPEC.md "STARK security").

ν = 5, θ = 3, n = 8 (`bench` fixture, `N = 2^15`):

| Prover | Prove (warm median) | Prove (cold) | Proof bytes | Peak RSS | Verify (median) |
|---|---|---|---|---|---|
| STARK (P64x4q29) | 1310.1 ms | 950.5 ms | 322649 (315.1 KB) | 194 MB | 1.96 ms |
| sumcheck fri-b16 | 333.4 ms | 430.9 ms | 135439 (132.3 KB) | 220 MB | 3.36 ms |
| sumcheck fri-b4 | 144.3 ms | 192.6 ms | 196720 (192.1 KB) | 68 MB | 3.99 ms |
| sumcheck basefold-b16 | 315.3 ms | 336.0 ms | 99400 (97.1 KB) | 58 MB | 2.06 ms |
| sumcheck basefold-b4 | 97.4 ms | 104.5 ms | 139709 (136.4 KB) | 20 MB | 2.58 ms |
| sumcheck ligero-b16 | 98.8 ms | 117.0 ms | 111697 (109.1 KB) | 37 MB | 3.07 ms |
| sumcheck ligero-b4 | 45.3 ms | 53.0 ms | 159510 (155.8 KB) | 19 MB | 2.42 ms |
| sumcheck whir-b16 | 188.8 ms | 205.8 ms | 84150 (82.2 KB) | 54 MB | 2.07 ms |
| sumcheck whir-b4 | 84.9 ms | 85.2 ms | 116358 (113.6 KB) | 20 MB | 2.43 ms |
| sumcheck whir-w6 | 904.7 ms | 1279.7 ms | 64015 (62.5 KB) | 138 MB | 1.81 ms |
| sumcheck whir-w5 | 437.2 ms | 542.3 ms | 64605 (63.1 KB) | 82 MB | 1.81 ms |

ν = 16, θ = 9, n = 8 (`bench` fixture, `N = 2^17`):

| Prover | Prove (warm median) | Prove (cold) | Proof bytes | Peak RSS | Verify (median) |
|---|---|---|---|---|---|
| STARK (P64x4q29) | 2603.0 ms | 2707.4 ms | 337917 (330.0 KB) | 543 MB | 2.46 ms |
| sumcheck fri-b16 | 1558.9 ms | 1768.5 ms | 166224 (162.3 KB) | 863 MB | 7.67 ms |
| sumcheck fri-b4 | 620.4 ms | 698.1 ms | 250191 (244.3 KB) | 258 MB | 8.45 ms |
| sumcheck basefold-b16 | 1235.6 ms | 1310.4 ms | 124159 (121.2 KB) | 226 MB | 4.34 ms |
| sumcheck basefold-b4 | 375.4 ms | 395.2 ms | 178811 (174.6 KB) | 71 MB | 5.00 ms |
| sumcheck ligero-b16 | 441.3 ms | 487.7 ms | 194556 (190.0 KB) | 146 MB | 7.08 ms |
| sumcheck ligero-b4 | 177.6 ms | 193.9 ms | 278569 (272.0 KB) | 63 MB | 5.53 ms |
| sumcheck whir-b16 | 763.5 ms | 828.7 ms | 97719 (95.4 KB) | 207 MB | 4.14 ms |
| sumcheck whir-b4 | 280.6 ms | 301.5 ms | 136670 (133.5 KB) | 71 MB | 4.72 ms |
| sumcheck whir-w6 | 3210.6 ms | 3305.1 ms | 71739 (70.1 KB) | 513 MB | 3.92 ms |
| sumcheck whir-w5 | 1639.5 ms | 1696.7 ms | 81226 (79.3 KB) | 318 MB | 3.99 ms |

## Ratios against the STARK

Prove time and proof size of every profile over the STARK's, at each size (warm medians):

| Prover | ν = 5 prove | ν = 5 proof | ν = 16 prove | ν = 16 proof |
|---|---|---|---|---|
| fri-b16 | 0.25x | 0.42x | 0.60x | 0.49x |
| basefold-b16 | 0.24x | 0.31x | 0.47x | 0.37x |
| ligero-b16 | 0.08x | 0.35x | 0.17x | 0.58x |
| whir-b16 | 0.14x | 0.26x | 0.29x | 0.29x |
| fri-b4 | 0.11x | 0.61x | 0.24x | 0.74x |
| basefold-b4 | 0.07x | 0.43x | 0.14x | 0.53x |
| ligero-b4 | 0.03x | 0.49x | 0.07x | 0.82x |
| whir-b4 | 0.06x | 0.36x | 0.11x | 0.40x |
| whir-w6 | 0.69x | 0.20x | 1.23x | 0.21x |
| whir-w5 | 0.33x | 0.20x | 0.63x | 0.24x |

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
