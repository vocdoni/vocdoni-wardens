# Benchmark: sumcheck (four PCS backends) vs. STARK, native

Measured on 2026-12-30 at commit `323cc46` (`323cc469823127e802d128d954ebe4c64f2f50c8`). The sumcheck prover of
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
| STARK (P64x4q29) | 101.4 | 1069 ms | 314 KB | 2953 ms | 334 KB | 2.5 ms |
| fri-b16 | 94.6 | 318 ms | 132 KB | 1574 ms | 165 KB | 2.5 ms |
| basefold-b16 | 97.8* | 317 ms | 99 KB | 1261 ms | 122 KB | 1.6 ms |
| ligero-b16 | 96.3* | 96 ms | 109 KB | 448 ms | 191 KB | 4.5 ms |
| whir-b16 | 86.4 | 187 ms | 81 KB | 767 ms | 94 KB | 1.3 ms |
| fri-b4 | 96.2 | 138 ms | 191 KB | 573 ms | 239 KB | 3.2 ms |
| basefold-b4 | 96.2* | 95 ms | 136 KB | 384 ms | 180 KB | 2.1 ms |
| ligero-b4 | 94.7* | 45 ms | 154 KB | 184 ms | 272 KB | 3.0 ms |
| whir-b4 | 90.4 | 75 ms | 114 KB | 285 ms | 133 KB | 1.5 ms |
| whir-w6 | 100.4 | 841 ms | 61 KB | 3274 ms | 70 KB | 1.1 ms |
| whir-w5 | 100.4 | 447 ms | 64 KB | 1845 ms | 79 KB | 1.3 ms |

\* Basefold and Ligero are accounted by their query phase only; the figure is recorded, not
proven (STATEMENT.md §Security status). The sumcheck figures are the proven Johnson bits at
`N = 2^17`, the weaker of the two sizes (`security::bits_table_every_backend`); the STARK's is
the weakest of its three accountings, BCHKS25 (SPEC.md "STARK security").

ν = 5, θ = 3, n = 8 (`bench` fixture, `N = 2^15`):

| Prover | Prove (warm median) | Prove (cold) | Proof bytes | Peak RSS | Verify (median) |
|---|---|---|---|---|---|
| STARK (P64x4q29) | 1069.1 ms | 1120.3 ms | 321689 (314.1 KB) | 194 MB | 1.82 ms |
| sumcheck fri-b16 | 317.9 ms | 412.6 ms | 135238 (132.1 KB) | 220 MB | 1.60 ms |
| sumcheck fri-b4 | 138.3 ms | 169.8 ms | 195137 (190.6 KB) | 68 MB | 2.19 ms |
| sumcheck basefold-b16 | 317.3 ms | 333.3 ms | 101090 (98.7 KB) | 59 MB | 1.08 ms |
| sumcheck basefold-b4 | 95.4 ms | 100.8 ms | 138958 (135.7 KB) | 21 MB | 1.43 ms |
| sumcheck ligero-b16 | 95.9 ms | 118.8 ms | 111598 (109.0 KB) | 37 MB | 2.17 ms |
| sumcheck ligero-b4 | 44.7 ms | 57.9 ms | 157747 (154.0 KB) | 19 MB | 1.57 ms |
| sumcheck whir-b16 | 187.2 ms | 200.1 ms | 83069 (81.1 KB) | 55 MB | 0.86 ms |
| sumcheck whir-b4 | 74.9 ms | 79.5 ms | 116294 (113.6 KB) | 20 MB | 1.12 ms |
| sumcheck whir-w6 | 840.9 ms | 835.8 ms | 62505 (61.0 KB) | 138 MB | 0.69 ms |
| sumcheck whir-w5 | 447.4 ms | 431.8 ms | 65864 (64.3 KB) | 82 MB | 0.72 ms |

ν = 16, θ = 9, n = 8 (`bench` fixture, `N = 2^17`):

| Prover | Prove (warm median) | Prove (cold) | Proof bytes | Peak RSS | Verify (median) |
|---|---|---|---|---|---|
| STARK (P64x4q29) | 2952.7 ms | 3517.1 ms | 341725 (333.7 KB) | 543 MB | 2.47 ms |
| sumcheck fri-b16 | 1573.6 ms | 1764.8 ms | 168978 (165.0 KB) | 861 MB | 2.47 ms |
| sumcheck fri-b4 | 573.4 ms | 695.3 ms | 245182 (239.4 KB) | 257 MB | 3.18 ms |
| sumcheck basefold-b16 | 1260.6 ms | 1341.1 ms | 124839 (121.9 KB) | 224 MB | 1.58 ms |
| sumcheck basefold-b4 | 384.2 ms | 399.5 ms | 183998 (179.7 KB) | 71 MB | 2.06 ms |
| sumcheck ligero-b16 | 448.4 ms | 495.7 ms | 195783 (191.2 KB) | 146 MB | 4.49 ms |
| sumcheck ligero-b4 | 183.8 ms | 194.1 ms | 278509 (272.0 KB) | 63 MB | 2.98 ms |
| sumcheck whir-b16 | 767.0 ms | 848.2 ms | 96210 (94.0 KB) | 207 MB | 1.29 ms |
| sumcheck whir-b4 | 285.2 ms | 311.7 ms | 136646 (133.4 KB) | 71 MB | 1.53 ms |
| sumcheck whir-w6 | 3273.9 ms | 3222.0 ms | 71708 (70.0 KB) | 513 MB | 1.10 ms |
| sumcheck whir-w5 | 1845.1 ms | 1811.1 ms | 81024 (79.1 KB) | 318 MB | 1.27 ms |

## Ratios against the STARK

Prove time and proof size of every profile over the STARK's, at each size (warm medians):

| Prover | ν = 5 prove | ν = 5 proof | ν = 16 prove | ν = 16 proof |
|---|---|---|---|---|
| fri-b16 | 0.30x | 0.42x | 0.53x | 0.49x |
| basefold-b16 | 0.30x | 0.31x | 0.43x | 0.37x |
| ligero-b16 | 0.09x | 0.35x | 0.15x | 0.57x |
| whir-b16 | 0.18x | 0.26x | 0.26x | 0.28x |
| fri-b4 | 0.13x | 0.61x | 0.19x | 0.72x |
| basefold-b4 | 0.09x | 0.43x | 0.13x | 0.54x |
| ligero-b4 | 0.04x | 0.49x | 0.06x | 0.82x |
| whir-b4 | 0.07x | 0.36x | 0.10x | 0.40x |
| whir-w6 | 0.79x | 0.19x | 1.11x | 0.21x |
| whir-w5 | 0.42x | 0.20x | 0.62x | 0.24x |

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
