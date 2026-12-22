# Benchmark: sumcheck (four PCS backends) vs. STARK, native

Measured on 2026-12-22 at commit `a5daf8e` (`a5daf8ee9e8bde999c152f6733d419b603561a95`, with uncommitted changes in the measured crates). The sumcheck prover of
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

Summary (warm prove median, proof size, verify median; the full tables with cold prove and
peak RSS follow):

| Prover | ν = 5 prove | ν = 5 proof | ν = 16 prove | ν = 16 proof | ν = 16 verify |
|---|---|---|---|---|---|
| STARK (P16x4) | 224 ms | 585 KB | 775 ms | 613 KB | 3.6 ms |
| fri-b16 | 320 ms | 130 KB | 1547 ms | 163 KB | 7.5 ms |
| basefold-b16 | 308 ms | 98 KB | 1245 ms | 123 KB | 4.2 ms |
| ligero-b16 | 96 ms | 108 KB | 457 ms | 192 KB | 7.1 ms |
| whir-b16 | 185 ms | 82 KB | 767 ms | 94 KB | 4.1 ms |
| fri-b4 | 147 ms | 191 KB | 576 ms | 245 KB | 8.3 ms |
| basefold-b4 | 97 ms | 134 KB | 380 ms | 177 KB | 5.1 ms |
| ligero-b4 | 48 ms | 156 KB | 168 ms | 273 KB | 5.5 ms |
| whir-b4 | 84 ms | 113 KB | 295 ms | 131 KB | 4.8 ms |
| whir-w6 | 968 ms | 62 KB | 3280 ms | 69 KB | 4.0 ms |
| whir-w5 | 543 ms | 65 KB | 1775 ms | 80 KB | 4.0 ms |

ν = 5, θ = 3, n = 8 (`bench` fixture, `N = 2^15`):

| Prover | Prove (warm median) | Prove (cold) | Proof bytes | Peak RSS | Verify (median) |
|---|---|---|---|---|---|
| STARK (P16x4) | 223.5 ms | 246.7 ms | 599251 (585.2 KB) | 55 MB | 3.25 ms |
| sumcheck fri-b16 | 320.0 ms | 424.1 ms | 132972 (129.9 KB) | 220 MB | 3.19 ms |
| sumcheck fri-b4 | 146.9 ms | 182.7 ms | 195968 (191.4 KB) | 68 MB | 3.99 ms |
| sumcheck basefold-b16 | 308.4 ms | 340.0 ms | 100342 (98.0 KB) | 59 MB | 1.99 ms |
| sumcheck basefold-b4 | 97.3 ms | 102.8 ms | 136887 (133.7 KB) | 21 MB | 2.47 ms |
| sumcheck ligero-b16 | 96.0 ms | 120.1 ms | 110446 (107.9 KB) | 37 MB | 3.00 ms |
| sumcheck ligero-b4 | 48.5 ms | 53.4 ms | 159822 (156.1 KB) | 19 MB | 2.51 ms |
| sumcheck whir-b16 | 185.4 ms | 201.8 ms | 84423 (82.4 KB) | 54 MB | 1.95 ms |
| sumcheck whir-b4 | 84.1 ms | 88.4 ms | 115601 (112.9 KB) | 21 MB | 2.33 ms |
| sumcheck whir-w6 | 968.3 ms | 841.9 ms | 63366 (61.9 KB) | 138 MB | 1.70 ms |
| sumcheck whir-w5 | 542.8 ms | 511.8 ms | 66654 (65.1 KB) | 82 MB | 1.78 ms |

ν = 16, θ = 9, n = 8 (`bench` fixture, `N = 2^17`):

| Prover | Prove (warm median) | Prove (cold) | Proof bytes | Peak RSS | Verify (median) |
|---|---|---|---|---|---|
| STARK (P16x4) | 775.0 ms | 811.1 ms | 627626 (612.9 KB) | 148 MB | 3.63 ms |
| sumcheck fri-b16 | 1547.3 ms | 1754.9 ms | 167039 (163.1 KB) | 863 MB | 7.46 ms |
| sumcheck fri-b4 | 575.8 ms | 691.2 ms | 251348 (245.5 KB) | 257 MB | 8.28 ms |
| sumcheck basefold-b16 | 1244.9 ms | 1321.3 ms | 125584 (122.6 KB) | 224 MB | 4.23 ms |
| sumcheck basefold-b4 | 379.9 ms | 409.6 ms | 181629 (177.4 KB) | 71 MB | 5.08 ms |
| sumcheck ligero-b16 | 457.1 ms | 503.0 ms | 196346 (191.7 KB) | 133 MB | 7.05 ms |
| sumcheck ligero-b4 | 167.5 ms | 197.1 ms | 279266 (272.7 KB) | 63 MB | 5.53 ms |
| sumcheck whir-b16 | 766.6 ms | 827.0 ms | 96663 (94.4 KB) | 205 MB | 4.07 ms |
| sumcheck whir-b4 | 295.3 ms | 310.4 ms | 133653 (130.5 KB) | 69 MB | 4.76 ms |
| sumcheck whir-w6 | 3279.8 ms | 3459.9 ms | 71020 (69.4 KB) | 513 MB | 3.95 ms |
| sumcheck whir-w5 | 1775.0 ms | 1871.0 ms | 81985 (80.1 KB) | 318 MB | 4.02 ms |

## Ratios against the STARK

Prove time and proof size of every profile over the STARK's, at each size (warm medians):

| Prover | ν = 5 prove | ν = 5 proof | ν = 16 prove | ν = 16 proof |
|---|---|---|---|---|
| fri-b16 | 1.43x | 0.22x | 2.00x | 0.27x |
| basefold-b16 | 1.38x | 0.17x | 1.61x | 0.20x |
| ligero-b16 | 0.43x | 0.18x | 0.59x | 0.31x |
| whir-b16 | 0.83x | 0.14x | 0.99x | 0.15x |
| fri-b4 | 0.66x | 0.33x | 0.74x | 0.40x |
| basefold-b4 | 0.44x | 0.23x | 0.49x | 0.29x |
| ligero-b4 | 0.22x | 0.27x | 0.22x | 0.44x |
| whir-b4 | 0.38x | 0.19x | 0.38x | 0.21x |
| whir-w6 | 4.33x | 0.11x | 4.23x | 0.11x |
| whir-w5 | 2.43x | 0.11x | 2.29x | 0.13x |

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
