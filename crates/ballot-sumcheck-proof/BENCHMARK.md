# Benchmark: sumcheck (four PCS backends) vs. STARK, native

Measured on 2026-12-22 at commit `2524216` (`2524216d56d75f1b7a6f81bae65ff461fbf3de3c`, with uncommitted changes in the measured crates). The sumcheck prover of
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
for p in stark fri-b16 fri-b4 basefold-b16 basefold-b4 ligero-b16 ligero-b4 whir-b16 whir-b4; do
  RAYON_NUM_THREADS=1 compare <dir>/fixture-5-3-8-bench $p 6
done
# repeat for ν = 16
```

## Results

Summary (warm prove median, proof size, verify median; the full tables with cold prove and
peak RSS follow):

| Prover | ν = 5 prove | ν = 5 proof | ν = 16 prove | ν = 16 proof | ν = 16 verify |
|---|---|---|---|---|---|
| STARK (P16x4) | 227 ms | 586 KB | 830 ms | 615 KB | 3.8 ms |
| fri-b16 | 311 ms | 132 KB | 1591 ms | 163 KB | 7.6 ms |
| basefold-b16 | 310 ms | 97 KB | 1222 ms | 122 KB | 4.3 ms |
| ligero-b16 | 97 ms | 109 KB | 446 ms | 190 KB | 7.2 ms |
| whir-b16 | 192 ms | 82 KB | 781 ms | 93 KB | 4.5 ms |
| fri-b4 | 141 ms | 194 KB | 575 ms | 240 KB | 8.3 ms |
| basefold-b4 | 96 ms | 136 KB | 384 ms | 178 KB | 5.1 ms |
| ligero-b4 | 48 ms | 156 KB | 179 ms | 272 KB | 5.7 ms |
| whir-b4 | 79 ms | 113 KB | 289 ms | 133 KB | 4.9 ms |

ν = 5, θ = 3, n = 8 (`bench` fixture, `N = 2^15`):

| Prover | Prove (warm median) | Prove (cold) | Proof bytes | Peak RSS | Verify (median) |
|---|---|---|---|---|---|
| STARK (P16x4) | 227.1 ms | 245.6 ms | 599987 (585.9 KB) | 55 MB | 3.19 ms |
| sumcheck fri-b16 | 311.3 ms | 415.3 ms | 135285 (132.1 KB) | 220 MB | 3.21 ms |
| sumcheck fri-b4 | 140.7 ms | 176.2 ms | 199128 (194.5 KB) | 68 MB | 3.90 ms |
| sumcheck basefold-b16 | 309.6 ms | 333.0 ms | 99820 (97.5 KB) | 58 MB | 2.04 ms |
| sumcheck basefold-b4 | 96.3 ms | 105.2 ms | 139492 (136.2 KB) | 20 MB | 2.62 ms |
| sumcheck ligero-b16 | 97.1 ms | 114.5 ms | 111931 (109.3 KB) | 37 MB | 3.01 ms |
| sumcheck ligero-b4 | 48.1 ms | 53.2 ms | 159520 (155.8 KB) | 19 MB | 2.45 ms |
| sumcheck whir-b16 | 192.2 ms | 205.3 ms | 84423 (82.4 KB) | 54 MB | 2.06 ms |
| sumcheck whir-b4 | 78.9 ms | 82.0 ms | 115921 (113.2 KB) | 20 MB | 2.38 ms |

ν = 16, θ = 9, n = 8 (`bench` fixture, `N = 2^17`):

| Prover | Prove (warm median) | Prove (cold) | Proof bytes | Peak RSS | Verify (median) |
|---|---|---|---|---|---|
| STARK (P16x4) | 830.1 ms | 858.2 ms | 629898 (615.1 KB) | 148 MB | 3.75 ms |
| sumcheck fri-b16 | 1590.8 ms | 1803.6 ms | 166934 (163.0 KB) | 863 MB | 7.58 ms |
| sumcheck fri-b4 | 575.0 ms | 724.3 ms | 246077 (240.3 KB) | 258 MB | 8.29 ms |
| sumcheck basefold-b16 | 1222.4 ms | 1338.0 ms | 125279 (122.3 KB) | 224 MB | 4.27 ms |
| sumcheck basefold-b4 | 384.2 ms | 406.5 ms | 182632 (178.4 KB) | 71 MB | 5.07 ms |
| sumcheck ligero-b16 | 446.1 ms | 497.0 ms | 194131 (189.6 KB) | 138 MB | 7.16 ms |
| sumcheck ligero-b4 | 178.7 ms | 200.1 ms | 278645 (272.1 KB) | 63 MB | 5.68 ms |
| sumcheck whir-b16 | 781.0 ms | 819.7 ms | 95089 (92.9 KB) | 206 MB | 4.46 ms |
| sumcheck whir-b4 | 289.0 ms | 305.9 ms | 136023 (132.8 KB) | 69 MB | 4.88 ms |

## Ratios against the STARK

Prove time and proof size of every profile over the STARK's, at each size (warm medians):

| Prover | ν = 5 prove | ν = 5 proof | ν = 16 prove | ν = 16 proof |
|---|---|---|---|---|
| fri-b16 | 1.37x | 0.23x | 1.92x | 0.27x |
| basefold-b16 | 1.36x | 0.17x | 1.47x | 0.20x |
| ligero-b16 | 0.43x | 0.19x | 0.54x | 0.31x |
| whir-b16 | 0.85x | 0.14x | 0.94x | 0.15x |
| fri-b4 | 0.62x | 0.33x | 0.69x | 0.39x |
| basefold-b4 | 0.42x | 0.23x | 0.46x | 0.29x |
| ligero-b4 | 0.21x | 0.27x | 0.22x | 0.44x |
| whir-b4 | 0.35x | 0.19x | 0.35x | 0.22x |

## Security

Every prover runs at the same proximity dial: the STARK at Plonky3's `P16x4` (46 queries,
log blowup 4, 16-bit query PoW), the sumcheck's `B16` profiles at that rate, query count and
PoW for every backend, and `B4` at log blowup 2 with 93 queries. The dial is equal; the
proven security is not. The STARK has 100.18 proven Johnson bits at its own trace shape;
FRI on the flat witness of `N ∈ {2^15, 2^17}` has 94.6 to 97.9 proven Johnson bits, below
the project's 100-bit bar, and Basefold, Ligero and WHIR are accounted by their query phase
only, under a correlated-agreement assumption proven only up to unique decoding
(STATEMENT.md §Profiles, §Security status). Read every ratio above as a comparison at equal
dial, not at equal proven security.

Caveat. Neither prover is constant time; both are proofs of concept. The sumcheck prover is
not wired into the protocol, the hub, the wardens, the SDK or `PROOF_SUITE`. The BENCHMARK.md
at the repository root is the measured cost of the deployed proof on the reference machine.
