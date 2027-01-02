# ballot-sumcheck-proof

Standalone sumcheck-based proof of the ballot statement of `crates/wardens-circuit`, built as
a benchmark against the deployed STARK. The polynomial commitment sits behind the `pcs::Pcs`
trait with two hash-based backends: p3's FRI and WHIR. `STATEMENT.md` is the exact relation,
the checks, the backends and the profiles; `BENCHMARK.md` is the measured comparison on the
two reference fixtures. The crate is a proof of concept: it is not constant time, not wired
into the protocol, the hub, the wardens, the SDK or `PROOF_SUITE`, and not in
`default-members`.

## Prove and verify

```rust
use ballot_sumcheck_proof::config::{B4, B16, WHIR_B16};
use ballot_sumcheck_proof::pcs::whir::WhirPcs;
use ballot_sumcheck_proof::prover::{Prover, SumcheckProver};

let prover = SumcheckProver::new(policy)?;              // p3 FRI, profile B16
// or: SumcheckProver::with_profile(policy, B4)?
let bytes = prover.prove(&pkg, &witness, weight)?;      // one proof
prover.verify(&pkg, weight, &bytes)?;                   // verify the same proof
let record = prover.verify_recorded(&pkg, weight, &bytes)?; // same check, plus every
// sumcheck's rounds and challenges, for an outer verifier that replays them

// Any backend: `Prover<P>` with a profile that names it (`config::ALL_PROFILES`).
let whir = Prover::<WhirPcs>::with_profile(policy, WHIR_B16)?;
```

Backends and their profile constants (`config`): `pcs::fri::FriPcs` (`B16`, `B4`),
`pcs::whir::WhirPcs` (`WHIR_B16`, `WHIR_B4`, `WHIR_W6`, `WHIR_W5`). `B16` is the dial of
the STARK's earlier `P16x4` profile (log blowup 4, 46 queries, 16-bit PoW; the deployed
STARK is `P64x4q29`, STATEMENT.md "Profiles") and `B4` the low-blowup one (log blowup 2,
93 queries); both backends keep the same rate, query count and PoW in those two profiles.
`WHIR_W6` and `WHIR_W5` are instead parameterised for 100 proven bits
(STATEMENT.md "Profiles"): log blowup 6 or 5, per-round query counts and grinding before
every folding, batching and query challenge. The first proof byte names the backend and
profile, so a proof of one is refused by another.

## Security and audit status

- **Two WHIR profiles are proven at 100 bits; the rest is an equal-dial comparison.**
  `WHIR_W6` and `WHIR_W5` clear 100 proven bits at `N = 2^15` and `2^17` under both
  readings of the Reed–Solomon proximity theorems in `src/security.rs` (fixed-margin
  Johnson, and BCHKS25 at the best explicit `m`, both with the DKT26 line count), every
  term of the opening charged: batching, folds, out-of-domain samples, queries and
  combinations, including the outer protocol's field terms (STATEMENT.md "Profiles").
  FRI at these `N` has 94.6 to 97.9 proven Johnson bits, the equal-dial WHIR profiles 86
  to 95. Every "smaller" or "faster than the STARK" figure of the `B16` and `B4` rows in
  `BENCHMARK.md` compares at equal rate, queries and grinding; the `W6` and `W5` rows
  compare at the project's proven bar.
- **The hand-written WHIR verifier has no external reference vectors.** Its tests are
  self-consistency (honest proofs verify, each proximity check has a negative and a kill
  test); it has not been cross-checked against another implementation. Treat it as unaudited.
- The prover is not constant time and the crate is a proof of concept (STATEMENT.md).

## Test and lint

```sh
cargo test --release -p ballot-sumcheck-proof --locked
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
```

The STARK job of CI runs this crate with `--test-threads=2`.

## Bench

```sh
scripts/sumcheck-bench.sh                       # writes BENCHMARK.md in this crate
scripts/sumcheck-bench.sh path/to/out.md        # or elsewhere
```

The script builds the pinned `compare` and `fixture` binaries once, copies them to
`$HOME/.cache/vocdoni-wardens/bin/`, builds two fixtures (ν = 5 θ = 3 n = 8 and ν = 16 θ = 9
n = 8 under `bench`), and runs each prover (`stark`, then `fri-b16`, `fri-b4`, `whir-b16`,
`whir-b4`, `whir-w6`, `whir-w5`) in its own `RAYON_NUM_THREADS=1` process, six prove runs
plus seven verify calls. Peak RSS is read from `/proc/self/status` (`VmHWM`), so no GNU
`/usr/bin/time` is required.

The current numbers at commit `66bc256` on AMD Ryzen 9 5900XT, rustc 1.99.1 release, warm prove median, proof size and verify median:

| Prover | Proven bits | ν = 5 prove | ν = 5 proof | ν = 16 prove | ν = 16 proof | ν = 16 verify |
|---|---|---|---|---|---|---|
| STARK (P64x4q29) | 101.4 | 984 ms | 313 KB | 3001 ms | 330 KB | 2.5 ms |
| fri-b16 | 94.6 | 336 ms | 134 KB | 1572 ms | 162 KB | 2.2 ms |
| whir-b16 | 86.4 | 128 ms | 82 KB | 475 ms | 94 KB | 1.3 ms |
| fri-b4 | 96.2 | 152 ms | 195 KB | 607 ms | 246 KB | 3.2 ms |
| whir-b4 | 90.4 | 74 ms | 114 KB | 240 ms | 132 KB | 1.6 ms |
| whir-w6 | 100.4 | 516 ms | 61 KB | 1691 ms | 70 KB | 1.2 ms |
| whir-w5 | 100.4 | 348 ms | 63 KB | 1167 ms | 81 KB | 1.2 ms |

The STARK row is the deployed `P64x4q29` proof, at the project's proven bar. The two WHIR
profiles at that bar prove in about two fifths (`W5`) and about half (`W6`) of the STARK's
time, with about a fifth of its bytes. The equal-dial profiles run a lighter dial than the
STARK's and are not proven at 100 bits (STATEMENT.md "Security status"): at `B4` every
backend proves in under a fifth of the STARK's time and at `B16` in about half or less;
WHIR's proofs are the smallest. See `BENCHMARK.md` for the full method, peak RSS, the
pinned commands, the ratios against the STARK and the reading of the numbers.
