# ballot-sumcheck-proof

Standalone sumcheck-based proof of the ballot statement of `crates/wardens-circuit`, built as
a benchmark against the deployed STARK. The polynomial commitment sits behind the `pcs::Pcs`
trait with four hash-based backends: p3's FRI, Basefold, Ligero and WHIR. `STATEMENT.md` is
the exact relation, the checks, the backends and the profiles; `BENCHMARK.md` is the measured
comparison on the two reference fixtures. The crate is a proof of concept: it is not constant
time, not wired into the protocol, the hub, the wardens, the SDK or `PROOF_SUITE`, and not in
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
`pcs::basefold::BasefoldPcs` (`BASEFOLD_B16`, `BASEFOLD_B4`), `pcs::ligero::LigeroPcs`
(`LIGERO_B16`, `LIGERO_B4`), `pcs::whir::WhirPcs` (`WHIR_B16`, `WHIR_B4`, `WHIR_W6`,
`WHIR_W5`). `B16` is the dial of the STARK's earlier `P16x4` profile (log blowup 4, 46
queries, 16-bit PoW; the deployed STARK is `P64x4q29`, STATEMENT.md "Profiles") and
`B4` the low-blowup one (log blowup 2, 93 queries); every backend keeps the same rate,
query count and PoW in those two. `WHIR_W6` and `WHIR_W5` are instead parameterised for
100 proven bits (STATEMENT.md "Profiles"): log blowup 6 or 5, per-round query counts and
grinding before every folding, batching and query challenge. The first proof byte names
the backend and profile, so a proof of one is refused by another.

## Security and audit status

- **Two WHIR profiles are proven at 100 bits; the rest is an equal-dial comparison.**
  `WHIR_W6` and `WHIR_W5` clear 100 proven bits at `N = 2^15` and `2^17` under both
  readings of the Reed–Solomon proximity theorems in `src/security.rs` (fixed-margin
  Johnson, and BCHKS25 at the best explicit `m`, both with the DKT26 line count), every
  term of the opening charged: batching, folds, out-of-domain samples, queries and
  combinations. FRI at these `N` has 94.6 to 97.9 proven Johnson bits, the equal-dial WHIR
  profiles 86 to 95, and Basefold and Ligero are accounted by their query phase only with no
  theorem covering their list-decoding soundness. Every "smaller" or "faster than the STARK"
  figure of the `B16` and `B4` rows in `BENCHMARK.md` compares at equal rate, queries and
  grinding; the `W6` and `W5` rows compare at the project's proven bar.
- **Basefold, Ligero and WHIR are hand-written verifiers with no external reference
  vectors.** Their tests are self-consistency (honest proofs verify, each proximity check has
  a negative and a kill test); none has been cross-checked against another implementation.
  Treat them as unaudited.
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
n = 8 under `bench`), and runs each prover (`stark`, then `fri-b16`, `fri-b4`,
`basefold-b16`, `basefold-b4`, `ligero-b16`, `ligero-b4`, `whir-b16`, `whir-b4`, `whir-w6`,
`whir-w5`) in its own
`RAYON_NUM_THREADS=1` process, six prove runs plus seven verify calls. Peak RSS is read
from `/proc/self/status` (`VmHWM`), so no GNU `/usr/bin/time` is required.

The current numbers at commit `0806f4a` on AMD Ryzen 9 5900XT, rustc 1.99.1 release, warm prove median, proof size and verify median:

| Prover | ν = 5 prove | ν = 5 proof | ν = 5 verify | ν = 16 prove | ν = 16 proof | ν = 16 verify |
|---|---|---|---|---|---|---|
| STARK (P64x4q29) | 1310 ms | 315 KB | 2.0 ms | 2603 ms | 330 KB | 2.5 ms |
| fri-b16 | 333 ms | 132 KB | 3.4 ms | 1559 ms | 162 KB | 7.7 ms |
| fri-b4 | 144 ms | 192 KB | 4.0 ms | 620 ms | 244 KB | 8.4 ms |
| basefold-b16 | 315 ms | 97 KB | 2.1 ms | 1236 ms | 121 KB | 4.3 ms |
| basefold-b4 | 97 ms | 136 KB | 2.6 ms | 375 ms | 175 KB | 5.0 ms |
| ligero-b16 | 99 ms | 109 KB | 3.1 ms | 441 ms | 190 KB | 7.1 ms |
| ligero-b4 | 45 ms | 156 KB | 2.4 ms | 178 ms | 272 KB | 5.5 ms |
| whir-b16 | 189 ms | 82 KB | 2.1 ms | 764 ms | 95 KB | 4.1 ms |
| whir-b4 | 85 ms | 114 KB | 2.4 ms | 281 ms | 134 KB | 4.7 ms |
| whir-w6 | 905 ms | 62 KB | 1.8 ms | 3211 ms | 70 KB | 3.9 ms |
| whir-w5 | 437 ms | 63 KB | 1.8 ms | 1640 ms | 79 KB | 4.0 ms |

The STARK row is the deployed `P64x4q29` proof, at the project's proven bar. The two WHIR
profiles at that bar prove in a third to two thirds (`W5`) and 0.7 to 1.2 times (`W6`) of
the STARK's time, with a fifth to a quarter of its bytes. The equal-dial profiles run a
lighter dial than the STARK's and are not proven at 100 bits (STATEMENT.md "Security
status"): at `B4` every backend proves in under a quarter of the STARK's time, Ligero in
under a tenth, and at `B16` in under two thirds; their proofs are a quarter to four fifths
of the STARK's, WHIR's the smallest. See `BENCHMARK.md` for the full method, peak RSS, the
pinned commands, the ratios against the STARK and the reading of the numbers.
