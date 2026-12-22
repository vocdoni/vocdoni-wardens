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
// sumcheck's rounds and challenges, for `crates/ballots-aggr-proof`

// Any backend: `Prover<P>` with a profile that names it (`config::ALL_PROFILES`).
let whir = Prover::<WhirPcs>::with_profile(policy, WHIR_B16)?;
```

Backends and their profile constants (`config`): `pcs::fri::FriPcs` (`B16`, `B4`),
`pcs::basefold::BasefoldPcs` (`BASEFOLD_B16`, `BASEFOLD_B4`), `pcs::ligero::LigeroPcs`
(`LIGERO_B16`, `LIGERO_B4`), `pcs::whir::WhirPcs` (`WHIR_B16`, `WHIR_B4`, `WHIR_W6`,
`WHIR_W5`). `B16` is the STARK's own FRI dial (log blowup 4, 46 queries, 16-bit PoW) and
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

The current numbers at commit `2524216` (working tree, see `BENCHMARK.md` for the exact state)
on AMD Ryzen 9 5900XT, rustc 1.99.1 release, warm prove median, proof size and verify median:

| Prover | ν = 5 prove | ν = 5 proof | ν = 5 verify | ν = 16 prove | ν = 16 proof | ν = 16 verify |
|---|---|---|---|---|---|---|
| STARK (P16x4) | 224 ms | 585 KB | 3.3 ms | 775 ms | 613 KB | 3.6 ms |
| fri-b16 | 320 ms | 130 KB | 3.2 ms | 1547 ms | 163 KB | 7.5 ms |
| fri-b4 | 147 ms | 191 KB | 4.0 ms | 576 ms | 245 KB | 8.3 ms |
| basefold-b16 | 308 ms | 98 KB | 2.0 ms | 1245 ms | 123 KB | 4.2 ms |
| basefold-b4 | 97 ms | 134 KB | 2.5 ms | 380 ms | 177 KB | 5.1 ms |
| ligero-b16 | 96 ms | 108 KB | 3.0 ms | 457 ms | 192 KB | 7.1 ms |
| ligero-b4 | 48 ms | 156 KB | 2.5 ms | 168 ms | 273 KB | 5.5 ms |
| whir-b16 | 185 ms | 82 KB | 2.0 ms | 767 ms | 94 KB | 4.1 ms |
| whir-b4 | 84 ms | 113 KB | 2.3 ms | 295 ms | 131 KB | 4.8 ms |
| whir-w6 | 968 ms | 62 KB | 1.7 ms | 3280 ms | 69 KB | 4.0 ms |
| whir-w5 | 543 ms | 65 KB | 1.8 ms | 1775 ms | 80 KB | 4.0 ms |

At the shared dial WHIR gives the smallest proofs (about seven times under the STARK). At
the `B4` rate every backend proves faster than the STARK at both sizes, Ligero in under a
quarter of its time and WHIR in about a third, at half the STARK's memory; at `B16` Ligero
is still faster and WHIR just under it. The two profiles proven at 100 bits are smaller
still, 62 to 80 KB (nine times under the STARK), and pay for the bar in prover time: about
4.5 million single-threaded Blake3 evaluations of grinding and a codeword domain 4× (`W6`)
or 2× (`W5`) larger than `B16`'s, so they prove in 2.3 to 4.3 times the STARK's time. See
`BENCHMARK.md` for the full method, peak RSS, the exact pinned commands and the reading of
the numbers.
