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
(`LIGERO_B16`, `LIGERO_B4`), `pcs::whir::WhirPcs` (`WHIR_B16`, `WHIR_B4`). `B16` is the
STARK's own FRI dial (log blowup 4, 46 queries, 16-bit PoW) and `B4` the low-blowup one
(log blowup 2, 93 queries); every backend keeps the same rate, query count and PoW. The
first proof byte names the backend and profile, so a proof of one is refused by another.

## Security and audit status

- **Proven bits are below the project's 100-bit bar.** FRI at `N = 2^15` to `2^17` has 94.6
  to 97.9 proven Johnson bits on the real opening, against the STARK's 100.18 at its shorter
  trace; Basefold, Ligero and WHIR are accounted by their query phase only, under a
  correlated-agreement assumption proven only up to unique decoding. The conjectured figures
  of `STATEMENT.md` §Profiles exceed 128 and are capped by the field and the hash at 128.
  Every "smaller" or "faster than the STARK" figure in `BENCHMARK.md` therefore compares at
  equal rate, queries and grinding, not at equal proven security; closing the gap at these
  `N` most likely needs a larger extension field, not more queries.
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
`basefold-b16`, `basefold-b4`, `ligero-b16`, `ligero-b4`, `whir-b16`, `whir-b4`) in its own
`RAYON_NUM_THREADS=1` process, six prove runs plus seven verify calls. Peak RSS is read
from `/proc/self/status` (`VmHWM`), so no GNU `/usr/bin/time` is required.

The current numbers at commit `2524216` (working tree, see `BENCHMARK.md` for the exact state)
on AMD Ryzen 9 5900XT, rustc 1.99.1 release, warm prove median, proof size and verify median:

| Prover | ν = 5 prove | ν = 5 proof | ν = 5 verify | ν = 16 prove | ν = 16 proof | ν = 16 verify |
|---|---|---|---|---|---|---|
| STARK (P16x4) | 227 ms | 586 KB | 3.2 ms | 830 ms | 615 KB | 3.8 ms |
| fri-b16 | 311 ms | 132 KB | 3.2 ms | 1591 ms | 163 KB | 7.6 ms |
| fri-b4 | 141 ms | 194 KB | 3.9 ms | 575 ms | 240 KB | 8.3 ms |
| basefold-b16 | 310 ms | 97 KB | 2.0 ms | 1222 ms | 122 KB | 4.3 ms |
| basefold-b4 | 96 ms | 136 KB | 2.6 ms | 384 ms | 178 KB | 5.1 ms |
| ligero-b16 | 97 ms | 109 KB | 3.0 ms | 446 ms | 190 KB | 7.2 ms |
| ligero-b4 | 48 ms | 156 KB | 2.5 ms | 179 ms | 272 KB | 5.7 ms |
| whir-b16 | 192 ms | 82 KB | 2.1 ms | 781 ms | 93 KB | 4.5 ms |
| whir-b4 | 79 ms | 113 KB | 2.4 ms | 289 ms | 133 KB | 4.9 ms |

WHIR gives the smallest proofs (about seven times under the STARK). At the `B4` rate every
backend proves faster than the STARK at both sizes, Ligero in under a quarter of its time
and WHIR in about a third, at half the STARK's memory; at `B16` Ligero is still faster
and WHIR just under it. See `BENCHMARK.md` for the full method, peak RSS, the exact pinned
commands and the reading of the numbers.
