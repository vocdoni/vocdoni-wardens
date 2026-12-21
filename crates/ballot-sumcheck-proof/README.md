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

The current numbers at commit `c12d417` on AMD Ryzen 9 5900XT, rustc 1.99.1 release
(`BENCHMARK.md`), warm prove median, proof size and verify median:

| Prover | ν = 5 prove | ν = 5 proof | ν = 5 verify | ν = 16 prove | ν = 16 proof | ν = 16 verify |
|---|---|---|---|---|---|---|
| STARK (P16x4) | 216 ms | 584 KB | 3.1 ms | 766 ms | 613 KB | 3.6 ms |
| fri-b16 | 324 ms | 138 KB | 3.4 ms | 1586 ms | 164 KB | 8.0 ms |
| fri-b4 | 140 ms | 192 KB | 3.9 ms | 583 ms | 245 KB | 8.5 ms |
| basefold-b16 | 302 ms | 98 KB | 2.0 ms | 1242 ms | 124 KB | 4.5 ms |
| basefold-b4 | 97 ms | 136 KB | 2.5 ms | 372 ms | 176 KB | 5.1 ms |
| ligero-b16 | 95 ms | 109 KB | 3.0 ms | 451 ms | 190 KB | 7.4 ms |
| ligero-b4 | 48 ms | 156 KB | 2.5 ms | 175 ms | 272 KB | 5.9 ms |
| whir-b16 | 200 ms | 83 KB | 2.0 ms | 782 ms | 93 KB | 4.5 ms |
| whir-b4 | 84 ms | 113 KB | 2.4 ms | 296 ms | 133 KB | 4.9 ms |

WHIR gives the smallest proofs (about seven times under the STARK). At the `B4` rate every
backend proves faster than the STARK at both sizes, Ligero in under a quarter of its time
and WHIR in about 40 percent, at half the STARK's memory; at `B16` Ligero is still faster
and WHIR level with it. See `BENCHMARK.md` for the full method, peak RSS, the exact pinned
commands and the reading of the numbers.
