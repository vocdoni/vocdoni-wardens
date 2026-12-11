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

The current numbers at commit `432e66c` on AMD Ryzen 9 5900XT, rustc 1.99.1 release
(`BENCHMARK.md`), warm prove median, proof size and verify median:

| Prover | ν = 5 prove | ν = 5 proof | ν = 5 verify | ν = 16 prove | ν = 16 proof | ν = 16 verify |
|---|---|---|---|---|---|---|
| STARK (P16x4) | 223 ms | 586 KB | 3.1 ms | 766 ms | 612 KB | 3.7 ms |
| fri-b16 | 690 ms | 147 KB | 3.7 ms | 3365 ms | 176 KB | 9.3 ms |
| fri-b4 | 298 ms | 216 KB | 4.3 ms | 1252 ms | 272 KB | 10.1 ms |
| basefold-b16 | 1098 ms | 133 KB | 3.6 ms | 4811 ms | 162 KB | 9.0 ms |
| basefold-b4 | 371 ms | 201 KB | 4.2 ms | 1519 ms | 250 KB | 10.3 ms |
| ligero-b16 | 619 ms | 243 KB | 4.6 ms | 2885 ms | 439 KB | 11.8 ms |
| ligero-b4 | 255 ms | 328 KB | 6.3 ms | 1101 ms | 594 KB | 15.3 ms |
| whir-b16 | 824 ms | 112 KB | 3.6 ms | 3815 ms | 127 KB | 9.0 ms |
| whir-b4 | 321 ms | 165 KB | 4.0 ms | 1325 ms | 192 KB | 9.7 ms |

WHIR gives the smallest proofs (five times under the STARK), Ligero the fastest sumcheck
prover but the largest proofs; every sumcheck prover is slower than the STARK's and uses
more memory. See `BENCHMARK.md` for the full method, peak RSS, the exact pinned commands and
the reading of the numbers.
