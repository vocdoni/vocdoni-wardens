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

The current numbers at commit `fa7ca7c` on AMD Ryzen 9 5900XT, rustc 1.99.1 release
(`BENCHMARK.md`), warm prove median, proof size and verify median:

| Prover | ν = 5 prove | ν = 5 proof | ν = 5 verify | ν = 16 prove | ν = 16 proof | ν = 16 verify |
|---|---|---|---|---|---|---|
| STARK (P16x4) | 226 ms | 586 KB | 3.2 ms | 765 ms | 613 KB | 3.6 ms |
| fri-b16 | 664 ms | 145 KB | 3.6 ms | 3298 ms | 176 KB | 9.4 ms |
| fri-b4 | 275 ms | 217 KB | 4.4 ms | 1225 ms | 271 KB | 10.3 ms |
| basefold-b16 | 681 ms | 106 KB | 2.5 ms | 2974 ms | 135 KB | 6.1 ms |
| basefold-b4 | 188 ms | 154 KB | 3.0 ms | 768 ms | 198 KB | 6.7 ms |
| ligero-b16 | 232 ms | 154 KB | 2.7 ms | 1133 ms | 279 KB | 7.0 ms |
| ligero-b4 | 88 ms | 235 KB | 4.9 ms | 348 ms | 429 KB | 11.1 ms |
| whir-b16 | 422 ms | 87 KB | 2.3 ms | 1878 ms | 98 KB | 5.7 ms |
| whir-b4 | 148 ms | 122 KB | 2.8 ms | 591 ms | 146 KB | 6.4 ms |

WHIR gives the smallest proofs (four to six times under the STARK); at the `B4` rate the
three multilinear backends prove faster than the STARK with a fraction of its memory, Ligero
the fastest and WHIR the smallest. See `BENCHMARK.md` for the full method, peak RSS, the
exact pinned commands and the reading of the numbers.
