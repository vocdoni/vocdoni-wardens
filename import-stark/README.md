# vocdoni-wardens-stark

A zero-knowledge STARK for one ballot of vocdoni-wardens, the masked Shamir voting protocol. The
voter proves, in WASM or natively, that the ballot package is well formed and that the voter holds
a credential from the election's CSP. The hub checks the proof before it admits the ballot. The
proof reveals nothing about the vote, the weight or the credential beyond what the package already
shows.

The proof is a Plonky3 0.8.0 batch STARK over Goldilocks: seven tables linked by LogUp buses,
with hiding FRI and BLAKE3 Merkle trees. There is no Poseidon anywhere in the build.

## What the proof shows

A voter sends the hub a package: for every warden `i`, masked shares `e_i` and a commitment
`h_i`, plus an ML-KEM ciphertext that carries the warden's key `K_i`. The proof shows the
following about that package, with everything secret kept private (the votes, the weight, the
Shamir polynomials, the keys `K_i` and the credential signature).

1. The voter has a CSP credential. The election's CSP signed, with ML-DSA-65, the digest
   `BLAKE3-derive-key("vocdoni-wardens v1 csp-credential", eid || voter_id || weight)`. The whole
   FIPS 204 verification runs in the STARK: `μ = SHAKE256(tr || 0 || 0 || M)`, the lattice
   relation `A·z − c·t1·2^13`, the norm bound `‖z‖∞ ≤ 524091`, Decompose and UseHint, at most 55
   hints, `c̃ = SHAKE256(μ || w1Encode(w1))`, and `c = SampleInBall(c̃)` with every rejected and
   accepted byte enforced. The weight in the digest is the weight the ballot uses.
2. The ballot follows the election's rules (the DAVINCI ballot modes). There are `n` fields,
   each value in `[min_value, max_value]`, values unique if the mode asks for it, and a cost
   `Σ v^e` within `[min_value_sum, limit]`. The limit is the voter's weight when
   `cost_from_weight` is set, `max_value_sum` otherwise. The weight is in `[1, max_weight]`.
3. The values are packed correctly. The `n` values, or `weight·v` when the election is
   weighted, go into a few field elements ("lanes"), `k` slots of `B` bits each (see
   [Packing](#packing)).
4. The package is a correct masked Shamir sharing of those lanes. For each lane there is a
   polynomial `f` of degree below the threshold `θ`, with `f(0)` the lane, and warden `i` gets the
   share `s_i = f(i)`. The masked share is `e_i = s_i + mask_i`, where the mask is the BLAKE3
   keyed XOF (key `K_i`) over `"vocdoni-wardens v1 mask" || eid || voter_id || nonce || i`. The
   commitment is `h_i = BLAKE3-derive-key("vocdoni-wardens v1 share-commit", eid || voter_id ||
   nonce || i || s_i || K_i)`, and every `s_i` is a canonical field element.

Together these are the seven checks of the masked-shares paper: the vote range comes from the
ballot mode, the degree bound and the shares from item 4, the masks and their origin from the
public `e_i` and `h_i`, and freshness from `eid`, `voter_id` and `nonce`, which go into every hash.
A voter who shifts the shares by `δ_i = g(i)` (the attack that moves the tally) fails item 4.

The public inputs are the policy digest, `eid`, `voter_id`, `nonce`, every `e_i` and every
`h_i`. The verifier rebuilds them from the package and its own copy of the policy. It never reads
them from the proof.

### Why ML-KEM is not in the circuit

The STARK does not prove that the ciphertext for warden
`i` really carries `K_i`. It does not need to. When warden `i` decapsulates `K_i`, it recomputes
the mask and the commitment `h_i`, and the proof has already tied `h_i` to the share. A bad
ciphertext only stops that warden from opening the voter's own ballot. It cannot move another
ballot or the tally. Leaving ML-KEM out keeps the proof much smaller.

`crates/circuit/STATEMENT.md` is the exact statement: every table, column and constraint group
with its ID, and why each group is sound.

## Levels

The policy names a level. L0 is the one shipped and tested end to end: nothing of the
credential is public.

L1 and L2 were built first, as fallbacks in case the Keccak or SampleInBall tables did not work
out, and remain in the code as internal fallbacks. They make part of the credential public and
drop the tables that would have proved it:

| Level | Public beyond the inputs above | Tables |
|---|---|---|
| L0 | nothing | Ballot, Tmss, Blake3, Keccak, Sponge, Sib, Poly |
| L1 | `c̃` (the signature's challenge hash) | Ballot, Tmss, Blake3, Keccak, Sponge, Poly, PubC, PubCt |
| L2 | `c̃`, `w1` and the weight | Ballot, Tmss, Blake3, Poly, PubC, PubW1 |

At L1 and L2 the verifier redoes part of the check natively and rebuilds its setup for every
ballot. L2 reveals the weight. Use L0: the browser prover (`crates/wasm`) refuses any other level
unless built with the `fallback-levels` feature.

## Parameters and limits

The policy (`ballot::params::StarkElectionParams`) holds the wardens election parameters, the
CSP public key, the ballot mode, `max_weight` and the level. `validate` refuses anything outside
these bounds:

- `n` (number of fields): 1 to 8.
- Cost exponent `e`: 1, 2 or 3.
- `max_value < 2^20` and `min_value ≤ max_value`.
- `n · max_value^e`, `max_value_sum` and `min_value_sum` are all below `2^62`. Every value, cost
  and comparison in the proof is then an exact integer, with no wrap-around modulo `p`.
- `max_value_sum ≥ 1` unless the cost limit is the weight. A zero never turns the limit off.
- `weighted` and `cost_from_weight` cannot both be set.
- `1 ≤ max_weight ≤ 2^32 − 1`. Up to 16 wardens, threshold `θ ≤ ν`, census up to 1,000,000.

### Packing

The lanes add up over all voters, so a slot must hold the tally, not just one ballot:

```
S_max = max_value · (weighted ? max_weight : 1)    largest value one ballot puts in a slot
T_max = census_size · S_max                         largest slot tally
B     = bit length of T_max                         bits per slot
k     = floor(63 / B)                               slots per lane (k ≥ 1, else refused)
L     = ceil(n / k)                                 lanes
```

Field `j` goes to lane `j / k`, slot `j % k`: `lane_l = Σ t_j · 2^(B·slot)`, with `t_j = weight·v_j`
when weighted and `v_j` otherwise. Every lane tally stays below `2^63 < p`, so the wardens' sum
never wraps. The wardens' `num_fields` is `L` and their `max_value` is the largest per-ballot lane
value. The validator checks both against the policy.

Worked example (the e2e election): 8 fields, values 0 to 3, weighted, `max_weight = 10`, 24 voters.
`S_max = 3 · 10 = 30`, `T_max = 24 · 30 = 720`, so `B = 10`, `k = 6`, `L = 2`. A voter of weight 7
voting `[1, 2, 0, 3, 1, 0, 2, 3]` has `t = [7, 14, 0, 21, 7, 0, 14, 21]`, so
`lane_0 = 7 + 14·2^10 + 0·2^20 + 21·2^30 + 7·2^40 + 0·2^50` and `lane_1 = 14 + 21·2^10`. The decoder
splits each lane tally back into 10-bit slots.

### Census and election setup order

The census is a registration census. The order is: compute the election ID, issue the CSP
credentials (which collects the voter IDs), fix the census from those IDs, register the policy
with the hub's `StarkValidator`, then create the election. A credential issued after the census
was fixed is still valid, but the hub refuses that voter as not in the census.

### Trust model: only the hub verifies proofs

The hub runs `circuit::validator::StarkValidator` as its `BallotValidator`. It admits a package
only with a valid proof. Wardens do not verify proofs; they trust the hub, as in vocdoni-wardens
today. A malicious hub could skip the check. The paper's model, where every warden verifies every
counted ballot, is a follow-up. The voter SDK (`circuit::voter::build_ballot`) verifies its own
proof before it returns the envelope, because one bad envelope makes the hub reject its whole
batch.

## Architecture

| Crate | What it holds |
|---|---|
| `crates/ballot` | No Plonky3. Ballot modes and their native check, policy and its digest, packing and the tally decoder, public-value layout, witness encoding, and the native references: `blake3_ref` (the BLAKE3 compression schedule), `keccak_ref`, `mldsa_ref` (ML-DSA-65 verification that records the witness), `rq_ref` and `cspvk` (the constants derived from the CSP key). |
| `crates/circuit` | The tables, the statement, the prover and verifier (`ElectionCircuit`), the proof wire format, the hub's `StarkValidator` and the voter's `build_ballot`. `STATEMENT.md` documents the AIR. |
| `crates/wasm` | The wasm-bindgen entry `prove(policy, package, witness, credential)`, its timed variant, and the timing harness (`run.mjs`, examples `fixture`, `native`, `verify`). |
| `crates/e2e` | The end-to-end test: CSP issuance, a real hub and five warden nodes in one process, the tally. |
| `vendor/p3-goldilocks` | `p3-goldilocks` 0.8.0 with only the Poseidon files removed (`UPSTREAM.md`, checked by `scripts/check-vendor.sh`). |

The vocdoni-wardens crates come in as path dependencies, so this repo must sit next to a
`vocdoni-wardens` checkout at `91d1909` or later (the validator injection `2e42926` and the
witness export `18d6597`).

The L0 proof has seven tables. Each one does one job and passes values to the others over LogUp
buses with tagged tuples:

| Table | Rows | Job |
|---|---|---|
| T_ballot | 128 | Ballot-mode rules, weight range, packing |
| T_tmss | 128 | Shamir evaluation, mask and commitment message layout, credential digest message |
| T_blake3 | 128 | One BLAKE3 compression per row (upstream `Blake3Air`, unmodified) |
| T_keccak | 256 | Nine Keccak-f permutations (upstream `KeccakAir`, unmodified) |
| T_sponge | 256 | SHAKE256 absorb and squeeze for `μ`, `c̃` and the SampleInBall block |
| T_sib | 256 | SampleInBall, step by step, with FIPS 204 rejection |
| T_poly | 256 | `A·z − c·t1·2^13` at the 256 roots of `X^256 + 1`, norm bounds, Decompose, UseHint, `w1` |

```mermaid
flowchart LR
  Ballot["T_ballot<br/>mode rules, packing"]
  Tmss["T_tmss<br/>Shamir, masks, commitments, digest"]
  Blake3["T_blake3<br/>BLAKE3 compressions"]
  Keccak["T_keccak<br/>Keccak-f"]
  Sponge["T_sponge<br/>SHAKE256"]
  Sib["T_sib<br/>SampleInBall"]
  Poly["T_poly<br/>ML-DSA lattice check"]

  Ballot -- "ballot_out (weight, lanes)" --> Tmss
  Blake3 -- "blake3 (cv, block, out)" --> Tmss
  Tmss -- "digest (credential digest)" --> Sponge
  Keccak -- "keccak (permutation in/out)" --> Sponge
  Poly -- "w1 (w1Encode limbs)" --> Sponge
  Sponge -- "sib_sign, sib_byte (squeeze block)" --> Sib
  Sib -- "c_coef (c)" --> Poly

  Ballot -. blind .-> Tmss -. blind .-> Blake3 -. blind .-> Keccak -. blind .-> Sponge -. blind .-> Sib -. blind .-> Poly -. blind .-> Ballot
```

The dotted `blind` ring is explained under Security. Everything that depends on the CSP key (the
matrix `A`, `t1`, `tr`) and on the policy is an AIR constant or a preprocessed column. Prover and
verifier derive it from the key and the policy, never from the proof. At L0 the setup depends only
on the policy, so it is built once per election and cached.

## Security

- Proof system. Plonky3 0.8.0 (`=0.8.0`): `p3-batch-stark` with `p3-lookup` LogUp, Goldilocks
  with its quadratic extension, `log_blowup = 3`, 34 FRI queries, no proof of work, AIR
  constraint degree at most 3; the packed LogUp fraction constraints reach 4, within the 8
  quotient chunks of `log_blowup = 3`.
- Zero knowledge. Hiding FRI PCS (two random codewords) and a hiding Merkle MMCS over BLAKE3
  with salted leaves. The Fiat-Shamir challenger is BLAKE3 as well. Proving salts and blinding
  come from OS entropy (`getrandom`, `crypto.getRandomValues` in the browser). Proving fails if
  entropy is missing; a fixed seed exists only in tests. Every table is at least 128 rows, which
  the hiding budget at 34 queries needs.
- Blind ring over the lookup terminals. A LogUp proof publishes each table's running sum, and
  that sum could leak the private values sent on a bus. Every table therefore sends a fresh random
  pair to the next table in a ring and receives one from the previous table. Each published sum
  is then uniformly random among sums that add to zero. Tests show the unmasked sum can be
  recomputed with the ring off and cannot with it on, for every L0 table. The masks are uniform
  only while the LogUp combiner `β` lies outside the base field (it does except with probability
  about 2^-64): the prover replays the transcript and proves again with fresh randomness if it
  does not, and the verifier rejects such a proof (STATEMENT.md §BLIND).
- Soundness. About 100 bits of conjectured FRI soundness, not 128. The proven bound of the same
  Plonky3 module for these parameters is 50 bits (list decoding), so the 100-bit figure rests on
  its proximity-gap conjecture. No proof of work is used; raising the query count or adding query
  grinding is the lever. A unit test computes the conjectured figure with Plonky3's security
  module over the real L0 batch (all seven tables, LogUp included) and fails below 100 bits.
- Binding. The policy digest is a public value, so a proof is bound to one election's
  parameters. Everything else public comes from the package.
- Untrusted input. Proofs above 8 MiB are refused before decoding. Decoding is strict
  (version byte, exact framing), the validator never panics (it also catches unwinds), and
  library crates forbid `unsafe` and never `unwrap` untrusted bytes.
- No Poseidon. Nothing uses Poseidon or Poseidon2. Upstream `p3-goldilocks` 0.8.0 pulls in
  `p3-poseidon1/2` unconditionally, so it is vendored with only those files removed. A test fails
  if `poseidon` shows up in `Cargo.lock`, and another checks the vendored copy against the
  upstream crate.
- Tests per constraint. Every constraint group in `STATEMENT.md` has a negative test that builds
  a cheat, proves it and checks that verification fails. Each group also has a test that turns
  it off (for a bus, both of its ends) and shows the same cheat then verifies, so the negative
  test fails for the right reason. `crates/circuit/tests/statement_coverage.rs` fails if any
  group lacks either.

## Measured numbers

Measured on an AMD Ryzen 9 9950X3D desktop, one thread per proof, at L0 with 5 wardens,
threshold 3 and 8 fields (2 lanes), from `scripts/wasm-bench.sh ballot 3` (Node 22, V8, simd128).
"Cold" is the first call in a fresh process and includes the per-election setup; "warm" reuses it.

| | Cold | Warm |
|---|---|---|
| WASM prove, whole call | 1.54 s | 1.36 s |
| of which STARK proving | 1.47 s | 1.34 s |
| of which per-election setup | 41 ms | 0 |
| of which credential check, witness and traces | 24 ms | 14 ms |
| Native prove, whole call | 0.71 s | 0.67 s |
| Native verify (hub) | 29 ms, plus 29 ms per-election setup once | |
| Proof size | 4.93 MB (4,930,177 bytes) | |

The budget is a cold WASM prove under 15 s, which leaves about ten times the measured time for
slower laptops and phones.

The end-to-end test (`crates/e2e/tests/full.rs`) uses 5 wardens, threshold 3, 8 fields and 24
voters: CSP issuance, a real hub and five warden nodes in one process, two revotes, and four
forged envelopes (another voter's proof, no proof, a credential from a foreign CSP, a voter
outside the census), all rejected at admission. One run gave:

| Step | Time |
|---|---|
| 26 ballots proved and self-verified, 26 threads in parallel | 2.28 s (2.06 s mean per ballot) |
| Hub admission of the 26 envelopes in 5 batches, proofs verified | 1.63 s |
| Close, tally and decode | 0.71 s |
| Whole test | 6.8 s |

The conjectured soundness test reports 100 bits for this shape and for the largest one (16
wardens, threshold 16, 8 fields).

## Running it

You need Rust 1.99.1 (from `rust-toolchain.toml`, with the `wasm32-unknown-unknown` target),
Node 22 for the WASM harness, and a `vocdoni-wardens` checkout next to this one.

```sh
cargo test --release --workspace        # every test; release is required for proving tests
cargo test --release -p e2e -- --nocapture   # the end-to-end run, with its timings
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
scripts/wasm-bench.sh ballot 3          # WASM and native timing, 3 runs
# full form: scripts/wasm-bench.sh ballot [runs] [L0|L1|L2] [nu] [theta] [n]
```

Debug builds prove slowly and their constraint checks panic instead of returning an error, so run
the tests in release. `scripts/wasm-bench.sh` needs the `wasm-bindgen` CLI at the version in
`Cargo.lock` (it prints the install command if it is missing). It fails if the cold WASM call
takes more than 15 s or the proof exceeds 8 MiB.

## Known limits and follow-ups

- Proof size. A proof is about 4.9 MB. Each FRI query opens a full row of every table, so size
  follows total width, and the upstream BLAKE3 AIR alone (about 9.2k columns) is more than half
  of it. The planned fix is a narrower BLAKE3 AIR with one round per row (about 1.3k columns),
  which should about halve the proof. The hub stores and checks every proof, so this costs
  bandwidth and disk, not correctness.
- Open census. Voters must get credentials before the election is created. An open census,
  where CSP voters are not known in advance and the STARK alone admits them, is not built.
- Every-warden verification. Only the hub verifies proofs (see the trust model above).
- Browser page. The WASM prover runs and is timed in Node (V8). There is no browser page or
  web worker wrapper yet, and the package itself is still built natively; building it in WASM is
  a follow-up.
- SampleInBall exhaustion. The proof fixes SampleInBall to one SHAKE256 squeeze block. A
  signature that needs a second block (probability about 2^-140) cannot be proved, and the prover
  returns `ProveError::Exhausted`. The fix is for the CSP to sign the credential again (ML-DSA
  signing is randomized, so the new signature has a new challenge). Nothing does this
  automatically yet.
- Policy distribution. The policy reaches the hub and the voters out of band; the wardens'
  `ElectionParams` does not carry it yet.
- Hub binary. The stock `wardens-hub` binary runs `NoProofValidator`. A hub for a STARK election
  must be built as a program that sets `HubConfig.validator` to a `StarkValidator` and registers
  each election's policy before the election is created and after every restart; there is no
  command-line or admin path for this yet.
