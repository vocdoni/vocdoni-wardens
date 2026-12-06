# zero: the zero-sharing proof

Each committee warden `d` deals, once per election at the key ceremony, a zero package: for every lane,
a sharing of 0 on a polynomial of degree at most `2(θ − 1)`, masked and encapsulated per warden exactly
like a ballot package. Its zero proof shows that the package is such a sharing and reveals nothing
else. The wardens add their zero shares to their tally sums (`tally-poc` relation v2), so a sum is a
share of degree `2(θ − 1)` whose individual value hides the flagged products; one honest dealer makes
that mask uniform. Spec: `vocdoni-wardens/docs/specs/2026-12-06-hidden-revotes-design.md`, sections
"Zero sharing" and "Tally", rulings RC1 and RM4.

The stack is `crates/circuit`'s, as in `tally-poc` and `complaint`: Plonky3 0.8.0 batch STARK with
LogUp, Goldilocks, hiding FRI with BLAKE3, the upstream `KeccakAir` behind `KeccakTable`, the blind
ring and the ballot proof's FRI profile (P16 default, P8 with `--features fri-p8`).

## Relation

Public: the election's `eid`, `ν`, `θ`, `L`; the dealer index `d` (`1..=ν`); the package bytes.
Private: the coefficients `a_{l,k}` (`1 ≤ k ≤ 2(θ − 1)`) and the keys `K_i`.

- `t_d = SHAKE256(76 02 0C 00 || eid || d)[0..32]` (37 input bytes), the dealer's handle.
- Package v4 layout (spec "Identifiers and formats"): `4 || eid || t_d || nonce || e || ct || h`, `e`
  warden-major (`e[(i−1)·L + l]`, u64 LE, canonical), `ν` ML-KEM-768 ciphertexts, `ν` 32-byte tags;
  `97 + ν·(8L + 1088 + 32)` bytes. The verifier parses it strictly (length, version 4, `eid`, `t_d`,
  canonical `e`).
- `ctx = ballot_ctx(eid, t_d, nonce)`, the wardens BLAKE3 context of a ballot with `t_d` in the
  voter_id slot.
- For every warden `i` and lane `l`: `X_i = SHAKE256(76 02 04 i || K_i || ctx)` (the v3 stream, same as
  ballots), `h_i = X_i[0..32]`, `e_{i,l} = Z_l(i) + mask_{i,l}` with `mask_{i,l}` mask field `l` of
  `X_i` and `Z_l(x) = Σ_{k=1}^{2(θ−1)} a_{l,k}·x^k`, so `deg Z_l ≤ 2(θ − 1)` and `Z_l(0) = 0`.

The parameters must satisfy `1 ≤ ν ≤ 16`, `θ ≥ 1`, `2θ − 1 ≤ ν` (otherwise any `ν` values lie on such
a polynomial) and `1 ≤ L ≤ 6`. The election itself requires `ν ≥ 3θ − 2`; that is checked at creation,
not here. The proof does not show that `ct_i` encapsulates `K_i`: warden `i`'s recomputation of `h_i`
does, and a package it cannot open is complained about like a ballot.

**Public values** (`air.rs`), the ballot v4 layout without the credential's policy digest: eid, `t_d`
and nonce as 32 bytes each (0..96), the words of ctx (96..104), the words of
`pkg_digest(package bytes)` (104..112), `e` (`νL`), the words of each `h_i` (`8ν`). Constraints read
ctx, `e` and `h`; the rest is bound by the transcript, as the ballot proof binds its package digest.
So the proof binds the whole package, ciphertexts included (`proof_binds_the_package`), and the dealer's
signature over the package digest and the proof hash (RC1) binds everything.

## Design

T_tmss could not be reused as is: it reads the ballot public-value layout, takes the lanes from
T_ballot (`ballot_out`), sends the credential to T_sponge (`cred`) and receives Keccak permutations
`10 + (i − 1)` after the ML-DSA ones. Parameterizing it would change the ballot circuit's AIR source.
T_zero is the same table without those links: T_tmss's limb map and its `MASK-E`/`COM-H` formulas, with
`2(θ − 1) + 1` coefficient columns per lane and the constant fixed to 0.

| Table | Rows | Columns | Job |
|---|---|---|---|
| T_zero | 128 | `168 + L·(2θ − 1)` main, `3 + ν + 2θ − 1` preprocessed (+ ring) | Row `i − 1`: warden `i`'s stream permutation, its `h_i` and masks, the carried coefficients |
| T_keccak | `max(128, next_pow2(24ν))` (512 at ν = 16) | 2633 main, 2 preprocessed (+ ring) | Upstream `KeccakAir`, permutation `i − 1` for warden `i` |

## Constraints

Preprocessed: `hash_row` (rows `< ν`), `wsel[ν]` (one-hot warden of the row), `hdr1 = 0x04 + 256·i`,
`tag0 = TAG_KECCAK + 64·(i − 1)`, `ipow[k] = i^k`. Main: `in[68]`, `out[100]` (16-bit limbs),
`a[L][2θ − 1]`.

| ID | Constraint |
|---|---|
| `ZERO-RECV` | as T_tmss `KEC-RECV`: receive the 50 lane tuples of the row's permutation on `keccak` with count `−hash_row`, capacity input 0 |
| `ZERO-BLK` | as `TMSS-BLK`: `in[0] = 0x0276`, `in[1] = hdr1`, `in[18+2w] + 2^16·in[19+2w] = pv_ctx_w`, `in[34] = 0x001F`, zeros, `in[67] = 0x8000` |
| `ZERO-CARRY` | transition `next.a = a` |
| `ZERO-CONST` | `a[l][0] = 0` on every row |
| `ZERO-MASK` | `hash_row·(Σ_i wsel_i·pv_e(i,l) − Σ_k a[l][k]·ipow_k − Σ_{q<8} out[16+8l+q]·(2^{16q} mod p))` |
| `ZERO-H` | `hash_row·(out[2w] + 2^16·out[2w+1] − Σ_i wsel_i·pv_h(i,w))` |

Soundness follows T_tmss (circuit `STATEMENT.md` §R-SHA, §R-MASK, §R-COM): the row's `in` and `out` are
one permutation of T_keccak (unique tags), its input is the padded block of `76 02 04 i || K_i || ctx`,
`h_i` binds `K_i`, and `e_{i,l} − mask_{i,l} = Σ_k a[l][k]·i^k` with the same `a` on every row and
`a[l][0] = 0`. The degree bound is the number of coefficient columns, fixed by the verifier from `θ`. The
highest constraint degree is 3 (`ZERO-MASK`).

## Zero knowledge

As the ballot proof: hiding FRI, both tables in the blind ring, the prover discards and the verifier
rejects a base-field LogUp `β` (`terminals_are_masked`, `two_proofs_differ`). The coefficients and the
keys live only in committed main columns.

## API and wire format

```rust
use zero::{ZeroParams, deal_zero, prove_zero, verify_zero};
let params = ZeroParams { eid, nu, theta, lanes };
let (package, witness) = deal_zero(&params, d, &encaps_keys, &mut rng)?; // dealer, or wardens' own dealer
let proof = prove_zero(&params, d, &package, &witness)?;  // native check, prove, self-verify
verify_zero(&params, d, &package, &proof)?;                // anyone; never panics
```

`wardens.rs` puts these behind the wardens `ZeroProver`/`ZeroVerifier` traits (`ZeroParams` from the
election params, `L = num_fields`); the dealer signs the package on the wardens side.

The proof is `ZERO_PROOF_VERSION || postcard(BatchProof)`: `0x73` (P8) or `0x74` (P16), never a ballot
(`0x04`, `0x14`), tally (`0x53`, `0x54`, `0x5D`, `0x5E`), complaint (`0x63`, `0x64`) or selection
(`0x85`, `0x86`) version. The size
cap (2 MiB) applies before decoding; trailing bytes, other versions and bytes that are not the
decoded proof's own encoding (postcard accepts overlong varints) are refused.

## Measurements

One thread, `L = 2`, on the machine of `tally-poc`'s measurements (shared, load about 6), each run in a
memory-capped scope. Prove includes the native check and the self-verification of the proof.

| Profile | ν | θ (degree) | Prove | Verify | Proof | Peak RSS | Rows T_zero / T_keccak | Conj. / proven bits |
|---|---|---|---|---|---|---|---|---|
| P16 | 5 | 2 (2) | 0.16 s | 9 ms | 0.68 MB | 0.11 GB | 128 / 128 | 102.68 / 59.88 |
| P16 | 16 | 6 (10) | 0.63 s | 11 ms | 0.70 MB | 0.38 GB | 128 / 512 | 102.68 / 59.97 |
| P8 | 5 | 2 (2) | 0.11 s | 9 ms | 0.97 MB | 0.06 GB | 128 / 128 | 100.33 / 50.81 |
| P8 | 16 | 6 (10) | 0.39 s | 11 ms | 1.01 MB | 0.20 GB | 128 / 512 | 100.33 / 50.95 |

A dealer proves once per election, and a verifier checks `ν` zero proofs.

## Tests

`cargo test --release -p zero -- --test-threads=2` (28 tests):
- Python KATs (`scripts/kat.py`, `hashlib.shake_256` only) for `t_d` and for one sharing's `e` and `h`
  under a given ctx; parameter and package parsing checks.
- Honest proofs for `(ν, θ, L)` in `(1,1,1)`, `(4,2,1)`, `(5,2,2)`, `(7,3,2)`, `(16,6,6)`, `(16,8,2)`;
  the shares open like ballot shares and interpolate to 0 from any `2θ − 1` wardens.
- Binding: a ciphertext, the nonce, `e` or `h` changed after proving, another dealer index, eid or `θ`;
  a degree-4 dealing proved under `θ = 3` is refused under `θ = 2`.
- Robustness: strict wire, an overlong varint refused, 200 byte flips and truncations never panic,
  size cap.
- Security: every shape up to `ν = 16`, `L = 6`, `θ = 8` keeps 100 conjectured bits (102.68 at P16,
  100.33 at P8).
- Negative tests with their kill tests: nonzero constant (`ZERO-CONST`), degree too high and a wrong
  mask (`ZERO-MASK`), wrong `h` (`ZERO-H`), two polynomials across rows (`ZERO-CARRY`), another ctx
  (`ZERO-BLK`); a forged output limb is refused by the bus (`ZERO-RECV`, no kill test: its sender lives
  in the circuit crate). The prover refuses a wrong key, a wrong coefficient or a witness of the wrong
  shape natively.
- Wardens adapter (`wardens.rs`): deals and verifies through the wardens traits (a package v4 under
  the dealer's zero handle); another dealer, dealer 0 or above `ν`, a changed `e`, another election or
  `θ`, another package and a bit flip are refused; the dealer refuses index 0, above `ν` and `ν − 1`
  keys.

## Running it

```sh
cargo run --release -p zero --bin zero-bench -- --nu 16 --theta 6 --lanes 2
cargo run --release -p zero --features fri-p8 --bin zero-bench -- --nu 5 --theta 2
```

## Limitations

- The wardens side (dealing at the key ceremony, the dealer's signature, logging, complaints, the
  freeze's zero-package set) is not here; `deal_zero` is the reference dealer.
- The package layout is the spec's v4 with version byte 4; the wardens repository at the pinned
  revision still builds v3 packages, so there is no cross-check against a wardens v4 encoder yet.
