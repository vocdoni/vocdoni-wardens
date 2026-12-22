# complaint: proven complaints about unopenable packages

Warden `i` cannot open a package when the seed it derives from its ML-KEM-768 decapsulation of `ct_i`
does not open the package's lattice commitment `t0_i`. Verified mode then needs to exclude the package
on one warden's word, which is only safe if that word is a proof. This crate proves what the FIPS 203
decapsulation by warden `i`'s key gives: a zero-knowledge STARK of either the seed
`SHAKE256(76 02 06 i || K' || ctx)[0..32]` of the decapsulated key (a seed claim) or an implicit
rejection (a malformed claim), revealing nothing else (no `m'`, no key), and the native code around it.
The relation uses no `J`, no `z` and no ceremony change, and proves KeyGen from `d`.

One complaint per proof. A complaint, seed or malformed, proves in about 1.7 s on one thread (0.30 to 0.32 s on 32)
and verifies in about 30 ms (6 ms with the setup cached), with a 2.0 MB proof, 107.06 conjectured and at least
100.20 proven list-decoding bits under each of DKT26 and the two BCHKS25 readings
([Measurements](#measurements)).

The stack is `crates/wardens-circuit`'s: Plonky3 0.8.0 batch STARK with LogUp over Goldilocks, hiding FRI with
salted BLAKE3 Merkle trees, the P32x4 FRI profile, the blind ring and `wardens_circuit::security`, with the stock
`p3-keccak-air` behind this crate's `KeccakTable` (`keccak.rs`). The prover randomness is hedged with a
secret through `ProverConfig::hedged_with_fri` and `RingValues::hedged`
([Zero knowledge](#zero-knowledge)).

## Relation

Public, rebuilt by the verifier from the trusted key set and the logged package: the warden's
encapsulation key `ek` (so `A = INTT(ExpandA(ρ))`, `t = INTT(t̂)` in coefficient form in `[0, q)`, and
`H(ek) = SHA3-256(ek)`), the ciphertext `ct = c1 || c2`, the warden index `i ≥ 1`, `ctx` and the claim:
`Seed(s)` or `Malformed`. Private: KeyGen's seed `d` and every intermediate value. With `q = 3329`,
`n = 256`, `k = 3`, `η = 2`:

1. K-PKE.KeyGen from `d` (FIPS 203 Algorithm 13): `(ρ_d, σ) = G(d || 3)` with `ρ_d = ρ`,
   `s_j = CBD_2(PRF(σ, j))`, `e_j = CBD_2(PRF(σ, 3 + j))`, and `t = A·s + e` in `R_q`.
2. `m' = ByteEncode_1(Compress_1(Decompress_4(c2) − sᵀ·Decompress_10(c1)))`.
3. `(K', r') = G(m' || H(ek))` (SHA3-512, `K'` first); `r_j = CBD_2(PRF(r', j))`, `e1_j = CBD_2(PRF(r', 3 + j))`,
   `e2 = CBD_2(PRF(r', 6))` with `PRF(r', N) = SHAKE256(r' || N, 128)`; `u = Aᵀ·r + e1`,
   `v = tᵀ·r + e2 + Decompress_1(m')`; `c' = ByteEncode_10(Compress_10(u)) || ByteEncode_4(Compress_4(v))`.
4. `eqC = [c' = ct]`, proved both ways. `Seed(s)`: `eqC = 1` and
   `SHAKE256(76 02 06 i || K' || ctx)[0..32] = s` (the kind byte is `wardens_crypto::SHAKE_KIND_SEED`).
   `Malformed`: `eqC = 0`.

Why this is what the warden's decapsulation gives: FIPS 203 Decaps (Algorithm 18, ml-kem 0.3.7
`decapsulate`) returns `K'` when `c' = ct` and `J(z || ct)` otherwise. A seed claim says the warden's key is
`K'` and `s` is the seed `wardens_crypto::lattice_seed` derives from it. A malformed claim says `ct` is not
an encryption the warden's key re-encrypts; its fallback key `J(z || ct)` is never computed, proved or
published. The proof says nothing about the commitment: `wardens_protocol::complaint` excludes the
package for a seed claim only when `s` does not open `t0_i`, and for a malformed claim on its own, since
no honest voter produces such a ciphertext (decryption failure 2^-164.8, as `s`, `e` are KeyGen's from
some `d`). A seed claim about an honest package proves and verifies, but its seed opens `t0_i`: the
wardens wrapper refuses to publish it (revealing it would reveal that ballot's `r_i`), and the complaint
verifier refuses to exclude on it. A copied honest ciphertext in another package (another ctx) gives a
seed other than the victim's, which does not open the copied commitment: the copy is excluded and the
victim's seed stays private.

The prover takes `d = seed[0..32]` (ml-kem's `(d, z)` split) and refuses a seed whose KeyGen does not
re-encode `ek` byte for byte, so `s`, `e` are exactly ml-kem's.

```rust
wardens_complaint::prove_complaint(&seed, &ek, &ct, i, &ctx) -> Result<(Claim, Vec<u8>), ComplaintError>
wardens_complaint::verify_complaint(&ek, &ct, i, &ctx, &claim, &proof) -> Result<(), ComplaintError>
```

The prover's claim follows its own re-encryption check: a seed claim when `ct` re-encrypts, else a
malformed one. `wardens_complaint::wardens` plugs these two into the wardens `ComplaintProver` and
`ComplaintVerifier` traits, mapping `Claim` to `ComplaintClaim` both ways and refusing an index outside
the committee (`1 ≤ i ≤ ν`); the wardens side passes `ek` from the verified key set, takes `ct` from the
complaint blob once it hashes to the logged public package's `cd_i = H("kem-ct", ct_i)`, rebuilds ctx
from that package, and carries the claim and the ciphertext in the blob (`0x03 || ct_i || seed || proof`
or `0x04 || ct_i || proof`).

## Design

Three tables, in ring order, all with the blind ring columns after their own:

| Table | Height | Width (ring included) | Rows |
|---|---|---|---|
| T_cpoly | 256 | 2477 | row `r` holds coefficient `m = 255 − r` of every polynomial |
| T_hash | 128 | 172 | rows 0..15: `G(d‖3)`, `PRF(σ, 0..5)`, `G(m'‖H(ek))`, `PRF(r', 0..6)`, the seed |
| T_keccak | 512 | 2637 | upstream `KeccakAir`, sixteen permutations, 24 rows each |

Every hash is one fresh single-block sponge (33, 64, 33 and 68 bytes), so no permutation chains another and
T_hash needs no bit columns: its limbs are 16-bit because T_keccak decomposes them and the `keccak` bus
forces equality. T_hash has one row per permutation, the 50 lane tuples received from T_keccak under the
tag `0x1000 + 64·p + 2ℓ + io`, and one rule per input limb and row kind.

T_cpoly: each ring identity `P ≡ 0 mod (X^256 + 1)` over the integers is checked at the 256 roots
`w_k = ψ^(2k+1)` of `X^256 + 1` in Goldilocks by Horner accumulators `D` (first row 0,
`D' = w_k·D + E`, last row `w_k·D + E + C(w_k) = 0`). The public polynomials
are AIR constants evaluated at the roots: `A_ij(w_k)`, `t_i(w_k)`, `u'_j(w_k)`, `v'(w_k)`. Four identities
(key ×3, decryption, `u` ×3, `v`) give 2048 accumulators.

Buses: `keccak` (width 5), `blind` (2) and the statement's `cpl` (2), `(tag, value)`:

| Tag | Value | Sender → receiver |
|---|---|---|
| `0x10 + j` | limb `j` of `m'` | T_cpoly (row `m = 16j`) → T_hash G row |
| `0x20 + j` | limb `j` of `r'` | T_hash G row, count 7 → each Encrypt PRF row |
| `0x30 + j` | limb `j` of `K'` | T_hash G row → stream row |
| `0x40 + j` | limb `j` of `σ` | T_hash KeyGen G row, count 6 → each KeyGen PRF row |
| `0x100 + 64n + g` | limb `g` of CBD slot `n` | T_hash PRF row → T_cpoly (row `m = 4g`) |

Slots 0..6 are Encrypt's `PRF(r', n)` (`r`, `e1`, `e2`), slots 7..12 KeyGen's `PRF(σ, n − 7)` (`s`, `e`).
Limbs are 16-bit LE. `m'` limb `j = Σ_u b[16j + u]·2^u`; PRF limb `g = Σ_u nibble[4g + u]·16^u`, and
coefficient `m`'s nibble bits `b0..b3` (bits `4m..4m+3` of the PRF output) give `CBD_2 = b0 + b1 − b2 − b3`.

## Constraints

Notation: `bits(x)` sums Boolean cells with weights `2^t`. `Q_x = bits − 2048` (12 bits). `Y = bits(yb)`,
`y = Y − 832`. Per compressed polynomial `x` (`u_0..2`, `v`; `d = 10` or `4`): `val = bits` (12),
`quot = bits − 2048` (12), `c = bits` (11 or 5 bits), `rem = bits` (12), `d_x = (c mod 2^d) − ct_x[m]` with
`ct_x` the ciphertext's `ByteDecode_d` coefficients (preprocessed). Every group has a kill switch.

T_cpoly (`cpoly.rs`):

| ID | Constraint |
|---|---|
| `CP-Q1` | key quotient bits Boolean |
| `CP-KEY` | accumulators of `Σ_j A_ij·s_j + e_i − q·Q1_i − t_i` |
| `CP-BIT` | `b` (bit of `m'`) Boolean |
| `CP-RND` | `yb`, `ys` Boolean; `bits(ys) = 1664 − b − Y` |
| `CP-Q2` | decryption quotient bits Boolean |
| `CP-DEC` | accumulators of `v' − Σ_j u'_j·s_j − 1665·b − y − q·Q2` |
| `CP-M` | `MW = b` on row 0; `MW' = (1 − mstart')·2·MW + b'` |
| `CP-MSEND` | send `(0x10 + m/16, MW)` on `cpl` on the last row of each limb |
| `CP-CBD` | CBD nibble bits of all 13 slots Boolean (`s`, `e`, `r`, `e1`, `e2` are their CBD) |
| `CP-PW` | `PW_n = nibble_n` on row 0; `PW_n' = (1 − gstart')·16·PW_n + nibble_n'` |
| `CP-PRF` | receive `(0x100 + 64n + m/4, PW_n)` on `cpl` on the last row of each limb |
| `CP-UR` | `u_i` value and slack bits Boolean; `slack = 3328 − val` |
| `CP-QU` | `u_i` quotient bits Boolean |
| `CP-ENCU` | accumulators of `Σ_j A_ji·r_j + e1_i − u_i − q·Qu_i` |
| `CP-CU` | `c`, `rem`, rem slack bits Boolean; `rslack = 3328 − rem`; `1024·u_i + 1664 = 3329·c + rem` |
| `CP-VR` | `v` value and slack bits Boolean; `slack = 3328 − val` |
| `CP-QV` | `v` quotient bits Boolean |
| `CP-ENCV` | accumulators of `Σ_j t_j·r_j + e2 + 1665·b − v − q·Qv` |
| `CP-CV` | as `CP-CU` with `16·v + 1664 = 3329·c + rem` |
| `CP-EQC` | `eqC` Boolean; `eqC·d_x = 0` |
| `CP-EQK` | `eqC' = eqC`: one flag for all rows |
| `CP-PICK` | `pick_x` Boolean, `pick_x·(d_x·inv_x − 1) = 0`; running pick sum `= 1 − eqC` on the last row |
| `CP-CLAIM` | row 0: `eqC = 1` for a seed claim, `eqC = 0` for a malformed one |

T_hash (`hash.rs`):

| ID | Constraint |
|---|---|
| `CG-RECV` | receive the 50 lane tuples of the row's permutation on `keccak`, capacity input 0 |
| `CG-BLK` | constant limbs and paddings per row kind (KeyGen G limb 16 `= 0x0603`: `k = 3`, then `0x06`) |
| `CG-PRFN` | PRF rows: limb 16 `= N + 0x1F00`, `N` the row's counter |
| `CG-RHO` | KeyGen G row: output limbs 0..15 `= ρ` of `ek` |
| `CG-HEK` | G row: limbs 16..31 `= H(ek)` |
| `CG-CTX` | stream row: limb 1 `= 0x06 + 256·i`, limbs 18..33 `= ctx` |
| `CG-M` | G row receives `m'` limbs 0..15 |
| `CG-K` | G row sends output limbs 0..15 (`K'`); the stream row receives them as limbs 2..17 |
| `CG-SEED` | KeyGen G sends output limbs 16..31 (`σ`) with count 6, Decaps' G (`r'`) with count 7; each PRF row receives its seed as limbs 0..15 |
| `CG-PRF` | each PRF row sends output limbs 0..63 under its slot's tag |
| `CG-CLAIM` | seed claims only, stream row: `X_j = s_j` for the 16 limbs of `X[0..32]` |

T_keccak (`keccak.rs`):

| ID | Constraint |
|---|---|
| `KEC-AIR` | the upstream `KeccakAir` constraints, one permutation per 24 rows |
| `KEC-SEND` | on the final round row of each used permutation (`kexp`): send the 25 input and 25 output lane tuples on `keccak` under tag `0x1000 + 64·kperm + 2ℓ + io` |

Every table has `BLIND-RING`. Every constraint has degree ≤ 3.

## Soundness

- Key. `s`, `e` are `b0 + b1 − b2 − b3` of Boolean bits (`CP-CBD`) whose 16-bit limbs are the outputs
  of `PRF(σ, 0..5)`, `σ` the second half of `G(d || 3)` whose first half is `ek`'s `ρ` (`CG-RHO`). So they
  are exactly KeyGen's for some `d`, in `[−2, 2]` by construction (no separate range check), and a
  second `d` with the same `ρ` but another `σ` is a 256-bit partial collision of SHA3-512. `CP-KEY` then
  binds `ek`'s `t` to them: without it a warden could publish a `t` it did not derive and decrypt
  otherwise than the voters encrypt.
- Ranges. Values in `[0, q)` have value and slack bits; the quotients are 12-bit with offset 2048,
  honest `|Q| ≤ 1538`. Without a quotient range the identities hold mod `p` for any `t`, `m'` or `c'`:
  `CP-Q1`'s kill test proves a complaint under a `t` the warden's `d` does not give.
- Exact identities. With the ranges, every coefficient of each identity is an integer below
  `3·256·3328·2 + 3329·2048 + 6000 < 2^25 ≪ p/2`, so `P(w_k) = 0` at the 256 distinct roots gives
  `P = 0` over the integers (`identities_stay_below_half_p`).
- Decryption. `CP-DEC` gives `w ≡ 1665·b + y (mod q)` with `y ∈ [−832, 832 − b]` (`CP-RND`): the residues are
  `[0, 832] ∪ [2497, 3328]` for `b = 0` and `[833, 2496]` for `b = 1`, exactly Compress_1's preimages, so
  `b = Compress_1(w mod q)` (`rounding_range_is_compress_1`, all residues).
- Compression. With `val, rem ∈ [0, q)` and `c` 11 (5) bits, `2^d·val + 1664 = q·c + rem` is exact over the
  integers, so `c = ⌊(2^d·val + ⌊q/2⌋)/q⌋ ≤ 2^d` and `c mod 2^d` (its low `d` bits) is `Compress_d(val)`.
  Every 1088-byte string is the canonical encoding of one `(c1, c2)`, so comparing coefficients is
  comparing bytes.
- Flag and claim. `eqC = 1` forces all 1024 differences to 0; `eqC = 0` forces exactly one picked
  difference with an inverse, i.e. nonzero. So `eqC` is forced to its true value, `CP-CLAIM` fixes it to
  the claim, and for a seed claim `CG-CLAIM` fixes the stream row's output to the public seed.
- Binding to the key. For hash-derived `A`, a second small `(s', e')` with `t = A·s' + e'` needs a nonzero
  `(Δs, Δe) ∈ [−4, 4]^1536` with `A·Δs = Δe`: about 2^4869 candidates against 2^8985 images, so none exists
  except with negligible probability over `ρ` (statistical, ExpandA as a random oracle). So `m'`
  is the decryption under the warden's real `s`, which is KeyGen's: the decryption failure bound of an
  honest key, 2^-164.8, holds for every warden.
- Hashes. Each T_hash row is bound to T_keccak's permutation `p` by unique tags and fixed capacity zero;
  its rate limbs are constants, AIR constants (`H(ek)`, `i`, ctx), bus values from a unique sender, or
  `d`, which is free and pinned by `ρ`.
- Statement binding. T_cpoly's public values are the BLAKE3 statement digest
  `H("complaint-seed-statement", version || claim || ek || ct || i || ctx || seed)` (version `0xC6`,
  `0xC7` and `0xC5` for earlier complaints; claim `0x01` seed,
  `0x02` malformed, not the wardens blob tags; seed zero for a malformed claim), absorbed before any
  challenge (as the ballot proof's package digest). `ct`'s compressed coefficients are preprocessed, in
  the commitment the verifier recomputes; `A`, `t`, `u'`, `v'`, `ρ`, `H(ek)`, `i`, ctx, the claim and the
  seed are AIR constants the verifier derives from the public inputs, covered by the digest. A proof for
  one statement does not verify for another (`statement_binds_seed_ctx_index_ct_key_and_claim`).
- Bits. The complaint profile `COMPLAINT` is P32x4: blowup 32, 4-to-1 folding to 16 coefficients,
  36 queries, query, commit and batch PoW of 20, 8 and 20 bits, caps of 32 digests. Both relations,
  by every warden index, give 105.05 proven list-decoding bits under DKT26 (binding: FRI query term),
  101.99 under BCHKS25 at its proof's `m` (FRI query) and 100.20 read literally (FRI commit), weakest
  round (103.05, 100.69 and 97.94 summed over the rounds), and 107.06 conjectured, which the LogUp
  term binds. A query fewer, or a bit less PoW at any site, falls below 100
  (`complaint_keeps_100_bits`). Earlier complaints (`LEGACY_COMPLAINTS`): `0xC7`, P64x4 (30
  queries, PoW 20, 9 and 21) with 104.90, 101.95 and 100.14; `0xC5`, P16 (45 queries, 14-bit batch
  PoW) with 100.48, 97.73 and 95.08. The
  degree (4) and quotient chunks (8) are measured on the setup's packed lookups
  (`security_report_meets_thresholds`). These are individual-proof classical estimates.

## Zero knowledge

The witness is the warden's election-long key, proven on attacker-chosen statements, so each
proof must be zero knowledge on its own:

- Hiding PCS. `HidingFriPcs` randomizes every committed matrix (traces, LogUp aux and quotient chunks) by
  extending its domain to twice the trace height with fresh random rows, and adds
  `NUM_RANDOM_CODEWORDS = 2` random codewords to the FRI batch. A proof opens each committed polynomial
  at `ζ`, `g·ζ` (trace) and at the 36 FRI query points of the extended domain, all
  outside the trace domain. Each randomized polynomial has at least `height` random
  coefficients, and every table is at least `2·(queries + 2·openings)` rows tall (80; 128, 256
  and 512 here), within the `MIN_TABLE_HEIGHT` of circuit `config.rs`, and FRI reveals at most 340
  values of the combined codeword against its 1,024 random unknowns
  (`hiding_budget_holds_for_both_profiles`), so the
  opened values are statistically independent of the witness. Quotient chunks are randomized as in
  eprint 2024/1037 §4.2.
  Merkle leaves carry 128-bit salts (`MerkleTreeHidingMmcs`), so unopened leaves reveal nothing either.
- LogUp terminals. batch-stark publishes each table's terminal unmasked; the blind ring (all three
  tables, circuit STATEMENT.md §BLIND) makes them uniform among vectors summing to zero, and a proof whose
  LogUp `β` is in `F_p` is redrawn and refused (`terminals_are_masked`).
- Public values. Only the statement digest; `m'`, `K'` and `r'` never appear, nor `X` for a malformed
  claim, whose fallback key is never published (`malformed_fallback_opening_still_excludes`,
  `copied_ciphertext_seed_differs_from_the_victims`). A seed claim publishes its seed by design.
- Randomness. Salts, random codewords and ring pairs come from seeds
  `BLAKE3("stark-hedge", os32 || mix || domain)` with fresh OS bytes per proof attempt and
  `mix = BLAKE3("complaint-hedge", seed || digest)`: a broken OS RNG alone cannot repeat salts across two
  statements, and public data alone never determines them.
- Shape and timing. Heights are fixed (256, 128, 512), all sixteen permutations and both `eqC` branches
  are always computed, and the proving work does not depend on `d`, `eqC`, `m'` or `s`. The
  witness code that touches secrets does not branch on them: schoolbook products skip zero coefficients
  of the public operand only; reductions use `modq` (`rem_euclid` has a sign branch); inverses are one
  fixed exponentiation `x^(p−2)`; the first differing coefficient or limb comes from `first_set`, a
  `subtle` scan of every flag with no early exit; the range check folds without short-circuit. The seed
  is always derived, and the only branch is the claim, which is public once published. Out of scope:
  Plonky3's field arithmetic and prover, which are not written to be constant time.
- Hygiene. Proving runs on the warden. Wiped: the crate's witness (`d`, `σ`, `m'`, `K'`, `r'`, PRF
  outputs), its trace values and the traces after proving, SHA3/SHAKE states (`zeroize` features), hash
  outputs and Decaps temporaries, and the hedge seeds. Not wiped: Plonky3's internal copies (LDEs,
  commitments' prover data, the rows upstream `generate_trace_rows` takes, see `keccak::fill_keccak`).

## Wire format

`COMPLAINT_PROOF_VERSION (0xC6) || postcard(BatchProof)`, never a ballot version (`0xB7`, `0xB6`, `0xB5`); the ballot
rules digest names it (`wardens_ballot::params::PROOF_SUITE[1]`). The election's suite picks the
profile, never the proof: `verify_complaint` (hubs, wardens) takes `0xC6` only, and
`verify_complaint_of_suite` takes the one version a suite names, so `0xC5` or `0xC7` only in an
election whose `ballot_rules` name that suite and `0xC6` in `0xB7 0xC6` and `0xB6 0xC6` ones
(`tests/legacy_c5.rs`, `tests/legacy_c7.rs`). `AuditingComplaintVerifier` (SDK, WASM and CLI) binds
each election's policy to its signed params before checking its complaints; without one a `0xC5` or
`0xC7` complaint is `NeedsPolicy`, no verdict. Every
commitment must hold exactly its profile's cap digests. The 4 MiB cap applies before decoding (a complaint blob, tag, ciphertext, seed and proof, is capped at 4,195,425 bytes
in `wardens_protocol::wire`); any
other version, trailing or missing bytes, and
bytes that are not the decoded proof's own encoding (postcard accepts overlong varints;
`wire_is_canonical`) are refused; `verify_complaint` catches
panics and returns `Panic`. That catch does not help under `panic = "abort"` (and on wasm32, where unwinding is off by default), so robustness
rests on the strict decoder and verifier: `mutated_proofs_never_panic` and `mixed_mutations_never_panic`
feed truncations, flips, overwrites, insertions, deletions and spliced ranges of a valid proof.
`prove_complaint` verifies its own proof before returning it (`prove_checked_refuses_a_bad_witness`).

## Measurements

`complaint-bench --kind seed|malformed` (`scripts/bench.sh` runs the 1- and 32-thread grid, each in
a `systemd-run` scope capped at 8 GB), `--features parallel` with rayon at 1, 8 or 32 threads. Prove is
`prove_complaint` end to end (key derivation, witness, setup, traces, STARK, self-check); verify is
`verify_complaint` (statement, setup, STARK).

| Profile | Claim | Threads | Prove | Verify | Verify, setup cached | Proof | Peak RSS | Conjectured bits |
|---|---|---|---|---|---|---|---|---|
| P32x4 | seed | 1 | 1.66 to 1.74 s | 31 to 32 ms | 6 ms | 2.0 MB | 1.12 GB | 107.06 |
| P32x4 | malformed | 1 | 1.68 to 1.70 s | 31 ms | 6 ms | 2.0 MB | 1.12 GB | 107.06 |
| P32x4 | seed | 8 | 0.36 to 0.38 s | 30 to 35 ms | 7 to 8 ms | 2.0 MB | 1.13 GB | 107.06 |
| P32x4 | seed | 32 | 0.31 to 0.32 s | 28 ms | 6 ms | 2.0 MB | 1.16 GB | 107.06 |
| P32x4 | malformed | 32 | 0.30 to 0.32 s | 28 to 29 ms | 6 to 7 ms | 2.0 MB | 1.16 GB | 107.06 |

Every row has 105.05 / 101.99 / 100.20 proven bits (DKT26 / BCHKS25 / BCHKS25 literal), on an Intel
i9-14900K, from [BENCHMARK.md](../../BENCHMARK.md#complaint-proofs), which also has the candidate
profiles. The `0xC7` profile P64x4 of `0xB7 0xC7` elections proved in 3.0 to 3.1 s on one thread
(0.53 s on 32) with 1.70 MB and 2.20 to 2.24 GB on an AMD Ryzen 9 9950X3D, twice a proving slot's
1.25 GiB; the earlier P16 profile proved in 0.92 s on one thread with 2.44 MB and 0.58 GB.

The KeyGen part (seven permutations, six CBD slots) was about 0.33 s of the one-thread proving time
and 15 KB of the proof at P16 with 22 queries.

## Tests

`cargo test --release -p wardens-complaint`. Release only: debug builds check the
constraints in the prover, which panics first.

- ml-kem differentials (ml-kem 0.3.7 is a dev-dependency only, so library users do not get its
  `hazmat` API): compress and decompress against the rational FIPS roundings for every residue
  (ties of Decompress included); NTT round trip and FIPS zetas; KeyGen from `d` re-encodes ml-kem's `ek`,
  natively and from the circuit's KeyGen rows and CBD slots (`keygen_rows_match_ml_kem`);
  native encrypt, decrypt and `G` against ml-kem's deterministic encapsulation; native Decaps against
  ml-kem's on the differential ciphertexts (valid, a bit flipped in `c1` and in `c2`, all zero, all `0xFF`,
  Decompress ties 512 and 8, valid for another key, random); in the circuit, the trace's `eqC` and the
  G row's `K'` against ml-kem's Decaps on the same ciphertexts; T_hash's rows against the sha3, shake and
  wardens crates. No ACVP or Wycheproof vectors: ml-kem 0.3.7's `tests/wycheproof.rs` reads them from
  `../thirdparty/wycheproof`, which the published crate does not ship, and none are on this machine.
- Protocol: an honest ciphertext gives the seed `wardens_crypto::lattice_seed` derives from ml-kem's
  Decaps, a garbage one (and the tie and all-`0xFF` ones) a malformed claim; every other public input
  (seed, ctx, index, ciphertext, key, claim) refuses the proof; an old proof version is refused;
  wire strictness, mutated proofs never panic, two proofs differ, terminals masked, degree ≤ 3, quotient
  chunks within the FRI rate. Through the wardens traits and `wardens_protocol::complaint` with real
  proofs and packages: an honest ballot's seed claim verifies but opens, so it is neither published nor
  excluded; a malformed ciphertext whose fallback seed opens `t0` still excludes; a copied ciphertext
  gives a seed other than the victim's, is upheld, does not replay against the victim, and the victim's
  ballot opens.
- Bits: `security_report_meets_thresholds` computes both relations from the real AIRs, the setup's
  packed lookups and the deployed grinding, asserts finite conjectured `≥ 100` and proven list-decoding
  `≥ 100` bits, checks the measured quotient chunks against a proof's, and fails with one FRI query fewer;
  `complaint_keeps_100_bits` asserts 100 proven bits under DKT26 and both BCHKS25 readings for both claims by
  the first and the last warden index, DKT26 equal to Plonky3's figure, and fails with a query fewer or the
  ballot's batch PoW; the legacy profile clears DKT26 only. These are
  individual-proof classical estimates, not joint-extraction, election-wide or quantum guarantees.
- A negative test per group, each with a kill test showing the cheat verifies once that group is off;
  a bus group is killed with its counterpart across the bus (`CG-M` with `CP-MSEND`, `CG-PRF` with
  `CP-PRF`, `KEC-SEND` with `CG-RECV`). A cheat proves the claim its forged witness supports, so only the
  targeted group refuses it. The claim has three cheats: a seed claim without re-encryption, a malformed
  claim about a ciphertext that re-encrypts, a wrong seed. The flag's three parts have their own cheat: a
  flag that lies, a flag that changes between rows, a claim of difference without a pick. Every constant limb
  kind is tampered once: headers, paddings, PRF counters (Encrypt and KeyGen), KeyGen's domain byte.
  KeyGen: a wrong `d` (`CG-RHO`), an `ek` whose `t` another `d` gives (`CP-KEY`, and `CP-Q1` with free
  quotients), a key outside CBD by a re-encoded nibble (`CP-CBD`), another warden's `d`.
  `kill_switches_cover_the_readme` checks the constraint tables against the code and the kill calls.

## Limitations

- One complaint per proof. Batching a warden's complaints would share KeyGen and the key identity (seven
  permutations, `CP-KEY`) and add per complaint a T_cpoly part linked to `s` by a bus and nine
  permutations. Not done.
- `ek` and the package are inputs the caller takes from the signed key set and the log. This crate
  refuses `i = 0`; the `wardens.rs` adapter also checks `1 ≤ i ≤ ν` against the election params.
