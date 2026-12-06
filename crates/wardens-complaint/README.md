# complaint: proven complaints about unopenable packages

Warden `i` cannot open a package when its ML-KEM-768 decapsulation of `ct_i` does not reproduce the
package's `h_i`. Verified mode then needs to exclude the package on one warden's word, which is only safe
if that word is a proof. This crate proves it: a zero-knowledge STARK that the FIPS 203 decapsulation by
warden `i`'s key does not reproduce `h_i`, revealing nothing else (no `m'`, no key, no shares), and the
native code around it. Design: `vocdoni-wardens/docs/specs/2026-12-05-proven-complaints-design.md`; the
relation is the one after the Fable audit (M4 option: no `J`, no `z`, no ceremony change), with KeyGen
proved from `d` (audit L1).

One complaint per proof. A complaint proves in 0.92 s on one thread (0.20 s on 32) and verifies in 26 ms at
P16, with a 1.25 MB proof and 101.47 conjectured bits ([Measurements](#measurements)).

The stack is `crates/circuit`'s: Plonky3 0.8.0 batch STARK with LogUp over Goldilocks, hiding FRI with
salted BLAKE3 Merkle trees, the stock `p3-keccak-air` behind `KeccakTable`, the FRI profiles (P16
default, P8 with `--features fri-p8`), the blind ring and `circuit::security`. The circuit change is
additive and leaves the ballot proof unchanged: `ProverConfig::hedged_with_batch_pow` and
`RingValues::hedged` (prover randomness hedged with a secret, [Zero knowledge](#zero-knowledge)).

## Relation

Public, rebuilt by the verifier from the trusted key set and the logged package: the warden's
encapsulation key `ek` (so `A = INTT(ExpandA(ρ))`, `t = INTT(t̂)` in coefficient form in `[0, q)`, and
`H(ek) = SHA3-256(ek)`), the ciphertext `ct = c1 || c2`, the warden index `i ≥ 1`, `ctx` and `h`.
Private: KeyGen's seed `d` and every intermediate value. With `q = 3329`, `n = 256`, `k = 3`, `η = 2`:

1. K-PKE.KeyGen from `d` (FIPS 203 Algorithm 13): `(ρ_d, σ) = G(d || 3)` with `ρ_d = ρ`,
   `s_j = CBD_2(PRF(σ, j))`, `e_j = CBD_2(PRF(σ, 3 + j))`, and `t = A·s + e` in `R_q`.
2. `m' = ByteEncode_1(Compress_1(Decompress_4(c2) − sᵀ·Decompress_10(c1)))`.
3. `(K', r') = G(m' || H(ek))` (SHA3-512, `K'` first); `r_j = CBD_2(PRF(r', j))`, `e1_j = CBD_2(PRF(r', 3 + j))`,
   `e2 = CBD_2(PRF(r', 6))` with `PRF(r', N) = SHAKE256(r' || N, 128)`; `u = Aᵀ·r + e1`,
   `v = tᵀ·r + e2 + Decompress_1(m')`; `c' = ByteEncode_10(Compress_10(u)) || ByteEncode_4(Compress_4(v))`.
4. `eqC = [c' = ct]` and `eqH = [SHAKE256(76 02 04 i || K' || ctx)[0..32] = h]`, each proved both ways,
   and `eqC·eqH = 0`.

Why this is "the warden cannot open": FIPS 203 Decaps (Algorithm 18, ml-kem 0.3.4 `decapsulate`) returns
`K'` when `c' = ct` and `J(z || ct)` otherwise. If `eqC = 1` the warden's key is `K'` and `eqH = 0` says its
stream misses `h`. If `eqC = 0` its key is `J(z || ct)`, which matches `h` only if the voter knows the
warden's secret `z` (probability 2^-256). An honest package has `c' = ct` (decryption failure 2^-164.8, as
`s`, `e` are KeyGen's from some `d`) and `h = stream(K')`, so `eqC = eqH = 1`: no valid complaint
exists, and the prover refuses (`ComplaintError::Opens`). A copied honest ciphertext in another package
(another ctx) has a valid complaint, which reveals only that the copier's `h` is wrong.

The prover takes `d = seed[0..32]` (ml-kem's `(d, z)` split) and refuses a seed whose KeyGen does not
re-encode `ek` byte for byte, so `s`, `e` are exactly ml-kem's.

```rust
complaint::prove_complaint(&seed, &ek, &ct, i, &ctx, &h) -> Result<Vec<u8>, ComplaintError>
complaint::verify_complaint(&ek, &ct, i, &ctx, &h, &proof) -> Result<(), ComplaintError>
```

`complaint::wardens` plugs these two into the wardens `ComplaintProver` and `ComplaintVerifier` traits,
refusing an index outside the committee (`1 ≤ i ≤ ν`); the wardens side passes `ek` from the verified key
set and rebuilds `ct`, ctx and `h` from the logged package.

## Design

Three tables, in ring order, all with the blind ring columns after their own:

| Table | Height | Width (ring included) | Rows |
|---|---|---|---|
| T_cpoly | 256 | 2478 | row `r` holds coefficient `m = 255 − r` of every polynomial |
| T_hash | 128 | 205 | rows 0..15: `G(d‖3)`, `PRF(σ, 0..5)`, `G(m'‖H(ek))`, `PRF(r', 0..6)`, the stream |
| T_keccak | 512 | 2637 | upstream `KeccakAir`, sixteen permutations, 24 rows each |

Every hash is one fresh single-block sponge (33, 64, 33 and 68 bytes), so no permutation chains another and
T_hash needs no bit columns: its limbs are 16-bit because T_keccak decomposes them and the `keccak` bus
forces equality. T_hash follows T_tmss and the tally PoC: one row per permutation, the 50 lane tuples
received from T_keccak under the tag `0x1000 + 64·p + 2ℓ + io`, and one rule per input limb and row kind.

T_cpoly follows T_poly (circuit STATEMENT.md §R-MLDSA): each ring identity `P ≡ 0 mod (X^256 + 1)` over
the integers is checked at the 256 roots `w_k = ψ^(2k+1)` of `X^256 + 1` in Goldilocks by Horner
accumulators `D` (first row 0, `D' = w_k·D + E`, last row `w_k·D + E + C(w_k) = 0`). The public polynomials
are AIR constants evaluated at the roots: `A_ij(w_k)`, `t_i(w_k)`, `u'_j(w_k)`, `v'(w_k)`. Four identities
(key ×3, decryption, `u` ×3, `v`) give 2048 accumulators.

Buses: `keccak` (width 5), `blind` (2) and the statement's `cpl` (2), `(tag, value)`:

| Tag | Value | Sender → receiver |
|---|---|---|
| `0x01` | `eqH` | T_hash stream row → T_cpoly row 0 |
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
| `CP-EQH` | receive `(0x01, eqH)` on `cpl` on row 0 |
| `CP-NOTBOTH` | row 0: `eqC·eqH = 0` |

T_hash (`hash.rs`):

| ID | Constraint |
|---|---|
| `CG-RECV` | receive the 50 lane tuples of the row's permutation on `keccak`, capacity input 0 |
| `CG-BLK` | constant limbs and paddings per row kind (KeyGen G limb 16 `= 0x0603`: `k = 3`, then `0x06`) |
| `CG-PRFN` | PRF rows: limb 16 `= N + 0x1F00`, `N` the row's counter |
| `CG-RHO` | KeyGen G row: output limbs 0..15 `= ρ` of `ek` |
| `CG-HEK` | G row: limbs 16..31 `= H(ek)` |
| `CG-CTX` | stream row: limb 1 `= 0x04 + 256·i`, limbs 18..33 `= ctx` |
| `CG-M` | G row receives `m'` limbs 0..15 |
| `CG-K` | G row sends output limbs 0..15 (`K'`); the stream row receives them as limbs 2..17 |
| `CG-SEED` | KeyGen G sends output limbs 16..31 (`σ`) with count 6, Decaps' G (`r'`) with count 7; each PRF row receives its seed as limbs 0..15 |
| `CG-PRF` | each PRF row sends output limbs 0..63 under its slot's tag |
| `CG-EQH` | `eqH` Boolean; stream row: `eqH·(X_j − h_j) = 0` |
| `CG-HPICK` | `pick_j` Boolean, picks only on the stream row, `pick_j·((X_j − h_j)·inv_j − 1) = 0`; stream row: `Σ pick_j = 1 − eqH` |
| `CG-EQHSEND` | stream row sends `(0x01, eqH)` on `cpl` |

T_keccak keeps `KEC-AIR` and `KEC-SEND` (circuit STATEMENT.md §KECCAK) and every table `BLIND-RING`.
Every constraint has degree ≤ 3.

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
- Flags. `eqC = 1` forces all 1024 differences to 0; `eqC = 0` forces exactly one picked difference with an
  inverse, i.e. nonzero. The same holds for `eqH` over the 16 limbs of `X[0..32]`. Both flags are forced
  to their true values, and `CP-NOTBOTH` states "not both".
- Binding to the key. For hash-derived `A`, a second small `(s', e')` with `t = A·s' + e'` needs a nonzero
  `(Δs, Δe) ∈ [−4, 4]^1536` with `A·Δs = Δe`: about 2^4869 candidates against 2^8985 images, so none exists
  except with negligible probability over `ρ` (audit, statistical, ExpandA as a random oracle). So `m'`
  is the decryption under the warden's real `s`, which is KeyGen's: the decryption failure bound of an
  honest key, 2^-164.8, holds for every warden (audit L1, closed).
- Hashes. Each T_hash row is bound to T_keccak's permutation `p` by unique tags and fixed capacity zero;
  its rate limbs are constants, AIR constants (`H(ek)`, `i`, ctx, `h`), bus values from a unique sender,
  or `d`, which is free and pinned by `ρ`.
- Statement binding. T_cpoly's public values are the BLAKE3 statement digest of `(ek, ct, i, ctx, h)`,
  absorbed before any challenge (as the ballot proof's package digest). `ct`'s compressed coefficients
  are preprocessed, in the commitment the verifier recomputes; `A`, `t`, `u'`, `v'`, `ρ`, `H(ek)`, `i`, ctx
  and `h` are AIR constants the verifier derives from the public inputs, covered by the digest. A proof for
  one statement does not verify for another (`wrong_h_is_a_valid_complaint`).
- Bits. 101.47 conjectured at P16 (binding: batch combination) and 100.33 at P8 (query phase), with one
  bit of batch PoW on both: without it P16 has 100.47, so the bit is margin; at P8 the batch term does not
  bind and the bit changes nothing. Proven list-decoding bits are 59.97 (P16) and 50.95 (P8). Soundness
  relies on the conjectured figure, as the ballot proof does (audit L5): a forged complaint would censor
  one ballot.

## Zero knowledge

The witness is the warden's election-long key, proven on attacker-chosen statements (audit H2), so each
proof must be zero knowledge on its own:

- Hiding PCS. `HidingFriPcs` randomizes every committed matrix (traces, LogUp aux and quotient chunks) by
  extending its domain to twice the trace height with fresh random rows, and adds
  `NUM_RANDOM_CODEWORDS = 2` random codewords to the FRI batch. A proof opens each committed polynomial
  at `ζ`, `g·ζ` (trace) and at the `NUM_QUERIES` FRI query points of the extended domain (22 at P16, 34 at
  P8), all outside the trace domain. Each randomized polynomial has at least `height` random
  coefficients, and every table is at least `2·(queries + 2·openings)` rows tall (76 at P8; 128, 256
  and 512 here), the budget circuit `config.rs` sets as `MIN_TABLE_HEIGHT` for the ballot proof, so the
  opened values are statistically independent of the witness. Quotient chunks are randomized as in
  eprint 2024/1037 §4.2.
  Merkle leaves carry 128-bit salts (`MerkleTreeHidingMmcs`), so unopened leaves reveal nothing either.
- LogUp terminals. batch-stark publishes each table's terminal unmasked; the blind ring (all three
  tables, circuit STATEMENT.md §BLIND) makes them uniform among vectors summing to zero, and a proof whose
  LogUp `β` is in `F_p` is redrawn and refused (`terminals_are_masked`).
- Public values. Only the statement digest; `m'`, `K'`, `r'`, `X` never appear
  (`copied_ciphertext_is_a_valid_complaint_revealing_nothing`).
- Randomness. Salts, random codewords and ring pairs come from seeds
  `BLAKE3("stark-hedge", os32 || mix || domain)` with fresh OS bytes per proof attempt and
  `mix = BLAKE3("complaint-hedge", seed || digest)`: a broken OS RNG alone cannot repeat salts across two
  statements, and public data alone never determines them.
- Shape and timing. Heights are fixed (256, 128, 512), all sixteen permutations and both flag branches
  are always computed, and the proving work does not depend on `d`, `eqC`, `eqH`, `m'` or `s`. The
  witness code that touches secrets does not branch on them: schoolbook products skip zero coefficients
  of the public operand only; reductions use `modq` (`rem_euclid` has a sign branch); inverses are one
  fixed exponentiation `x^(p−2)`; the first differing coefficient or limb comes from `first_set`, a
  `subtle` scan of every flag with no early exit; the range check folds without short-circuit. The
  refusal check runs the crate's own Decaps (both keys computed, `subtle` comparison and select,
  cross-checked against ml-kem), not ml-kem's, and its only branch is on the public outcome. Out of scope:
  Plonky3's field arithmetic and prover, which are not written to be constant time.
- Hygiene. Proving runs on the warden. Wiped: the crate's witness (`d`, `σ`, `m'`, `K'`, `r'`, PRF
  outputs), its trace values and the traces after proving, SHA3/SHAKE states (`zeroize` features), hash
  outputs and Decaps temporaries, and the hedge seeds. Not wiped: Plonky3's internal copies (LDEs,
  commitments' prover data, the rows upstream `generate_trace_rows` takes, see circuit `fill_keccak`).

## Wire format

`COMPLAINT_PROOF_VERSION (0x63 for P8, 0x64 for P16) || postcard(BatchProof)`, never a ballot (`0x04`,
`0x14`) or tally (`0x53`, `0x54`, `0x5D`, `0x5E`) version. The 4 MiB cap applies before decoding; any other version,
trailing or missing bytes, and bytes that are not the decoded proof's own encoding (postcard accepts
overlong varints; `wire_is_canonical`) are refused; `verify_complaint` catches panics and returns `Panic`. That catch
does not help under `panic = "abort"` (and on wasm32, where unwinding is off by default), so robustness
rests on the strict decoder and verifier: `mutated_proofs_never_panic` and `mixed_mutations_never_panic`
feed truncations, flips, overwrites, insertions, deletions and spliced ranges of a valid proof.
`prove_complaint` verifies its own proof before returning it (`prove_checked_refuses_a_bad_witness`).

## Measurements

`scripts/bench.sh` (each run in a `systemd-run` scope capped at 8 GB), `complaint-bench`, medians of
5 runs, `--features parallel` with rayon at 1 or 32 threads, on this 32-thread machine. Prove is
`prove_complaint` end to end (key derivation, refusal check, setup, traces, STARK, self-check); verify is
`verify_complaint` (statement, setup, STARK). A valid ciphertext with a wrong `h` and a garbage
ciphertext cost the same.

| Profile | Threads | Prove | Verify | Proof | Peak RSS | Conjectured bits |
|---|---|---|---|---|---|---|
| P16 | 1 | 0.900 s | 0.025 s | 1 249 182 B | 0.57 GB | 101.47 |
| P16 | 32 | 0.199 s | 0.023 s | 1 252 991 B | 0.60 GB | 101.47 |
| P8 | 1 | 0.573 s | 0.025 s | 1 812 751 B | 0.32 GB | 100.33 |
| P8 | 32 | 0.145 s | 0.024 s | 1 819 407 B | 0.34 GB | 100.33 |

Proving KeyGen (seven permutations, T_keccak from 256 to 512 rows, six more CBD slots) cost about
0.33 s of the 0.92 s at P16 on one thread, and 15 KB of proof.

## Tests

`cargo test --release -p complaint` (and `--features fri-p8`). Release only: debug builds check the
constraints in the prover, which panics first.

- ml-kem differentials (ml-kem 0.3.4 is a dev-dependency only, so library users do not get its
  `hazmat` API): compress and decompress against the rational FIPS roundings for every residue
  (ties of Decompress included); NTT round trip and FIPS zetas; KeyGen from `d` re-encodes ml-kem's `ek`,
  natively and from the circuit's KeyGen rows and CBD slots (`keygen_rows_match_ml_kem`);
  native encrypt, decrypt and `G` against ml-kem's deterministic encapsulation; native Decaps against
  ml-kem's on the audit L3 ciphertexts (valid, a bit flipped in `c1` and in `c2`, all zero, all `0xFF`,
  Decompress ties 512 and 8, valid for another key, random); in the circuit, the trace's `eqC` and the
  G row's `K'` against ml-kem's Decaps on the same ciphertexts; T_hash's rows against the sha3, shake and
  wardens crates. No ACVP or Wycheproof vectors: ml-kem 0.3.4's `tests/wycheproof.rs` reads them from
  `../thirdparty/wycheproof`, which the published crate does not ship, and none are on this machine.
- Protocol: a wrong `h` and a garbage ciphertext are valid complaints (and the real decapsulation misses
  `h`); an honest package is refused and its forced proof fails; a copied ciphertext is a valid complaint
  revealing nothing; every other public input refuses the proof; wire strictness, mutated proofs never
  panic, two proofs differ, terminals masked, 100 bits, degree ≤ 3, quotient chunks within the FRI rate.
- A negative test per group, each with a kill test showing the cheat verifies once that group is off;
  a bus group is killed with its counterpart across the bus (`CG-M` with `CP-MSEND`, `CG-PRF` with
  `CP-PRF`, `CG-EQHSEND` with `CP-EQH`). `CG-RECV` has negative tests only (a forged output, a nonzero
  capacity), as T_keccak's sends stay on. Each flag's three parts have their own cheat: a flag that
  lies, a flag that changes between rows, a claim of difference without a pick. Every constant limb
  kind is tampered once: headers, paddings, PRF counters (Encrypt and KeyGen), KeyGen's domain byte.
  KeyGen: a wrong `d` (`CG-RHO`), an `ek` whose `t` another `d` gives (`CP-KEY`, and `CP-Q1` with free
  quotients), a key outside CBD by a re-encoded nibble (`CP-CBD`), another warden's `d`.
  `kill_switches_cover_the_readme` checks the constraint tables against the code and the kill calls.

## Limitations

- One complaint per proof. Batching a warden's complaints would share KeyGen and the key identity (seven
  permutations, `CP-KEY`) and add per complaint a T_cpoly part linked to `s` by a bus and nine
  permutations. Not done.
- The wardens integration (Ready messages, freeze rule, gossip) is out of scope; `ek` and the package
  are inputs the caller must take from the signed key set and the log (audit M4). The caller binds `ek`
  to warden `i` through that key set and checks `1 ≤ i ≤ ν`; the crate only refuses `i = 0`.
