# Statement of the ballot sumcheck proof

The crate `ballot-sumcheck-proof` proves exactly the relation of
`crates/wardens-circuit/STATEMENT.md` §Statement with a different argument system: one
committed witness vector, five Libra-masked zero-checks and one plain sumcheck over it, the
linear claims bound through the univariate identity `U-LIN` (with p3's FRI) or the collapse
sumcheck `U-LIN-ML` (with Basefold, Ligero or WHIR), and a hash-based polynomial commitment
behind the `pcs::Pcs` trait (§PCS backends). Public inputs, public values and native witness
checks are identical to the STARK's (`crates/wardens-ballot/public.rs` and
`witness::check_witness`). The crate is a measurement benchmark; nothing in the protocol,
the hub, the wardens, the SDK or `PROOF_SUITE` reads this proof. §Security status says what
its figures do and do not establish.

## §Conventions

- Fields: `F = p3_goldilocks::Goldilocks` (base, `p = 2^64 − 2^32 + 1`) and
  `K = BinomialExtensionField<F, 2>` (challenges, `|K| ≈ 2^128`).
- A vector `v ∈ F^N` with `N = 2^n` has a multilinear extension `ṽ: K^n → K`. The crate binds
  the low-index bit first (`src/mle.rs`, `src/sumcheck.rs`), so `ṽ(X_0, …, X_{n−1})` reads
  `v[Σ_k 2^k·X_k]` at Boolean points.
- The Möbius polynomial of `v` is the univariate `P_v(Y) ∈ K[Y]` of degree `< N` with
  `P_v(Y) = ṽ(Y, Y^2, Y^4, …, Y^{2^{n−1}})` (`src/linear.rs::eval_e_w_k`,
  `src/mle.rs::mobius`). Everything the PCS commits and opens is a Möbius polynomial; p3's
  FRI operates on their coefficients.
- `eq(z, x) = Π_k (z_k x_k + (1 − z_k)(1 − x_k))` is the equality indicator, evaluated in
  closed form by `src/mle.rs::eq_closed_form`.
- `H = H_N ⊂ F*` is the multiplicative subgroup of order `N`; the `U-LIN` identity lives on
  it.
- `(ν, θ)` are the wardens' committee size and threshold, `L` the number of lanes,
  `n_fields` the number of fields in the ballot, `(B, k)` the lane packing
  (`wardens_ballot::params::StarkElectionParams::packing`).
- Every check has an ID (`ZC-F`, `ZC-P`, `ZC-S`, `ZC-G`, `ZC-T`, `SC-SUM`, `U-LIN`,
  `U-LIN-DEG`, `U-LIN-ML`, `PCS`) with a test-only kill switch (`src/groups.rs::on`).

## §Statement

The statement is the one of `crates/wardens-circuit/STATEMENT.md` §Statement: for one
ballot, with every warden's commitment `(t0_i, t1_i)` from the package, the eligibility
weight and the policy, the proof shows that the prover knows votes, Shamir coefficients
`a[l][k]` and `r_i ∈ R^18` for every warden such that the votes satisfy the ballot mode and
pack into the lanes at the weight; `a[l][0] = lane_l` and warden `i`'s share is
`s_{i,l} = Σ_k a[l][k]·i^k`; every coefficient of every `r_i` is in `[−127, 127]`; and
`t̂0_i = Â·r̂_i` with `t1_{i,l} = s_{i,l} + [X^l]⟨b, r_i⟩`. Public values are
`wardens_ballot::public::public_values` (same encoding as the STARK).

## §API

`prover::Prover<P>` for any `pcs::Pcs` backend `P`; `SumcheckProver = Prover<FriPcs>`.
`Prover::<P>::new(policy)` picks the backend's `B16` profile and
`with_profile(policy, profile)` any profile naming `P::BACKEND` (`ProveError::Pcs` with
`PcsError::Backend` otherwise); both validate the policy and build the lattice matrix and
the `Layout`. `prove(&pkg, &witness, weight)` runs the native witness checks of
`witness::check_witness`, then the protocol of §Checks, and returns the bytes of §Proof
format; `verify(&pkg, weight, &bytes)` decodes strictly and replays it. `ProveError`
covers the witness, layout, wire, PCS, policy, setup and entropy failures; `VerifyError`
the wire, layout, PCS and policy ones plus `IdentityFailed`, `CommitDecode` and
`ZeroCheck(id)`.

### Split verifier (WHIR only)

The WHIR backend exposes two extra methods on `Prover<WhirPcs>` so an outer aggregate
verifier can run the native half as its own circuit preprocessed columns:

- `verify_record(&pkg, weight, &bytes) -> Result<BallotRecord, VerifyError>` performs every
  non-algebraic check of `verify` in transcript order (decode, shapes, transcript rebuild,
  grinding, Merkle paths), computes the initial sumcheck claims and the WHIR query folds
  (`batched_coset`, `fold_leaf`), computes `ỹ(ρ)` from the package, and fills a
  `record::BallotRecord` with every verifier-side value in the exact order the record
  layout names. The returned record has header slot `0`; the aggregator writes it with
  `BallotRecord::set_slot(b)`. `verify_record` does not run any algebraic identity.
- `verify_algebra(&rec) -> Result<(), VerifyError>` runs the remaining algebra in
  transcript order, each behind the same `groups::on(ID)` switch as `verify`: every
  zero-check's sumcheck consistency (sum01 per round, `interpolate(r) == final_value`) and
  its final equation (`eq(τ,σ)·act(σ)·Σγ^m·C_m + λ·g(σ) == final_value`), ZC-T's
  `T̃(σ_T) == final_evals[3]` check, SC-SUM's `final_check`, the claim batching into `C`,
  the collapse sumcheck's per-round consistency and final identity
  (`claim == a_w·p_w + a_h·p_h + a_r·p_r`), and the WHIR algebra replay (the β-batched
  claim, `h[0]+h[1] == claim` per round, `eval_coeffs(final, y_q) == v_q` and
  `constraints.apply(final) == claim`). `verify_algebra` never hashes and never touches
  the proof bytes.

`verify` stays the acceptance reference: `verify_record(...)?; verify_algebra(&rec)` is
acceptance-equivalent for every honest or tampered proof (transcript-consistent tampers
match `verify`'s error variant; a proof that derails the transcript refuses in
`verify_record` with a hashing, shape or grinding variant).

The checks table splits as: native (`verify_record`) covers decode, shape, transcript
rebuild, grinding, Merkle paths, initial sumcheck claims, the WHIR query folds and `ỹ(ρ)`;
algebra (`verify_algebra`) covers everything else (the five zero-checks' identities,
SC-SUM, U-LIN-ML and the three WHIR algebraic checks `PCS-WHIR-SUM`/`PCS-WHIR-FINAL`).

## §Witness vector

One `w ∈ F^N` laid out in aligned blocks (`src/statement/layout.rs::Layout::new`). Every block
starts at a multiple of its own power-of-two size, so its MLE is `w̃` with the block's
prefix bits fixed. `act_X` is the public `0/1` indicator of the live rows of block `X`.
Every block opened at a point (all but `R` and `G`) has at least two pads past its live
entries (`layout::PADS`): an opened value is one `K` element, two base-field equations, so a
single base pad would leave one equation on the live entries, enough to pick the ballot out
of a small candidate space. Every pad is sampled uniformly at prove time
(`src/prover.rs::fill_random_pads`, `fill_padw`), so a block revealed at a point meets two
uniform coefficients that span `K` over `F` and every candidate for the live entries is
consistent with the reveal (§Zero knowledge).

| Block | Live rows | Length | Comment |
|---|---|---|---|
| `R`    | `18ν·256` | `18ν·256` | unpadded prefix of `w` at offset 0; signed-lifted openings `r_i[t]`; never opened as one block |
| `A`    | `L(θ−1)` | next pow2 ≥ live+1 | Shamir coefficients `a_{l,k}` for `k ≥ 1` |
| `V, VLO_c, VHI_c, P2, P3` | `n_fields` each | next pow2 ≥ `n_fields+1` | ballot columns; absent groups skipped |
| `DIF`, `INV` | `n_fields(n_fields−1)/2` each | next pow2 | present iff `unique_values` |
| `S`    | `1 + 2·cost_bits` | next pow2 ≥ live+1 | cost and bit decompositions |
| `MU`   | 256 | 512, on a 1024 boundary | lookup multiplicities; the next 512 slots stay random so the HT block of `h` (the 512 groups at `mu.offset/2`) has its pad |
| `G`    | `Σ_ZC (s·4+1)` K-pairs | next pow2 | Libra mask coefficients |
| `PADW` | 0 | `max(256, next pow2 ≥ reveals+2)` | aligned random pad, final slot; `reveals = Profile::w_reveals()` |

Between adjacent blocks, the alignment gap is filled with uniform entropy
(`src/prover.rs::fill_random_pads`) so the witness MLE stays uniformly masked on any
reveal that falls inside a gap (§Follow-ups notes the status of that masking).

`h` is committed in a second round, after the LogUp challenge `α`, as one base column of
length `N` indexed by pairs of `w` rows: group `g` holds the `K` value `h(g)` as base parts
at `g` and `N/2 + g`. On the live `R` groups (`g < 18ν·128`) `h(g) = 1/((α − w_{2g})(α −
w_{2g+1}))`, the two LogUp terms of a pair sharing one inverse; on `HT` (the first 256
groups of the 512-group block at `mu.offset/2`) it holds `mu_v/(α − T_v)`; every other
group is a random pad (`src/prover.rs::build_h_column`).

`R ∈ K^N` is a uniform mask with two base columns `R = R_0 + u·R_1`, committed with `w`
in round 1 (§Zero knowledge).

## §Checks

Each `ZC-X` is a sumcheck of `Σ_x act_X(x)·C_X(x) = 0` over the Boolean hypercube,
Libra-masked with a random polynomial of the same shape (`src/zerocheck.rs::prove`).
Degree is the total degree in the K-variables of the constraint evaluation. `d` indices
in the table refer to the block-shape cases of `src/statement/layout.rs::value_bits` (`d = 0`, `d
= 1`, `vhi` absent).

| ID | Constraint | Degree |
|---|---|---|
| `ZC-F` | `act_F·[p2 − v², p3 − p2·v, vlo_c(vlo_c−1), vhi_c(vhi_c−1), v − min − Σ 2^c vlo_c, max − v − Σ 2^c vhi_c]` with variants for `d = 0`, `d = 1`, vhi-absent | 4 |
| `ZC-P` | `act_P·(dif·inv − 1)`, only when `unique_values` | 4 |
| `ZC-S` | `act_S·s(s − 1)` on the bit rows of `S` | 4 |
| `ZC-G` | `act_G·((h_lo + u·h_hi)·(α − w_even)·(α − w_odd) − 1)` over the `log N − 1` group variables, `act_G` the prefix of the live `R` groups | 5 |
| `ZC-T` | `act_T·((ht_lo + u·ht_hi)·(α − T) − mu)` on the HT block of `h` | 4 |
| `SC-SUM` | `Σ_g act_G·(h_lo + u·h_hi)·(2α − w_even − w_odd) = S`, a plain sum (weight 1, no `eq`), with `S = Σ_v ht_v` claimed on the wire and bound to `h` by a prefix claim | 4 |

The degree column is the round-polynomial degree the sumcheck runs at (`BALLOT_ZC_DEGREE`
for every check but `ZC-G`, which runs at `ZC_G_DEGREE = 5`: the degree-3 pair constraint
times `eq` and `act`). Each check's Libra mask is drawn at that same degree, so no round
coefficient comes from the witness alone (§Zero knowledge).

`act_` tables and closures live in `src/statement/ballot.rs`; mask coefficients come from block `G`
and are committed alongside `w` in round 1, so the mask sums `G_S` are opened by the
transcript, not by the PCS. ZC-G, ZC-T and SC-SUM read `h` through its two halves
(`h_lo(g) = h[g]`, `h_hi(g) = h[N/2 + g]`) and `w` through the even and odd rows of each
pair, so their final evaluations are `Point` claims at `(σ, 0)`, `(σ, 1)`, `(0, σ)` and
`(1, σ)`. SC-SUM is the lookup identity `Σ_x 1/(α − w_x) = Σ_v mu_v/(α − T_v)` of the
LogUp range check: the pair sum on the left is a degree-2 sumcheck ending in the four
column claims, its value `S` is sent before the sumcheck and must equal `Σ_v ht_v`, a
linear claim on both halves of `h` (`HClaim::MultiPrefix`).

`U-LIN` batches every linear claim read from the opened base columns at one point
`ζ ∈ K`, with per-claim random weights `γ_m`:

    p(Y) = a_w(Y)·P_w(Y) + a_h(Y)·P_h(Y) + a_R(Y)·P_R(Y),
    Σ_{Y ∈ H} p(Y) = C = Σ_m γ_m·c_m + δ_R,
    p = q·Z_H + Y·g + C/N        with  Z_H = Y^N − 1.

Weights `a_y(ζ)` are evaluated by the closed form of `src/mle.rs::eval_e_w_closed_form`:

    E_W(ζ) = (1/N)·[(1 − ζ^N)·Σ_x W(x) + ζ^N·Π_k(2 + ζ^{−2^k})·W̃(z*)],
    z*_k = (1 + ζ^{−2^k})/(2 + ζ^{−2^k}).

The base case at `n = 1` is checked by `e_w_closed_form_matches_brute_force`
(`E_{e_1}(Y) = (1 + Y)/2`, `E_{e_0}(Y) = 1/2`). The verifier accepts when
`a_w(ζ)·P_w(ζ) + a_h(ζ)·P_h(ζ) + a_R(ζ)·P_R(ζ) = q(ζ)·(ζ^N − 1) + ζ·g(ζ) + C/N`
(`src/linear.rs::ulin_identity`). Prover `(q, g)` from the Aurora decomposition
(`src/linear.rs::qg_decomposition`) are committed in round 3.

`U-LIN-DEG` is the degree gate the identity needs: `Σ_{Y∈H} Y·g(Y) = N·g_{N−1}`, so the
identity implies `Σ_H p = C` only when `deg g ≤ N − 2`, and the PCS alone bounds a
committed column at `deg ≤ N` (p3's FRI tests the quotient `(f − f(ζ))/(Y − ζ)`, not
the column). The prover therefore also commits `s = (Y²·g) mod Z_H = Y²·g − c·Z_H` with
`c = g_{N−2}` as two more base columns in round 3, puts `c` on the transcript before
`ζ`, and the verifier checks `s(ζ) = ζ²·g(ζ) − c·(ζ^N − 1)`
(`src/linear.rs::g_degree_identity`). With `deg s ≤ N` this forces `deg g ≤ N − 2`.
Without the gate a prover shifts any claim mismatch into `g_{N−1}` (`g' = g +
δ·Y^{N−1}`, `q' = q − δ`, `C' = C − N·δ`) and the identity still holds.

`U-LIN-ML` is the multilinear form of the same batch, used with every backend that opens
multilinear points (Basefold, Ligero, WHIR; §PCS backends). Instead of the univariate
decomposition, the prover runs one degree-2 sumcheck over the four base columns with
their batched weights,

    Σ_{x ∈ {0,1}^n} [W_w(x)·w(x) + W_h(x)·h(x) + W_R(x)·(R_0 + u·R_1)(x)] = C,

`log N` rounds of three values each, ending at the random point `r`; the verifier checks
`h_i(0) + h_i(1)` against the running claim, folds it to `h_i(r_i)`, and at the end checks
the claim against `W̃_w(r)·w̃(r) + W̃_h(r)·h̃(r) + W̃_R(r)·R̃(r)` with the weights' MLEs in
closed form (`M̃(ρ, r)` by `linmap::m_tilde_at_closed_form`, each claim by its
`evaluate_at`, `W̃_R(r) = γ_R·eq(ζ_1, r)`). `m_tilde_at_closed_form` factors the warden
sum out of both halves: each call reads the lattice matrix `Â` once, and the `t1`
block is the inverse negacyclic NTT of the pointwise product `b̂_j · V(·, u_lo)` instead of
a direct convolution per warden. Every column is then opened at `r` by the PCS,
with the opened values absorbed before the PCS's batching challenge, so the per-column
evaluations are fixed before they are combined. No `(q, g, s)` columns, no third commitment
round and no degree gate: the sumcheck binds the claims to the committed columns directly.
The uniform `R` in the batch masks the round polynomials (two fresh evaluations of `R̃` per
round, the same rank argument as the PCS reveals) and the pads mask the opened values.

Claim kinds (`src/statement/claims.rs`) and their U-LIN sub-labels:

- `U-LIN/BAL-COST`, `U-LIN/BAL-MIN`, `U-LIN/BAL-MAX`: the three ballot linear claims over
  the `S` block (public cost, min and max bounds on `v` and the sum).
- `U-LIN/DIF`: each pair `(j, k)` of `DIF` evaluated against the two `V` rows.
- `U-LIN/HT-SUM`: `Σ_v ht_v = S` on both halves of `h`, the right-hand side of SC-SUM.
- `U-LIN/MAP`: the Map(ρ) relation linking `A` to the per-warden openings.
- Mask sums per sumcheck and the ZC-G / ZC-T / SC-SUM final evals carry their own claim
  rows.

`PCS` is one backend behind the `src/pcs::Pcs` trait (§PCS backends). Round 1 commits
`(w, R_0, R_1)`; round 2 commits `h` after `α`. With the univariate FRI backend a round 3
commits `(q_0, q_1, g_0, g_1, s_0, s_1)` after the `γ_m` and the PCS opens all ten base
columns at `ζ` in one batched opening; with a multilinear backend there is no round 3 and
the four base columns are opened at the collapse point `r` (`U-LIN-ML`).

## §PCS backends

`src/pcs/mod.rs::Pcs` is the interface every backend implements: `commit` takes one
round of hypercube vectors `v ∈ F^N`, `open` and `verify` handle every round at once and
open each column at one `Point`: `Mobius(ζ)`, the Möbius polynomial value
`P_v(ζ) = ṽ(ζ, ζ², …, ζ^{2^{n−1}})` (§Conventions), or `Multilinear(r)`, the value `ṽ(r)`.
The univariate FRI backend serves the first form only (`Pcs::MULTILINEAR = false`) and the
prover binds the claims through `U-LIN`; Basefold, Ligero and WHIR serve both (the Möbius
value is the multilinear value at `(ζ^{2^j})_j`) and the prover binds through `U-LIN-ML`.
The prover, the verifier, the transcript and the wire format never name a backend:
`prover::Prover<P>` is generic, `SumcheckProver = Prover<FriPcs>` the default. A profile names its backend (`Profile::backend`) and
`Prover::<P>::with_profile` refuses a profile of another backend. Every backend hashes
with the same `MerkleTreeHidingMmcs` (two Goldilocks salts per leaf), draws its challenges
from the caller's `Challenger` only after `ζ` was sampled, and bounds every committed
column at `deg ≤ N` or better, which is what `U-LIN-DEG` needs.

- `FRI` (`src/pcs/fri.rs`, p3's `TwoAdicFriPcs`): each column is committed as the
  natural-domain evaluations of `P_v`; the opening is p3's quotient-batched FRI at `ζ`.
  Not `HidingFriPcs`: its randomised openings do not satisfy the U-LIN identity, so hiding
  comes from the `R` columns in the batch and the salted leaves (§Zero knowledge).
- `Basefold` (`src/pcs/basefold.rs`): each column is committed as the Reed–Solomon
  codeword of its coefficient form on the coset `7·H_{N·2^{log_blowup}}`, in leaves that
  hold one `2^{k_0}`-coset of the domain (`src/pcs/merkle.rs`). The opening batches every
  column with powers of `β` (drawn after the claimed values), runs the sumcheck of
  `Σ_b f(b)·eq(z, b)` for `n − log_final_poly_len` rounds with `z = (ζ^{2^j})_j`, folds the
  codeword by each round's challenge (fixing `X_0 = r` in the coefficient form is the FRI
  fold), commits the folded codeword after `k_0` and then every `k` rounds, sends the final
  `2^{log_final_poly_len}` coefficients, and checks the last claim against
  `eq(z_head, r)·f̃_final(z_tail)`. Each query folds the opened input coset and follows the
  value through every committed layer to the final polynomial; the leaves of all queries
  are opened with one pruned multi-proof per layer, as p3's FRI does. Query PoW as FRI.
- `Ligero` (`src/pcs/ligero.rs`): the coefficient vector of a column is cut into
  `m = ⌈N/ℓ⌉` rows of `ℓ = 2^{log ℓ}` coefficients (`ligero::shape` picks the power of two
  minimising the proof-size estimate), each padded with `t` uniformly random coefficients
  (`t = num_queries`); each row's polynomial of degree `< ℓ + t` is evaluated on
  `7·H_{ℓ·2^{log_blowup}}` (rate `(ℓ + t)/(ℓ·2^{log_blowup})`) and a Merkle leaf is one
  position of every row of the round. `P_v(ζ) = Σ_r ζ^{rℓ}·Σ_j c_{r,j}·ζ^j` and
  `ṽ(r) = Σ_i c_i·Π_{j ∈ i} r_j` are tensor functionals (powers of `ζ`, or the monomials of
  `r`'s high and low bits), so the opening sends `u_eval = Σ_v β^v Σ_r a_r·C_v[r]` and the
  proximity vector
  `u_prox = Σ_{v,r} r_{v,r}·C_v[r]` (uniform `r_{v,r}` from the transcript), both of length
  `ℓ + t`, then opens `t` positions of every round. The verifier checks
  `⟨u_eval[..ℓ], b⟩ = Σ β^v y_v` and, at each opened position, that both
  combinations of the opened symbols equal the codewords of `u_eval` and `u_prox` there.
  The `t` pad coefficients make any `t` opened positions of a row independent of its data,
  and the uniform `R` rows in both combinations make `u_eval` and `u_prox` uniform, so the
  opening reveals nothing of `w` (`Profile::w_reveals = 0`).
- `WHIR` (`src/pcs/whir.rs`): Basefold's commitment and sumcheck-with-folds with the
  three WHIR changes. The domain only halves per round (`L_{i+1} = L_i²`, `whir::rounds`),
  so a fold of `k` variables improves the rate by `2^{k−1}` and round `i` draws
  the queries its profile schedules (`Profile::num_queries` for round 0, `query_schedule`
  after); after `β` and after every committed fold the verifier samples `OOD_SAMPLES = 2`
  out-of-domain points `z_ood` and the prover answers `ĝ(z_ood)` at each; and a query's
  folded value `ĝ_{i+1}(y)` with `y = x^{2^{k_i}}` is the multilinear value at `(y, y², …)`,
  so it is not re-opened in the next layer but joins the out-of-domain claims as an
  `eq`-constraint of the next sumcheck, weighted by powers of a fresh `γ` drawn after the
  folded values. The weight is a list of `(coef, point)` pairs for the verifier (folded by
  each round's challenges) and the sum of their `eq` tables for the prover; after the last
  round the prover sends the final coefficients, the last layer's queries are checked
  against them and the claim against `Σ_c coef_c·f̃_final(point_c)`. Every challenge whose
  round the §Profiles accounting charges sits behind its own grind: `batch_pow_bits` before
  `β`, `γ_0` and each `γ_i`, `fold_pow_bits[i]` before each folding challenge of round `i`,
  `query_pow_bits` before each round's query positions; a zero-bit grind leaves the
  transcript untouched. Round `0` folds `k_0 = log_first_fold` variables, later rounds
  `max_log_arity`.

## §Transcript

`src/transcript.rs::Transcript` wraps p3's `SerializingChallenger64` with labelled
`absorb` and `challenge` helpers. The prover and verifier walk the same order:

1. domain string `"vocdoni-wardens sumcheck v1"`, the profile's version byte and the
   statement part of the public values (`public_values(policy, pkg, weight)`): the 16 words
   of `paramsDigest` and `pkgDigest`, with a length word, then the weight. `t0` and `t1` are
   not absorbed: `pkgDigest` covers the package that carries them, and the verifier reads
   them from that package, so the challenges bind them through the digest, and a verifier
   that replays the transcript never hashes them;
2. `commit_w`, the Libra mask sums `G_S`, the linear-map point `ρ`;
3. for each ZC in order `F, P (if unique), S`: `τ`, `γ`, `λ`, its round polynomials
   (one `d+1`-tuple per round, each absorbed before drawing the round challenge) and
   claimed evaluations; then the LogUp challenge `α`;
4. `commit_h`, then ZC-G and ZC-T in the same shape, then SC-SUM: its label, the claimed
   sum `S`, `γ`, `λ`, its round polynomials and claimed evaluations;
5. `ζ_1`, `δ_R`, `γ_M`, `γ_R` and the per-claim `γ_m` (`w` claims, then `h` claims);
6. with FRI: `commit_qg`, the degree witness `c = g_{N−2}`, `ζ`; with a multilinear
   backend: the label `collapse`, then per round the three values of `h_i` and `r_i`;
7. the backend's `open` (it absorbs its own messages, draws its batching challenge,
   grinds and draws query indices; §PCS backends).

## §Proof format

`version || postcard(Proof)`. `Proof` (`src/wire.rs`) carries, as flat vectors:

- `commit_w`, `commit_h`, `commit_qg` (three Merkle roots);
- `mask_sums` (six `WireK`, or five when `!unique_values`);
- `zero_checks`: per sumcheck, its round polynomials (`s·(d+1)` K-coefficients) and
  claimed evals, in order `F, (P), S, G, T, SUM`;
- `delta_r` and `lookup_sum = S`;
- `opened_round1 = [w, R_0, R_1]` and `opened_round2 = [h]` at the point (`ζ` as Möbius
  values, or `r`);
- `binding`: `Univariate { commit_qg, opened_qg = [q_0, q_1, g_0, g_1, s_0, s_1](ζ),
  g_top = c }` for FRI, or `Multilinear { rounds_flat }` with the `3·log N` values of the
  collapse sumcheck; the decoder refuses the other kind for the backend;
- `pcs_opening`: the backend's typed opening (`Pcs::Proof`), decoded under the same
  budget and re-encode check as the rest. WHIR's (`pcs::whir::WhirProof`) carries the
  grinding witnesses before `β` and `γ_0`, the two initial out-of-domain answers, and per
  round the fold witnesses (one per folding challenge), the round polynomials, the next
  root with its two out-of-domain answers and its `γ` witness (absent in the last round),
  the query witness and the opened leaves; the verifier refuses any other shape;

Decoding (`src/wire.rs::decode_proof`, `src/bounded.rs`): refuse anything above
`MAX_PROOF_BYTES`; check the version byte against the configured profile; postcard-decode
under the memory-budget flavour of `DECODE_MEMORY_PER_BYTE = 3` bytes per body byte,
charged per sequence before its first element; strict re-encode equality (`NonCanonical`
otherwise); every vector length checked against `expected_lengths(layout, mode)` before
use. `tests/wire.rs` keeps a 10,000-random-input `catch_unwind` fuzz, a 4 MiB oversize
test, a padded-varint `NonCanonical`, and a widest-policy roundtrip. The outer proof has
no nested vectors; the backends' `LayerOpening.rows` (one row per query) is the only
`Vec<Vec<_>>`, decoded under the same budget. `src/bounded.rs` is a crate-local copy of `wardens_circuit::bounded`, so the
library stays independent of `wardens-circuit`.

## §Profiles

Two FRI profiles (`src/config.rs`). `B16` (version byte `0x49`) is the STARK's earlier
profile `P16x4` (the `0xB5` ballots): log blowup 4, 46 queries, 16-bit query PoW, final poly
len 16, arity 4; running both proofs at that FRI isolates the sumcheck change. The deployed
STARK profile `P64x4q29` (log blowup 6, 29 queries, query, batch and commit grinding) is the
row BENCHMARK.md measures. `B4` (version byte `0x4A`)
is the low-blowup profile: log blowup 2, 93 queries, 16-bit query PoW, final poly len 16,
arity 4. The profile's version byte is the first byte of the proof; its high nibble names
the backend (`0x4` FRI, `0x5` Basefold, `0x6` Ligero, `0x7` WHIR) and its low nibble the
profile (`9` B16, `A` B4; for WHIR `B` B16, `C` B4, `D` W6, `E` W5; the high bit marks the
current wire revision), a range outside every byte the ballot STARK or the complaint proof
uses or reserves (SPEC.md "Version constants"); the verifier refuses any other
(`neg_wire::other_profile_version_byte_is_refused`).

Every other backend has the same two profiles with the same rate, query count and query PoW
(`config::ALL_PROFILES`), so the benchmark compares the schemes at one proximity dial;
they open four base columns at the collapse point instead of ten at `ζ`:
`BASEFOLD_B16`/`B4` (`0x59`/`0x5A`, `k_0 = k = 2` as FRI's arity 4), `LIGERO_B16`/`B4`
(`0x69`/`0x6A`, `num_queries` opened columns), `WHIR_B16`/`B4` (`0x7B`/`0x7C`, `k_0 = 2`,
`k = 4`, `num_queries` in round 0 and `query_schedule = ⌈t_0·log_blowup / log2(1/ρ_i)⌉`
after, no fold or batch grinding).

WHIR has two more profiles, parameterised for 100 proven bits rather than for the shared
dial (`config::WHIR_W6`, `WHIR_W5`; chosen by `security::whir_profile_search` as the
smallest proofs whose every grind stays at or under 20 bits):

| profile | byte | log blowup | `k_0`, `k` | final poly | queries per round | query PoW | fold PoW per round | batch PoW |
|---|---|---|---|---|---|---|---|---|
| W6 | `0x7D` | 6 | 4, 4 | 32 | 29, 19, 14 | 20 | 14, 16, 18 | 16 |
| W5 | `0x7E` | 5 | 3, 4 | 32 | 36, 25, 17, 13 | 20 | 12, 13, 15, 17 | 14 |

Both draw `OOD_SAMPLES = 2` out-of-domain points per committed layer, as every WHIR
profile does.

Security bits per profile at the crate's two operating sizes
(`src/security.rs::bits_table_at_both_profiles_and_sizes`). `max_combo = 1` (one opening
point `ζ`) and
`num_batched_functions = 10` for the ten base columns:

| profile | N | conjectured | UDR (proven) | Johnson (proven, best `m`) |
|---|---|---|---|---|
| B16 | 2^15 | 197.24 | 57.98 | 96.58 (m = 3) |
| B16 | 2^17 | 197.24 | 57.98 | 94.58 (m = 3) |
| B4  | 2^15 | 198.44 | 79.06 | 97.90 (m = 6) |
| B4  | 2^17 | 198.44 | 79.06 | 96.21 (m = 5) |

The conjectured regime clears 100 bits at both profiles and both sizes. UDR and Johnson
proven bits sit below 100 because the LDR commit-phase line count grows with `N`; the
STARK's earlier `P16x4` reaches 100.18 proven Johnson bits at the STARK's smaller trace
shape (log height ≈ 10), which `security::b16_reaches_100_johnson_bits_at_the_stark_shape`
pins. Field-arithmetic terms (sumcheck round polynomials and U-LIN batching) are bounded
by `terms / |K|` with `|K| ≈ 2^128` and well under 1,500 total functionals, i.e. under
`2^−110` per term.

Basefold and Ligero are accounted with FRI's query-phase term only
(`security::bits_table_every_backend`): each query of a Reed–Solomon proximity test at
rate `ρ` passes a cheating prover with probability at most `α = (1 + 1/(2m))·√ρ` in the
Johnson regime (`m` as `best_ldr_m` picks for the FRI profile of the same rate) and `ρ`
under the random-words conjecture, so `t` queries with 16 PoW bits give `16 − t·log2(α)`
bits. Ligero is accounted at its real rate `(ℓ + t)/(ℓ·2^{log_blowup})`, the `t` pad
coefficients included (`ligero::shape` picks `ℓ = 1024` at `N = 2^15` and `2048` at
`N = 2^17` for `B16`, `2048` and `4096` for `B4`). Their folding and batching terms are not
modelled, and the mutual-correlated-agreement theorems below do not cover Basefold's
interleaved fold or Ligero's row test beyond unique decoding, so these two columns are
recorded figures, not proven ones.

| backend-profile | N | conjectured | Johnson (query phase) | queries |
|---|---|---|---|---|
| basefold-b16 | 2^15, 2^17 | 200.00 | 97.77 | 46 |
| basefold-b4 | 2^15 / 2^17 | 202.00 | 98.26 / 96.21 | 93 |
| ligero-b16 | 2^15 / 2^17 | 197.08 / 198.53 | 96.31 / 97.03 | 46 |
| ligero-b4 | 2^15 / 2^17 | 196.04 / 198.99 | 95.28 / 94.71 | 93 |

WHIR is accounted round by round (`security::whir_terms`), every term over `K` with
`⌊log2 |K|⌋ = 127` and each boosted by the grind before its challenge: the `β` batching of
the four opened columns (DKT26 line-MCA proximity gap for a degree-3 curve, and the claim
combination `(c − 1)·L⁺/|K|`), the `γ_0` combination, and per round `i` the weaker of the
arity-2 proximity gap and the fold-sumcheck term `L⁺/|K|` for its folding challenges
(`fold_pow_bits[i]`), the two out-of-domain samples `L⁺²·(2^{n_i}/|K|)²` (STIR Lemma 4.5),
the `t_i` queries `t_i·log2(1/(1 − δ_i))` (`query_pow_bits`) and the `γ_i` combination of
the `OOD_SAMPLES + t_i` claims (`batch_pow_bits`). Two readings of the proximity theorems
give two proven figures, each the minimum over every term: the fixed-margin Johnson reading
(`p3-security`'s `JohnsonBound`: `δ = 1 − √ρ − η`, `η = √ρ/20`, the classical list size
`1/(2η√ρ)` and the DKT26 count at `m = 10`) and the explicit-`m` reading (BCHKS25
`α = (1 + 1/(2m))·√ρ` and list size `(m + ½)/√ρ`, the DKT26 count at that `m`, the best
`m ∈ [3, 1000]`). Mutual correlated agreement for Reed–Solomon codes is proven up to the
Johnson bound (Haböck, ePrint 2025/2110; Bordage, Chiesa, Guan, Manzur, CCC 2026), so both
readings are theorems, not conjectures. A profile is proven at 100 bits when both clear 100
at `N ∈ {2^15, 2^17}` (`security::whir_terms_clear_the_target_at_the_hundred_bit_profiles`);
`security::hundred_bit_profiles_need_every_grind` shows each grinding site of W6 and W5 is
load-bearing. The equal-dial WHIR profiles grind only before their queries, so their later
rounds' proximity-gap term binds under 100:

| backend-profile | N | conjectured | fixed margin (binding term) | explicit `m` (binding term) | queries |
|---|---|---|---|---|---|
| whir-b16 | 2^15 | 200.00 | 88.36 (fold 3) | 93.12, m = 3 (fold 3) | 46 + 37 + 23 + 17 |
| whir-b16 | 2^17 | 200.00 | 86.40 (fold 3) | 91.15, m = 3 (fold 3) | 46 + 37 + 23 + 17 |
| whir-b4 | 2^15 | 202.00 | 92.36 (fold 3) | 95.16, m = 5 (fold 3) | 93 + 62 + 31 + 21 |
| whir-b4 | 2^17 | 202.00 | 90.40 (fold 3) | 93.20, m = 4 (queries 0) | 93 + 62 + 31 + 21 |
| whir-w6 | 2^15 | 188.00 | 102.40 (fold 2) | 102.83, m = 9 (fold 2) | 29 + 19 + 14 |
| whir-w6 | 2^17 | 188.00 | 100.41 (fold 2) | 102.38, m = 6 (queries 2) | 29 + 19 + 14 |
| whir-w5 | 2^15 | 190.00 | 102.40 (fold 2) | 103.32, m = 8 (fold 2) | 36 + 25 + 17 |
| whir-w5 | 2^17 | 189.00 | 100.39 (fold 3) | 102.66, m = 5 (queries 2) | 36 + 25 + 17 + 13 |

## §Zero knowledge

Three independent masking sources cover three disjoint reveal sets.

- Libra masks (`src/zerocheck.rs`) guard the five zero-check transcripts: one random
  polynomial per ZC committed with `w` in block `G`, so the opened round polynomials
  carry no witness information.
- The uniform `R = R_0 + u·R_1` in the first commitment round masks everything the PCS
  reveals, at `ζ` or at the collapse point `r`. Every reveal of `R` is an evaluation of
  `R̃` (`δ_R`, the collapse and backend sumcheck round coefficients, the opened value and
  each queried codeword position as `R̃(x, x², …)`). The sumcheck identities tie
  consecutive rounds, `δ_R` and the opened value (`2·log N + 1` relations the verifier
  knows, which hold for the `w` and `h` parts identically), so the free observations
  number `count − (2·log N + 1)`; `statement::tests::zk_mask_rank_is_full` builds the `eq`
  vectors at `N = 2^10` with 8 queries of 4 positions and checks their rank over `K` is
  exactly that.
- Aligned pads (`PADW`, `h`'s random block, `MU`'s 256 free rows, the two pads of every
  ballot column block) guarantee every `w̃` or `h̃` value revealed at a block point meets
  uniform coefficients that span `K` over `F`: with pads `p_1, p_2` at positions `x_1, x_2`
  the reveal is `Σ_live eq(σ,x)·w_x + eq(σ,x_1)·p_1 + eq(σ,x_2)·p_2`, two base equations in
  two uniform base unknowns, solvable for every choice of the live entries whenever the
  `2×2` matrix of `(eq(σ,x_1), eq(σ,x_2))` over `F` is invertible (asserted by `Layout`,
  `statement::tests::zk_every_opened_block_has_two_pads`; the invertibility and the
  every-candidate consistency on a real proof by
  `statement::tests::zk_block_reveals_are_consistent_with_every_candidate`).

Honest-verifier zero-knowledge is the claim: on an honest witness, the proof's reveal is
statistically close to a simulation from the public values alone. The simulator works
reveal class by reveal class, in transcript order, drawing the verifier's challenges as the
honest transcript would:

1. Zero-check transcripts. Each round polynomial of a zero-check is the honest one plus
   the Libra mask's round polynomial; the mask coefficients are uniform in `K` and the
   mask has the round's degree (`every_mask_degree_covers_its_round_degree`), so the
   simulator draws uniform round polynomials consistent with the running claim and sets
   the mask sum `G_S` to make the first claim hold. The final evaluations are block-point
   reveals, handled in 3.
2. PCS reveals. Every value the opening exposes is an `R̃`-functional plus a `w̃`- or
   `h̃`-functional at the same point: the collapse round coefficients, `δ_R`, the opened
   values, the backend's round coefficients and every queried codeword position. The
   `eq` vectors of the `R` observations have rank `count − (2·log N + 1)` over `K`
   (`zk_mask_rank_is_full`), the deficit being exactly the sumcheck relations the verifier
   recomputes, so the simulator draws the free observations uniformly in `K` and derives
   the rest from the relations; `R` uniform makes the honest distribution identical.
3. Block-point evaluations. A reveal of block `b` at `σ` is
   `Σ_live eq(σ,x)·w_x + Σ_pads eq(σ,x)·p_x`; with two uniform base pads whose `eq`
   weights are `F`-independent (asserted by `Layout`, tested at every policy shape by
   `zk_every_opened_block_has_two_pads` and on real proofs by
   `zk_block_reveals_are_consistent_with_every_candidate` and
   `zk_no_candidate_ballot_is_singled_out_at_the_leak_shapes`) the reveal is uniform in
   `K` whatever the live cells, so the simulator draws it uniformly. The `PADW` and
   `h`-random blocks play the same role for the positions the PCS opens in the clear
   (`Profile::w_reveals` plus two pads per opening point, `POINT_OPENINGS`).
4. Merkle data. Leaves carry two uniform Goldilocks salts, so the paths and roots are
   those of random leaves; the simulator commits to random columns.

Each step's reveal is exactly uniform (or determined by earlier reveals through public
relations), so the simulation is perfect up to the Merkle commitments, which hide
computationally. `statement::tests::zk_revealed_values_are_fresh` checks that two proofs
of the same witness differ in every opened value, mask sum and query. The prover is not
constant time; see §Not constant time.

The one-pad layout leaked: a `K` reveal is two base equations, one pad absorbs one, and the
other was a public linear equation on the live cells. Wherever `live + 1` was a power of
two the block was filled exactly (seven fields of `0..3`, seven approval fields whose cost
block holds the yes count, ranked ballots of 3 or 6 options in DIF and INV) and
enumerating the candidate ballots from the proof, the package and the policy singled out
the real one. `zk_no_candidate_ballot_is_singled_out_at_the_leak_shapes` repeats that
enumeration on today's proofs at those four shapes and finds every candidate consistent;
`kill_single_pad_singles_out_the_ballot_at_the_leak_shapes` turns `ZK-PADS` off (the
one-pad layout) and finds exactly one.

Hedge: all prover randomness (`R`, pads, Libra masks, Merkle salts, Ligero row pads) is
derived from OS entropy mixed with the witness secrets (the warden seeds and the Shamir
coefficients), the package digest and the nonce through
`h_secret` under the crate-local domain `"vocdoni-wardens sumcheck hedge v1"`
(`prover::HEDGE_DOMAIN`, not a `wardens_protocol::tags` entry: the crate stays outside the
protocol), as the STARK's `ballot-hedge`: a weak OS RNG alone does not expose the masks. The OS seed, the
secret input, the mix and the base-field secret columns (`w`, `R_0`, `R_1`, `h`, the LogUp
inverse vector) are zeroized after proving, and so are the `K`-valued tables of the
collapse sumcheck, the zero-checks and the backend sumchecks (each fold overwrites the
table it replaces) and the backends' column copies; the codewords inside p3's Merkle prover
data are not reachable and stay. Field samples use Goldilocks's rejection-sampling
`StandardUniform`, so masks and pads are exactly uniform.

## §Tests

Every ID has at least one `neg_*` and one `kill_*` test, read from the registry of
`src/statement/tests.rs::every_check_has_neg_and_kill`.

| ID | Negative tests | Kill tests |
|---|---|---|
| `ZC-F` | `neg_zc_f_vlo_bit_tampered_is_refused`, `neg_zc_f_p2_tampered_is_refused`, `neg_bal_vote_above_max_is_refused` | `kill_zc_f_group_off_passes_tampered_witness` |
| `ZC-P` | `roundtrip_unique_mode_accepts_and_refuses_duplicate` | `kill_zc_p_group_off_passes_tampered_unique` |
| `ZC-S` | `neg_zc_s_compensated_bit_tamper_is_refused` | `kill_zc_s_group_off_passes_compensated_tamper` |
| `ZC-G` | `neg_zc_g_pair_tamper_is_refused` | `kill_zc_g_group_off_passes_sum_preserving_pair_tamper` |
| `ZC-T` | `neg_zc_t_sum_preserving_ht_tamper_is_refused` | `kill_zc_t_group_off_passes_sum_preserving_ht_tamper` |
| `SC-SUM` | `neg_sc_sum_mu_tampered_is_refused`, `neg_bal_coefficient_above_bound_is_refused` | `kill_sc_sum_group_off_passes_mu_tamper` |
| `U-LIN` (honest) | `roundtrip_bench_nu5` | — (identity is the sum of its sub-claims) |
| `U-LIN-DEG` | `neg_ulin_g_degree_shift_is_refused` | `kill_ulin_g_degree_shift_passes_with_check_off` |
| `U-LIN-ML` | `neg_collapse_bal_min_tampered_is_refused` | `kill_collapse_check_off_passes_bal_min_tamper` |
| `U-LIN/BAL-COST` | `neg_bal_cost_cell_tampered_is_refused` | `kill_bal_cost_off_passes_cost_cell_tamper` |
| `U-LIN/BAL-MIN` | `neg_bal_min_cost_below_sum_tampered` | `kill_bal_min_off_passes_clo_bit_tamper` |
| `U-LIN/BAL-MAX` | `neg_bal_max_cost_above_limit_tampered` | `kill_bal_max_off_passes_chi_bit_tamper` |
| `U-LIN/DIF` | `neg_dif_copy_tampered` | `kill_dif_off_passes_dif_copy_tamper` |
| `U-LIN/MAP` | `neg_map_shamir_coefficient_tampered`, `neg_map_in_range_r_coefficient_tampered` (two in-range `r` coefficients swapped: the lookup holds, `t̂0` does not), `neg_map_vote_swap_against_t1_is_refused` (two votes swapped: same cost, other lanes) | `kill_map_off_passes_in_range_r_tamper` |

| `PCS/BASEFOLD` | `neg_fold_layer_is_refused_by_the_fold_check`, `neg_final_poly_shift_is_refused_by_the_final_check` | `kill_fold_check_off_passes_fold_layer`, `kill_final_check_off_passes_final_poly_shift` |
| `PCS/LIGERO` | `neg_row_off_code_is_refused_by_the_column_check`, `neg_wrong_claim_is_refused_by_the_evaluation_check` | `kill_column_check_off_passes_row_off_code`, `kill_evaluation_check_off_passes_wrong_claim` |
| `PCS/WHIR` | `neg_last_layer_is_refused_by_the_final_check`, `neg_last_round_shift_is_refused_by_the_final_claim_check`, `neg_wrong_fold_pow_rejected`, `neg_wrong_batch_pow_rejected` | `kill_final_check_off_passes_last_layer`, `kill_final_claim_check_off_passes_last_round_shift` |
| `ZK-PADS` | `zk_no_candidate_ballot_is_singled_out_at_the_leak_shapes` | `kill_single_pad_singles_out_the_ballot_at_the_leak_shapes` |

The hand-written backends' negative tests use prover-side tampers (`pcs::*::Tamper`) that
commit Merkle-valid, transcript-consistent but off-protocol data, so each proximity check
(`PCS-LIGERO-EVAL`, `PCS-LIGERO-COLUMN`, `PCS-BASEFOLD-FOLD`, `PCS-BASEFOLD-FINAL`,
`PCS-WHIR-FINAL`, `PCS-WHIR-SUM`) is the one that refuses; tampers of the wire die at the
PoW or Merkle stage and stay as extra negatives. Each `U-LIN` sub-functional sits behind its
own switch in `claims::build_claims` (the map claim in `prover::map_value`), on the prover
and the verifier alike, so its kill test switches that one claim off. `PCS` (p3's FRI) has
a `neg_*` test but no kill switch: the one documented exception.

Zero knowledge has its own regression tests: `zk_every_opened_block_has_two_pads` (the
`PADS` rule of every layout), `zk_block_reveals_are_consistent_with_every_candidate` (on a
real proof, the `V` block's reveal at `σ_F` admits every one of the `4^8` candidate ballots,
because the two pads' `eq` weights span `K` over `F`), the `ZK-PADS` pair above (the
candidate enumeration at the four shapes the one-pad layout exposed, §Zero knowledge),
`zk_mask_rank_is_full` and `every_mask_degree_covers_its_round_degree`. `tests/wire.rs`
fuzzes the decoder and `verify` of every backend, FRI included, with random, truncated and
bit-flipped bytes.

## §Not constant time

Neither the sumcheck prover nor the FRI opening is constant time: field inverses,
Merkle-tree leaf layout and the LDE's radix-2 DFT all have secret-dependent timings. Run
the prover where no timing or cache observer sits. The verifier takes only public
inputs, the proof bytes and the policy, so it is independent of any secret.

## §Security status

Two WHIR profiles, `W6` and `W5`, are proven at 100 bits under both readings of §Profiles
at `N ∈ {2^15, 2^17}`, every term of the opening accounted and every challenge ground. The
rest of the crate compares the backends and the STARK at one proximity dial, not at one
proven security: FRI at these `N` has 94.6 to 97.9 proven Johnson bits, under the project's
100-bit bar that the deployed STARK (`P64x4q29`) meets, and `P16x4` met at its shorter
trace; the equal-dial WHIR
profiles 86 to 95; Basefold and Ligero are accounted by their query phase only and the
Johnson-bound mutual-correlated-agreement theorems do not cover them, so they have no proven
figure. Conjectured figures above 128 are capped at 128 by the field and the hash. The three
hand-written backends have no external reference vectors: their tests are self-consistency
plus a negative and a kill test per check, and they are unaudited.

## §Follow-ups

- Element-wise zeroization of `h` after the opens (today the outer vector is dropped;
  per-cell `zeroize` would match the `h_secret` pattern).
- Compile-time tabulation of the `W_h` fills for the lookup block so the prover's
  `h` fill does not grow quadratically with ν.
- Alignment-gap randomisation: the gaps between adjacent blocks are filled with uniform
  F today; a formal rank check against the gap coefficients would make the pad
  argument apply to the gap positions the PCS could reveal under future opening schemes.
- Basefold and Ligero fold and batching terms in `security.rs`, or their removal if WHIR
  stays the only backend worth carrying.
