# Statement of the ballot aggregate proof

The crate `ballots-aggr-proof` proves, for a shard of `k` ballots of one election, that
every ballot's `ballot-sumcheck-proof` proof verifies: the outer proof's tables replay the
source verifier of `crates/ballot-sumcheck-proof/STATEMENT.md` on every ballot. The target
statement and the part of it this milestone enforces are kept apart in §Status.

## §Conventions

- Fields as the source: `F = Goldilocks`, `K = F[u]/(u² − 7)`; a `K` value is two base
  columns `(a, b)` and every product is one degree-2 expression per component (`src/kexpr.rs`).
- The outer proof is p3's batch STARK over `F` with two-adic FRI, Blake3 Merkle trees and
  Fiat-Shamir, without hiding: it has no secret (`src/config.rs`, §Profile).
- A *source proof* is one `ballot-sumcheck-proof` proof; its *record* is what the source's
  `verify_recorded` exposes: every sumcheck's claim, round polynomials, challenges and final
  value, in transcript order (`ballot_sumcheck_proof::verifier::VerifyRecord`).
- Every check has an ID (`SC-FOLD-SUM`, `SC-FOLD-POW`, `SC-FOLD-INTERP`, `SC-FOLD-DEG`,
  `SC-FOLD-CHAIN`) with a test-only kill switch (`src/groups.rs::on`).

## §Statement

Target. Public: the election (`paramsDigest`, policy, matrix), the source backend and profile,
`k`, and the public values `x_1..x_k` of the shard's ballots. Claim: for every `i`, the source
verifier accepts `(x_i, π_i)` for some `π_i` the prover knows. The verifier of the outer proof
runs one STARK verification and evaluates the public-values column natively (§Public values).

This milestone. The outer proof enforces, for every ballot and every sumcheck of its schedule,
that the round polynomials fold consistently from the sumcheck's claim to its final value under
the recorded challenges (§Checks). The claims, final values and challenges are not yet bound
to the source transcript or to the opened evaluations (§Status), so the proof covers the
sumcheck folds only. The shard prover refuses a ballot whose source proof the native verifier
refuses, before any trace is built.

## §Schedule

One ballot's verification folds these sumchecks, in the source transcript's order
(`src/schedule.rs::Schedule::of`); `vars` is the round count and `d` the round-polynomial
degree, both fixed by the policy, the layout and the backend:

| sumcheck | vars | d |
|---|---|---|
| `ZC-F` | `log₂ len(V)` | 4 |
| `ZC-P`, when `unique_values` | `log₂ len(DIF)` | 4 |
| `ZC-S` | `log₂ len(S)` | 4 |
| `ZC-G` | `log N − 1` | 5 |
| `ZC-T` | 9 | 4 |
| `SC-SUM` | `log N − 1` | 4 |
| `collapse` (`U-LIN-ML`), with a multilinear backend | `log N` | 2 |

At ν = 5, n = 8, L = 2 with Ligero: 60 rounds per ballot. A record is checked against the
schedule (labels, degrees, round counts, `d + 1` evaluations per round) before it enters a
trace.

## §Tables

`T_fold` (`src/tables/fold.rs`): one row per round, ballots in order, each ballot's sumchecks
in schedule order; rows past the last ballot are zero. Preprocessed columns, fixed by the
schedule and `k`: `first`, `last` (the sumcheck's first and last round), `d2`, `d4` (the degree
is 2, is 4), `ballot`, `sc`. Main columns, each `K` as two base columns: the running `claim`,
the six evaluations `e_0..e_5` at the nodes `0..5`, the challenge `r`, `r², r³, r⁴, r⁵`, and
`next`. A sumcheck of degree `d < 5` sends `d + 1` evaluations; the prover fills `e_{d+1}..e_5`
with the values of the same polynomial at the remaining nodes, and `SC-FOLD-DEG` makes any
other filling fail.

`T_io` (`src/tables/io.rs`): two rows per sumcheck of every ballot, preprocessed `prov`, `req`,
`ballot`, `sc`, main `(a, b)`. A `prov` row provides the sumcheck's initial claim on the bus,
a `req` row consumes its final value. Its values are the prover's in this milestone: it is
the stand-in for the terminal-identity table (§Status).

Bus `sc_io`, width 5: `(ballot, sc, dir, a, b)`. `T_fold` requires `(ballot, sc, 0, claim)`
on a `first` row and provides `(ballot, sc, 1, next)` on a `last` row; `T_io` provides the
former and requires the latter. Multiplicities are preprocessed `0/1` flags.

## §Checks

With `L_j` the Lagrange basis on the nodes `0..5` (coefficients computed once in `F`,
`FoldAir::new`) and `Δ` the forward difference on `e`:

| ID | Constraint | Degree |
|---|---|---|
| `SC-FOLD-SUM` | `e_0 + e_1 − claim = 0` | 1 |
| `SC-FOLD-POW` | `r² = r·r`, `r³ = r²·r`, `r⁴ = r³·r`, `r⁵ = r⁴·r` | 2 |
| `SC-FOLD-INTERP` | `next = Σ_{m≤5} r^m · Σ_j [x^m]L_j · e_j` | 2 |
| `SC-FOLD-DEG` | `d2·Δ³e_o = 0` for `o = 0, 1, 2`; `d4·Δ⁵e_0 = 0` | 2 |
| `SC-FOLD-CHAIN` | on a transition, `(1 − last)·(claim' − next) = 0` | 2 |

Every constraint is stated on both `K` components. Together with the bus: the claim a
sumcheck starts from is the one `T_io` provides; every round's polynomial sums to the running
claim; the next claim is the polynomial at the recorded challenge; the last round's value is
what `T_io` consumes. This is exactly `ballot_sumcheck_proof::sumcheck::verify` minus the
transcript, applied to every sumcheck of every ballot.

## §Public values

Target. The `x_i` enter the outer proof as one committed trace column, not as a hash tree:
the native verifier recomputes the column from its own packages, policy and weights, and
compares the column polynomial's value at the STARK's out-of-domain point `ζ` with the opened
value the proof already carries, `O(Σ|x_i|)` field work and no hash in-circuit.
`src/public_column.rs` has the encoding and the barycentric evaluation, tested against the
DFT interpolant; the comparison against the opening lands with the binding milestone (it needs
`ζ` from the batch verifier).

## §Transcript

p3's challenger (`SerializingChallenger64` over Blake3), as the source. Before any commitment
it absorbs the fold table's public words (`src/shard.rs::public_words`): the domain string
`vocdoni-wardens ballots-aggr v0` packed seven bytes per word behind its length, the shard
proof version, the source profile's version byte, `k` and the rows per ballot. Then the batch
STARK's own order: trace commitments, lookup challenges, quotient commitment, `ζ`, openings,
FRI.

## §Proof format

`version || postcard(BatchProof)` (`src/wire.rs`): version `0x01`; refused above 32 MiB,
on another version byte, or when the body does not re-encode to the same bytes. Table heights
and public words come from the shard's shape, never from the proof.

## §Profile

`P16X4`: log blowup 4, 46 queries, 16-bit query PoW, 16-bit batch PoW, final polynomial of
16 coefficients, arity 4 (`src/config.rs`), the ballot STARK's dial. Minimum table height 64.
Security bits of the outer proof on its real tables are not yet computed (§Status).

## §Status

| Part of the source verifier | In-circuit | Where |
|---|---|---|
| Sumcheck folds of every sumcheck (`SC-FOLD-*`) | yes | `T_fold` |
| Claim in, final value out per sumcheck | bus only; values are the prover's | `T_io` |
| Source transcript: Blake3 absorbs, challenges `ρ, τ, γ, λ, α, ζ₁, γ_m`, round challenges, PoW | no | next: a Blake3 table and byte serialization, challenges on a bus to `T_fold` |
| Terminal identities: `eq(τ,σ)·act(σ)·Σγ^m C_m(evals) + λ·g(σ)` with the policy constants, `T̃(σ)`, SC-SUM's `S` | no | next: replaces `T_io` |
| Linear claims: `M̃(ρ, r)` closed form, `ỹ(ρ)`, claim MLEs, `U-LIN-ML` final check | no | field tables after the terminal identities |
| PCS opening (Merkle paths, Ligero or WHIR arithmetic) | no | after the Blake3 table |
| Public values bound as a committed column | native half only | `src/public_column.rs` |
| Outer proof security bits on the real tables | no | with the binding milestone |

What a shard proof establishes today: the prover holds, for every ballot slot, round
polynomials and challenges that fold consistently from the io table's claims to its final
values; nothing about the source transcript or openings. The native re-verification in
`ShardProver::prove` is the only thing that refuses a wrong source proof.

## §Tests

Every check ID has a negative test (one tamper of a built trace that breaks that check alone)
and a kill test (the check switched off, the same tamper accepted), in
`src/statement_tests.rs`, read by `every_check_has_neg_and_kill`. The bus has a negative test
(an io claim no fold row requires) and no kill switch: p3's lookup argument has none in this
crate, a documented exception as in the siblings. `roundtrip_three_ballots_in_a_shard_of_four`
proves and verifies a shard of real Ligero B4 ballot proofs and shows another shape refuses
it; `a_refused_source_proof_is_not_aggregated` shows a tampered source proof is refused before
any trace exists.

## §Not constant time

The outer prover handles no secret: the source proofs and public values are public. The source
proofs' own provers are not constant time (source STATEMENT.md).
