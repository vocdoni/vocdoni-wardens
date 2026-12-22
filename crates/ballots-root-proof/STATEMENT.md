# Statement of the ballots root proof

The crate `ballots-root-proof` proves, for `n` shard proofs of `ballots-aggr-proof` of one shard
shape, that every shard proof verifies: the second recursion level over the ballot sumcheck
proofs. The outer proof's table executes the batch-STARK verifier's field arithmetic on every
shard proof; the target statement and the part this milestone enforces are kept apart in
§Status.

## §Conventions

- Fields and STARK stack as `ballots-aggr-proof`: `F = Goldilocks`, `K = F[u]/(u² − 7)`,
  p3's batch STARK with two-adic FRI, Blake3 Merkle trees and transcript, no hiding; the
  configuration and the prover glue are the shard crate's (`ballots_aggr_proof::{config, stark}`).
- A *shard proof* is one `ballots-aggr-proof` proof of a fixed shape: the policy, the source
  backend and profile, `k`; the shape fixes the shard's tables, heights, lookups and public
  words, which the root verifier holds and never reads from a proof.
- Every check has an ID (`GATE-ADD`, `GATE-MUL`, `GATE-INV`, `GATE-ASSERT`, `GATE-CONST`) with a
  test-only kill switch (`src/groups.rs::on`).

## §Statement

Target. Public: the shard shape and `n`. Claim: for every `i < n`, the shard verifier accepts
`π_i` for some shard proof `π_i` the prover knows. Since a shard proof's statement is the
public words of its shape and its public-values column, the root's statement is the shape,
`n`, and, once the binding milestone of the shard crate lands, the `n` columns' evaluations.

This milestone. For every `i`, the gate table executes the verifier's field arithmetic at the
shard's out-of-domain point `ζ_i` on the openings of `π_i` (§Program) and enforces the final
identity of each of the shard's tables. The openings and challenges enter as inputs whose
values are the prover's: they are not yet bound to the Merkle commitments, the FRI folds or the
transcript (§Status). The root prover refuses a shard proof the shard verifier refuses, before
any trace is built.

## §Replay

`src/replay.rs` walks the shard proof's transcript with p3's public `BatchVerifierTranscript`
in the verifier's order (degree bits, main commitment, public values, preprocessed commitment,
lookup grind and challenges, permutation commitment and terminals, constraint challenge,
quotient commitment, out-of-domain grind and `ζ`) and stops before the opening argument. It
yields `ζ`, `α`, the two LogUp challenges per lookup, and reads from the proof each table's
`trace_local`, `trace_next`, `preprocessed_local`, permutation openings, terminal and quotient
chunk coefficients. The shard verifier has already accepted the proof in full.

## §Program

`src/program.rs` compiles, once per shard shape, a straight-line program of `K` gates
(`Input`, `Const`, `Add`, `Sub`, `Mul`, `Inv`, `Assert`) that is exactly the shard verifier's
`verify_constraints_with_lookups` for every table, from p3's symbolic constraints of the
table (`get_symbolic_constraints`, the LogUp constraints included), in the verifier's order:

- selectors of the trace domain `H` (shift 1, generator `g`, size `N`) at `ζ`:
  `Z_H = ζ^N − 1`, `is_first_row = Z_H/(ζ − 1)`, `is_last_row = Z_H/(ζ − g^{−1})`,
  `is_transition = ζ − g^{−1}`;
- the folded sum `acc`, with `acc ← acc·α + C_m` over the AIR's base constraints then the LogUp
  extension constraints, each constraint evaluated on the opened values (`Main`, `Preprocessed`,
  `Permutation` at offsets 0 and 1), the public words as constants, the lookup challenges and
  the terminal; shared subtrees compile once;
- the quotient at `ζ` from the chunk openings: with the quotient domain the disjoint coset of
  size `N·2^{log chunks}` split into chunks `D_i`, `zps_i = Π_{j≠i} Z_{D_j}(ζ)·Z_{D_j}(first(D_i))^{−1}`
  (the second factor a public constant) and `q(ζ) = Σ_i zps_i·(c_{i,0} + c_{i,1}·u)`;
- `Assert(acc − q(ζ)·Z_H)`, the verifier's `acc·Z_H^{−1} = q(ζ)`.

`Program::execute` runs it natively and fails where the verifier would; the test
`program_identity_holds_on_honest_openings_and_fails_on_a_tampered_one` checks it against real
shard proofs. At the bench shape the program has 594 gates and 94 inputs for the shard's two
tables.

## §Tables

`T_gate` (`src/tables/gate.rs`): one row per gate, shards in order, each shard's program in
order; a root holds exactly `n` shards, since a `Const` or `Inv` row cannot hold on zeros.
Preprocessed, fixed by the program and `n`: the operation flags, the constant `(a, b)`, the
shard, the wire written, the two wires read, their use flags and the fan-out of the wire
written. Main: the operands `a`, `b` and the output, each a `K` as two base columns.

Bus `wire`, width 4: `(shard, wire, value_a, value_b)`. A row provides its output on its own
wire `fanout` times and requires each operand once on the wire it reads, so every operand is
the output of the gate that wrote that wire.

## §Checks

| ID | Constraint (both `K` components) | Degree |
|---|---|---|
| `GATE-ADD` | `add·(out − a − b) = 0`, `sub·(out − a + b) = 0` | 2 |
| `GATE-MUL` | `mul·(out − a·b) = 0` | 3 |
| `GATE-INV` | `inv·(a·out − 1) = 0` | 3 |
| `GATE-ASSERT` | `assert·a = 0` | 2 |
| `GATE-CONST` | `const·(out − konst) = 0` | 2 |

An `Input` row has no constraint; its output is bound only by the bus, to the gates that read
it, which is the gap of §Status.

## §Transcript

p3's challenger, as the shard's. The gate table's public words come first
(`src/root.rs::public_values`): the domain string `vocdoni-wardens ballots-root v0` packed seven
bytes per word behind its length, the root proof version, `n`, the gate count, then the shard
shape's own public words.

## §Proof format

`version || postcard(BatchProof)` (`src/wire.rs`): version `0x01`; refused above 32 MiB, on
another version byte, or when the body does not re-encode to the same bytes.

## §Profile

`P16X4` as the shard proof's (log blowup 4, 46 queries, 16-bit query and batch PoW). Security
bits on the real table are not yet computed (§Status).

## §Status

| Part of the shard verifier | In-circuit | Where |
|---|---|---|
| Selectors at `ζ`, folded constraints with LogUp, quotient recomposition, final identity | yes, for every table of every shard | `T_gate` |
| Openings (`trace`, `preprocessed`, `permutation`, quotient chunks, terminal) | inputs; values are the prover's | bound by Merkle paths and FRI, next |
| Challenges `ζ`, `α`, LogUp `α, β` | inputs; values are the prover's | a Blake3 transcript table, next |
| Shard transcript: grinds, commitments, public words | native replay only | same |
| Opening argument: Merkle paths, FRI folds, final polynomial, query PoW | no | after the Blake3 table |
| Lookup terminal sum over the shard's tables | no (one `K` addition) | with the transcript table |
| Shard public words bound to the shard shape | native (the root verifier holds the shape) | |
| Outer proof security bits | no | with the binding milestone |

What a root proof establishes today: the prover holds, for each of the `n` slots, openings and
challenges on which the shard verifier's final identities hold for both tables. The shard
verifier's acceptance of every shard proof is enforced natively by `RootProver::wires`, not by
the proof.

## §Tests

Every check ID has a negative test, one tamper that breaks that check alone, and a kill test,
the check switched off and the same tamper accepted (`src/statement_tests.rs`, read by
`every_check_has_neg_and_kill`). Tampers are built by re-executing the program with overridden
wires, so the bus stays balanced: a wrong `ζ` with every gate honest after it (`GATE-ASSERT`);
an `Add` or `Mul` moved by one and the next gate of the same kind restored to its honest value
(`GATE-ADD`, `GATE-MUL`); two `Inv` or two `Const` gates moved in compensating amounts so every
identity still holds (`GATE-INV`, `GATE-CONST`). The bus has a negative test (an operand cell
changed without its provider) and no kill switch, as in the sibling crates.
`roundtrip_three_shard_proofs_in_a_root_of_three` proves and verifies a root over real shard
proofs and shows another shape refuses it; `a_refused_shard_proof_is_not_aggregated` shows a
tampered shard proof is refused before any trace exists.

## §Not constant time

The root prover handles no secret.
