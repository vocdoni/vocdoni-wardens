//! The statement (STATEMENT.md "Statement" and "Checks"): everything that defines *what*
//! is proven, kept apart from the argument system that proves it (`sumcheck`, `zerocheck`,
//! `linear`, `pcs`, `transcript`). It is the counterpart of the AIR tables of
//! `wardens-circuit`: there the relation is a set of tables with constraints; here it is a
//! witness layout, constraint closures with their activity indicators, a lookup, and a list
//! of linear claims that `prover` and `verifier` both read. The ID of every check, its kill
//! switch (`crate::groups::on`) and its negative and kill tests are listed in STATEMENT.md
//! "Checks" and "Tests".

/// The three ballot zero-checks, `ZC-F`, `ZC-P`, `ZC-S`, as constraint closures over
/// K-valued column rows, their `act` tables, the fill of the ballot blocks from the votes, and
/// the Libra masks of every sumcheck (drawn, written to `G`, read back).
pub mod ballot;

/// Every linear claim `U-LIN` binds, in order: the point claims of each sumcheck's column
/// values, the sparse claims for `g(σ)` and `G_S` on `G`, the ballot relations `BAL-COST`,
/// `BAL-MIN`, `BAL-MAX` and `DIF`, the `h` claims and the `HT` prefix claim; with each
/// claim's `Ã(z)` and `Σ A` closed forms.
pub mod claims;

/// The aligned block layout of the committed vector `w` (`R`, `A`, the ballot blocks, `S`,
/// `MU`, `G`, `PADW`) and of `h`'s `HT` and random blocks; the bit widths of the range and
/// cost decompositions; the pad rule every opened block satisfies.
pub mod layout;

/// The public linear map `M·w = y` that carries the lattice clauses (`t̂0 = Â·r̂`,
/// `t1 = s + [X^l]⟨b, r⟩`, the Shamir evaluation and the lane packing): the prover's table of
/// `M̃(ρ, ·)`, the verifier's closed form `M̃(ρ, u)`, and `ỹ(ρ)` from the public values.
pub mod linmap;

/// The LogUp range check of `R`: the table `T`, the multiplicity index, the batch inversion
/// of `α − w`, the constraint closures of `ZC-G`, `ZC-T` and `SC-SUM`, and the public `T` and
/// `act_T` columns of the `HT` block.
pub mod lookup;

/// The negative and kill test of every check ID and the zero-knowledge regression tests
/// (STATEMENT.md "Tests").
#[cfg(test)]
mod tests;
