//! T_fold (STATEMENT.md "Checks" §SC-FOLD): one row per sumcheck round of every ballot, in
//! schedule order. A row holds the running claim, the round's `MAX_DEGREE + 1` evaluations
//! (the sent ones, then the extrapolated ones for a lower-degree sumcheck), the challenge `r`,
//! its powers and the folded claim `next = Σ_j e_j·L_j(r)`. The schedule is preprocessed:
//! which row starts or ends a sumcheck, with which degree, is fixed by the policy and `k`.

use ballot_sumcheck_proof::field::{K, k_to_base};
use ballot_sumcheck_proof::sumcheck::interpolate;
use ballot_sumcheck_proof::verifier::VerifyRecord;
use p3_air::{AirBuilder, WindowAccess};
use p3_field::{Field, PrimeCharacteristicRing};
use p3_lookup::{Count, InteractionBuilder};
use p3_matrix::dense::RowMajorMatrix;

use super::{SC_IO_BUS, height};
use crate::config::Val;
use crate::groups;
use crate::kexpr::KE;
use crate::schedule::{MAX_DEGREE, Schedule};

/// Evaluations per row: at the nodes `0, 1, …, MAX_DEGREE`.
pub const EVALS: usize = MAX_DEGREE + 1;

/// Preprocessed columns.
pub const PRE_FIRST: usize = 0;
pub const PRE_LAST: usize = 1;
pub const PRE_D2: usize = 2;
pub const PRE_D4: usize = 3;
pub const PRE_BALLOT: usize = 4;
pub const PRE_SC: usize = 5;
pub const FOLD_PRE_WIDTH: usize = 6;

/// Main columns; every `K` value is two base columns `(a, b)`.
pub const COL_CLAIM: usize = 0;
pub const COL_EVALS: usize = 2;
pub const COL_R: usize = COL_EVALS + 2 * EVALS;
pub const COL_R2: usize = COL_R + 2;
pub const COL_R3: usize = COL_R2 + 2;
pub const COL_R4: usize = COL_R3 + 2;
pub const COL_R5: usize = COL_R4 + 2;
pub const COL_NEXT: usize = COL_R5 + 2;
pub const FOLD_WIDTH: usize = COL_NEXT + 2;

#[derive(Clone, Debug)]
pub struct FoldAir {
    pub schedule: Schedule,
    /// Ballots per shard; rows past the last ballot's schedule are zero.
    pub k: usize,
    /// `lagrange[j][m]`: coefficient of `r^m` in the Lagrange basis polynomial `L_j` on the
    /// nodes `0..EVALS`.
    lagrange: [[Val; EVALS]; EVALS],
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum TraceError {
    #[error("more ballots than the shard holds")]
    Count,
    #[error("ballot {ballot}, sumcheck {sc}: the record does not fold to its final value")]
    Fold { ballot: usize, sc: usize },
    #[error("trace cell out of range")]
    Cell,
}

/// Coefficients of `Π_{m ≠ j} (X − m) / (j − m)` for the nodes `0..EVALS`.
fn lagrange_coefficients() -> [[Val; EVALS]; EVALS] {
    let mut out = [[Val::ZERO; EVALS]; EVALS];
    for (j, row) in out.iter_mut().enumerate() {
        let mut poly = vec![Val::ONE];
        let mut den = Val::ONE;
        for m in 0..EVALS {
            if m == j {
                continue;
            }
            // poly *= (X − m)
            let mut next = vec![Val::ZERO; poly.len() + 1];
            for (i, c) in poly.iter().enumerate() {
                if let Some(cell) = next.get_mut(i + 1) {
                    *cell += *c;
                }
                if let Some(cell) = next.get_mut(i) {
                    *cell -= *c * Val::from_u64(m as u64);
                }
            }
            poly = next;
            den *= Val::from_u64(j as u64) - Val::from_u64(m as u64);
        }
        let inv = den.try_inverse().unwrap_or(Val::ZERO);
        for (cell, c) in row.iter_mut().zip(poly) {
            *cell = c * inv;
        }
    }
    out
}

impl FoldAir {
    pub fn new(schedule: Schedule, k: usize) -> Self {
        Self {
            schedule,
            k,
            lagrange: lagrange_coefficients(),
        }
    }

    pub fn live_rows(&self) -> usize {
        self.k * self.schedule.rows_per_ballot()
    }

    pub fn height(&self) -> usize {
        height(self.live_rows())
    }

    /// The row of `round` of sumcheck `sc` of `ballot`, if the schedule has it.
    pub fn row_of(&self, ballot: usize, sc: usize, round: usize) -> Option<usize> {
        let spec = self.schedule.sumchecks.get(sc)?;
        if ballot >= self.k || round >= spec.vars {
            return None;
        }
        let before: usize = self
            .schedule
            .sumchecks
            .iter()
            .take(sc)
            .map(|s| s.vars)
            .sum();
        Some(ballot * self.schedule.rows_per_ballot() + before + round)
    }

    /// `L_j(x)` in `K`, from the same coefficients the constraints use.
    pub fn lagrange_at(&self, j: usize, x: K) -> K {
        let mut acc = K::ZERO;
        let mut pow = K::ONE;
        for m in 0..EVALS {
            let c = self
                .lagrange
                .get(j)
                .and_then(|r| r.get(m))
                .copied()
                .unwrap_or(Val::ZERO);
            acc += pow * K::from(c);
            pow *= x;
        }
        acc
    }

    pub(crate) fn preprocessed(&self) -> RowMajorMatrix<Val> {
        let h = self.height();
        let mut t = RowMajorMatrix::new(Val::zero_vec(h * FOLD_PRE_WIDTH), FOLD_PRE_WIDTH);
        let mut row = 0usize;
        for ballot in 0..self.k {
            for (sc, spec) in self.schedule.sumchecks.iter().enumerate() {
                for round in 0..spec.vars {
                    let cells = [
                        Val::from_bool(round == 0),
                        Val::from_bool(round + 1 == spec.vars),
                        Val::from_bool(spec.degree == 2),
                        Val::from_bool(spec.degree == 4),
                        Val::from_u64(ballot as u64),
                        Val::from_u64(sc as u64),
                    ];
                    if let Some(r) = t
                        .values
                        .get_mut(row * FOLD_PRE_WIDTH..(row + 1) * FOLD_PRE_WIDTH)
                    {
                        r.copy_from_slice(&cells);
                    }
                    row += 1;
                }
            }
        }
        t
    }

    pub(crate) fn eval<AB: InteractionBuilder<F = Val>>(&self, b: &mut AB) {
        let main = b.main();
        let cur: Vec<AB::Expr> = main.current_slice().iter().map(|v| (*v).into()).collect();
        let nxt: Vec<AB::Expr> = main.next_slice().iter().map(|v| (*v).into()).collect();
        let pre: Vec<AB::Expr> = b
            .preprocessed()
            .current_slice()
            .iter()
            .map(|v| (*v).into())
            .collect();
        if cur.len() != FOLD_WIDTH || nxt.len() != FOLD_WIDTH || pre.len() != FOLD_PRE_WIDTH {
            // Unreachable: every builder sizes the windows from the AIR. Fail closed anyway.
            b.assert_zero(AB::Expr::ONE);
            return;
        }
        let at = |v: &Vec<AB::Expr>, i: usize| v.get(i).cloned().unwrap_or(AB::Expr::ZERO);
        let ke = |v: &Vec<AB::Expr>, i: usize| KE {
            a: at(v, i),
            b: at(v, i + 1),
        };
        let first = at(&pre, PRE_FIRST);
        let last = at(&pre, PRE_LAST);
        let d2 = at(&pre, PRE_D2);
        let d4 = at(&pre, PRE_D4);
        let ballot = at(&pre, PRE_BALLOT);
        let sc = at(&pre, PRE_SC);

        let claim = ke(&cur, COL_CLAIM);
        let e: Vec<KE<AB::Expr>> = (0..EVALS).map(|j| ke(&cur, COL_EVALS + 2 * j)).collect();
        let r = ke(&cur, COL_R);
        let powers = [
            ke(&cur, COL_R2),
            ke(&cur, COL_R3),
            ke(&cur, COL_R4),
            ke(&cur, COL_R5),
        ];
        let next = ke(&cur, COL_NEXT);
        let claim_next_row = ke(&nxt, COL_CLAIM);
        let ej = |j: usize| e.get(j).cloned().unwrap_or_else(KE::zero);

        // SC-FOLD-SUM: the round polynomial sums to the running claim over {0, 1}.
        if groups::on("SC-FOLD-SUM") {
            let s = ej(0).add(&ej(1)).sub(&claim);
            b.assert_zero(s.a);
            b.assert_zero(s.b);
        }

        // SC-FOLD-POW: r², r³, r⁴, r⁵ from r.
        if groups::on("SC-FOLD-POW") {
            let mut prev = r.clone();
            for p in &powers {
                let want = prev.mul(&r);
                let d = p.sub(&want);
                b.assert_zero(d.a);
                b.assert_zero(d.b);
                prev = p.clone();
            }
        }

        // SC-FOLD-INTERP: next = Σ_m r^m · (Σ_j lagrange[j][m]·e_j).
        if groups::on("SC-FOLD-INTERP") {
            let term = |m: usize| {
                let mut acc = KE::<AB::Expr>::zero();
                for j in 0..EVALS {
                    let c = self
                        .lagrange
                        .get(j)
                        .and_then(|row| row.get(m))
                        .copied()
                        .unwrap_or(Val::ZERO);
                    acc = acc.add(&ej(j).scale(AB::Expr::from(c)));
                }
                acc
            };
            let mut acc = term(0);
            acc = acc.add(&r.mul(&term(1)));
            for (i, p) in powers.iter().enumerate() {
                acc = acc.add(&p.mul(&term(i + 2)));
            }
            let d = acc.sub(&next);
            b.assert_zero(d.a);
            b.assert_zero(d.b);
        }

        // SC-FOLD-DEG: an extrapolated evaluation lies on the sent polynomial. Degree 2: the
        // third finite difference vanishes at offsets 0, 1, 2; degree 4: the fifth at 0.
        if groups::on("SC-FOLD-DEG") {
            let diff = |coeffs: &[i64], offset: usize| {
                let mut acc = KE::<AB::Expr>::zero();
                for (i, c) in coeffs.iter().enumerate() {
                    let cv = if *c < 0 {
                        -Val::from_u64(c.unsigned_abs())
                    } else {
                        Val::from_u64(c.unsigned_abs())
                    };
                    acc = acc.add(&ej(offset + i).scale(AB::Expr::from(cv)));
                }
                acc
            };
            for offset in 0..3 {
                let d3 = diff(&[-1, 3, -3, 1], offset);
                b.assert_zero(d2.clone() * d3.a);
                b.assert_zero(d2.clone() * d3.b);
            }
            let d5 = diff(&[-1, 5, -10, 10, -5, 1], 0);
            b.assert_zero(d4.clone() * d5.a);
            b.assert_zero(d4.clone() * d5.b);
        }

        // SC-FOLD-CHAIN: inside a sumcheck the next row's claim is this row's folded value.
        if groups::on("SC-FOLD-CHAIN") {
            let keep = AB::Expr::ONE - last.clone();
            let d = claim_next_row.sub(&next);
            b.when_transition().assert_zero(keep.clone() * d.a);
            b.when_transition().assert_zero(keep * d.b);
        }

        // The first row of a sumcheck takes its claim from the bus, the last gives its value.
        b.push_interaction(
            SC_IO_BUS,
            [ballot.clone(), sc.clone(), AB::Expr::ZERO, claim.a, claim.b],
            Count::bounded(first, 1),
        );
        b.push_interaction(
            SC_IO_BUS,
            [ballot, sc, AB::Expr::ONE, next.a, next.b],
            Count::provided(-last),
        );
    }
}

fn put_k(t: &mut RowMajorMatrix<Val>, row: usize, col: usize, v: K) -> Result<(), TraceError> {
    let (a, b) = k_to_base(v);
    let base = row * FOLD_WIDTH + col;
    *t.values.get_mut(base).ok_or(TraceError::Cell)? = a;
    *t.values.get_mut(base + 1).ok_or(TraceError::Cell)? = b;
    Ok(())
}

/// Reads a `K` cell of a fold trace (tests and tampers).
pub fn get_k(t: &RowMajorMatrix<Val>, row: usize, col: usize) -> K {
    let base = row * FOLD_WIDTH + col;
    let a = t.values.get(base).copied().unwrap_or(Val::ZERO);
    let b = t.values.get(base + 1).copied().unwrap_or(Val::ZERO);
    ballot_sumcheck_proof::field::base_to_k(a, b)
}

/// Writes a `K` cell of a fold trace (tests and tampers).
pub fn set_k(t: &mut RowMajorMatrix<Val>, row: usize, col: usize, v: K) {
    let _ = put_k(t, row, col, v);
}

/// T_fold's trace from the records of up to `k` verified ballots (schedule already checked).
pub fn fold_trace(
    air: &FoldAir,
    records: &[VerifyRecord],
) -> Result<RowMajorMatrix<Val>, TraceError> {
    if records.len() > air.k {
        return Err(TraceError::Count);
    }
    let mut t = RowMajorMatrix::new(Val::zero_vec(air.height() * FOLD_WIDTH), FOLD_WIDTH);
    for (ballot, rec) in records.iter().enumerate() {
        for (sc, trace) in rec.sumchecks.iter().enumerate() {
            let mut claim = trace.claim;
            for (round, (evals, r)) in trace.rounds.iter().zip(&trace.challenges).enumerate() {
                let row = air.row_of(ballot, sc, round).ok_or(TraceError::Cell)?;
                let mut full: Vec<K> = evals.clone();
                for t_node in evals.len()..EVALS {
                    full.push(interpolate(evals, K::from_u64(t_node as u64)));
                }
                let next = interpolate(&full, *r);
                put_k(&mut t, row, COL_CLAIM, claim)?;
                for (j, e) in full.iter().enumerate() {
                    put_k(&mut t, row, COL_EVALS + 2 * j, *e)?;
                }
                let r2 = *r * *r;
                let r3 = r2 * *r;
                let r4 = r3 * *r;
                let r5 = r4 * *r;
                put_k(&mut t, row, COL_R, *r)?;
                put_k(&mut t, row, COL_R2, r2)?;
                put_k(&mut t, row, COL_R3, r3)?;
                put_k(&mut t, row, COL_R4, r4)?;
                put_k(&mut t, row, COL_R5, r5)?;
                put_k(&mut t, row, COL_NEXT, next)?;
                claim = next;
            }
            if claim != trace.final_value {
                return Err(TraceError::Fold { ballot, sc });
            }
        }
    }
    Ok(t)
}

#[cfg(test)]
mod tests {
    use rand::rngs::StdRng;
    use rand::{RngExt, SeedableRng};

    use super::*;
    use crate::schedule::ScSpec;

    fn rand_k(rng: &mut StdRng) -> K {
        K::from_u64(rng.random::<u64>() % 0xFFFF_FFFF_0000_0001)
    }

    #[test]
    fn lagrange_coefficients_interpolate_like_the_source() {
        let air = FoldAir::new(
            Schedule {
                sumchecks: vec![ScSpec {
                    label: b"x",
                    vars: 1,
                    degree: 5,
                }],
            },
            1,
        );
        let mut rng = StdRng::seed_from_u64(3);
        for _ in 0..8 {
            let evals: Vec<K> = (0..EVALS).map(|_| rand_k(&mut rng)).collect();
            let x = rand_k(&mut rng);
            let mut acc = K::ZERO;
            for (j, e) in evals.iter().enumerate() {
                acc += *e * air.lagrange_at(j, x);
            }
            assert_eq!(acc, interpolate(&evals, x));
        }
        // L_j(m) = [j = m] on the nodes.
        for j in 0..EVALS {
            for m in 0..EVALS {
                let v = air.lagrange_at(j, K::from_u64(m as u64));
                assert_eq!(v, if j == m { K::ONE } else { K::ZERO });
            }
        }
    }

    #[test]
    fn rows_follow_the_schedule() {
        let s = Schedule {
            sumchecks: vec![
                ScSpec {
                    label: b"a",
                    vars: 3,
                    degree: 4,
                },
                ScSpec {
                    label: b"b",
                    vars: 2,
                    degree: 2,
                },
            ],
        };
        let air = FoldAir::new(s, 2);
        assert_eq!(air.live_rows(), 10);
        assert_eq!(air.row_of(1, 1, 1), Some(9));
        assert_eq!(air.row_of(1, 1, 2), None);
        assert_eq!(air.row_of(2, 0, 0), None);
        let pre = air.preprocessed();
        let row = |r: usize| &pre.values[r * FOLD_PRE_WIDTH..(r + 1) * FOLD_PRE_WIDTH];
        assert_eq!(row(0)[PRE_FIRST], Val::ONE);
        assert_eq!(row(2)[PRE_LAST], Val::ONE);
        assert_eq!(row(2)[PRE_D4], Val::ONE);
        assert_eq!(row(3)[PRE_D2], Val::ONE);
        assert_eq!(row(8)[PRE_BALLOT], Val::ONE);
        assert_eq!(row(8)[PRE_SC], Val::ONE);
        assert_eq!(row(10)[PRE_FIRST], Val::ZERO);
    }
}
