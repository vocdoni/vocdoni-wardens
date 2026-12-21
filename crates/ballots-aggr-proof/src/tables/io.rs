//! T_io (STATEMENT.md "Tables"): provides every sumcheck's initial claim on `sc_io` and
//! consumes its final value. In this milestone its values are the prover's; the
//! terminal-identity table that computes the claims from the transcript and checks the final
//! values against the opened evaluations replaces it (STATEMENT.md "Status").

use ballot_sumcheck_proof::field::k_to_base;
use ballot_sumcheck_proof::verifier::VerifyRecord;
use p3_air::WindowAccess;
use p3_field::PrimeCharacteristicRing;
use p3_lookup::{Count, InteractionBuilder};
use p3_matrix::dense::RowMajorMatrix;

use super::{SC_IO_BUS, height};
use crate::config::Val;
use crate::schedule::Schedule;
use crate::tables::fold::TraceError;

/// Preprocessed: `prov` (a claim row), `req` (a final-value row), ballot, sumcheck.
pub const PRE_PROV: usize = 0;
pub const PRE_REQ: usize = 1;
pub const PRE_BALLOT: usize = 2;
pub const PRE_SC: usize = 3;
pub const IO_PRE_WIDTH: usize = 4;
/// Main: the value `(a, b)`.
pub const IO_WIDTH: usize = 2;

#[derive(Clone, Debug)]
pub struct IoAir {
    pub schedule: Schedule,
    pub k: usize,
}

impl IoAir {
    pub fn new(schedule: Schedule, k: usize) -> Self {
        Self { schedule, k }
    }

    /// Two rows per sumcheck of every ballot: its claim, then its final value.
    pub fn live_rows(&self) -> usize {
        2 * self.k * self.schedule.sumchecks.len()
    }

    pub fn height(&self) -> usize {
        height(self.live_rows())
    }

    /// The claim row (`final_value = false`) or final-value row of sumcheck `sc` of `ballot`.
    pub fn row_of(&self, ballot: usize, sc: usize, final_value: bool) -> Option<usize> {
        if ballot >= self.k || sc >= self.schedule.sumchecks.len() {
            return None;
        }
        Some(2 * (ballot * self.schedule.sumchecks.len() + sc) + usize::from(final_value))
    }

    pub(crate) fn preprocessed(&self) -> RowMajorMatrix<Val> {
        let h = self.height();
        let mut t = RowMajorMatrix::new(Val::zero_vec(h * IO_PRE_WIDTH), IO_PRE_WIDTH);
        for ballot in 0..self.k {
            for sc in 0..self.schedule.sumchecks.len() {
                for fin in [false, true] {
                    let Some(row) = self.row_of(ballot, sc, fin) else {
                        continue;
                    };
                    let cells = [
                        Val::from_bool(!fin),
                        Val::from_bool(fin),
                        Val::from_u64(ballot as u64),
                        Val::from_u64(sc as u64),
                    ];
                    if let Some(r) = t
                        .values
                        .get_mut(row * IO_PRE_WIDTH..(row + 1) * IO_PRE_WIDTH)
                    {
                        r.copy_from_slice(&cells);
                    }
                }
            }
        }
        t
    }

    pub(crate) fn eval<AB: InteractionBuilder<F = Val>>(&self, b: &mut AB) {
        let main = b.main();
        let cur: Vec<AB::Expr> = main.current_slice().iter().map(|v| (*v).into()).collect();
        let pre: Vec<AB::Expr> = b
            .preprocessed()
            .current_slice()
            .iter()
            .map(|v| (*v).into())
            .collect();
        if cur.len() != IO_WIDTH || pre.len() != IO_PRE_WIDTH {
            b.assert_zero(AB::Expr::ONE);
            return;
        }
        let at = |v: &Vec<AB::Expr>, i: usize| v.get(i).cloned().unwrap_or(AB::Expr::ZERO);
        let prov = at(&pre, PRE_PROV);
        let req = at(&pre, PRE_REQ);
        let ballot = at(&pre, PRE_BALLOT);
        let sc = at(&pre, PRE_SC);
        let a = at(&cur, 0);
        let v = at(&cur, 1);
        // The message's direction is `req`: 0 on a claim row, 1 on a final-value row.
        b.push_interaction(
            SC_IO_BUS,
            [
                ballot.clone(),
                sc.clone(),
                req.clone(),
                a.clone(),
                v.clone(),
            ],
            Count::provided(-prov),
        );
        b.push_interaction(
            SC_IO_BUS,
            [ballot, sc, req.clone(), a, v],
            Count::bounded(req, 1),
        );
    }
}

/// T_io's trace: each sumcheck's claim and final value from the records.
pub fn io_trace(air: &IoAir, records: &[VerifyRecord]) -> Result<RowMajorMatrix<Val>, TraceError> {
    if records.len() > air.k {
        return Err(TraceError::Count);
    }
    let mut t = RowMajorMatrix::new(Val::zero_vec(air.height() * IO_WIDTH), IO_WIDTH);
    for (ballot, rec) in records.iter().enumerate() {
        for (sc, trace) in rec.sumchecks.iter().enumerate() {
            for (fin, value) in [(false, trace.claim), (true, trace.final_value)] {
                let row = air.row_of(ballot, sc, fin).ok_or(TraceError::Cell)?;
                let (a, b) = k_to_base(value);
                *t.values.get_mut(row * IO_WIDTH).ok_or(TraceError::Cell)? = a;
                *t.values
                    .get_mut(row * IO_WIDTH + 1)
                    .ok_or(TraceError::Cell)? = b;
            }
        }
    }
    Ok(t)
}
