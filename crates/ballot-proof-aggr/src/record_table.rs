//! The record-binding AIR. Its preprocessed trace holds the chunk's records, one per row, in
//! `record_len + 1` columns (the record's words then a liveness selector `live_b`); one main
//! column `live_m` repeats `live_b`, so the AIR has a constraint on its own data to prove.
//!
//! Twelve public values bind the chunk's shape: eight `params_digest` words (as
//! `wardens_ballot::public::words_le`), the profile byte, `chunk_index` low and high 32 bits,
//! and `count`. The AIR never reads them; they are verifier-built values the transcript
//! absorbs. The records bind through the preprocessed-traces digest the setup absorbs, not
//! the AIR.

use ballot_sumcheck_proof::record::BallotRecord;
use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_field::{Field, PrimeCharacteristicRing, PrimeField64};
use p3_lookup::InteractionBuilder;
use p3_matrix::dense::RowMajorMatrix;
use wardens_circuit::config::Val;

use crate::config::AggrError;
use crate::groups;

/// Number of public values the AIR declares (`num_public_values`). Eight `params_digest`
/// words, the profile byte, two words for `chunk_index`, one `count`.
pub const NUM_PUBLIC_VALUES: usize = 12;

/// The preprocessed-trace-backed record table. `records` holds the chunk's rows, row-major;
/// `record_len` is the word count per record (the layout's `total`).
#[derive(Clone, Debug)]
pub struct RecordTable {
    pub records: RowMajorMatrix<Val>,
    pub record_len: usize,
}

impl RecordTable {
    /// Builds the preprocessed rows from the chunk's records. Row `b < count` holds
    /// `records[b]`'s words with `live_b = 1`; row `b >= count` is all zeros with
    /// `live_b = 0`. `count` above `2^chunk_log2` is refused.
    ///
    /// `live_raw` lets a malicious-aggregator test write any base-field value into the
    /// liveness column (the `REC-LIVE` group refuses non-boolean or non-monotone shapes).
    /// The honest constructor calls this with `live_raw[b] = Val::ONE` for `b < count`,
    /// `Val::ZERO` otherwise.
    pub fn new(
        records: &[BallotRecord],
        live_raw: &[Val],
        chunk_log2: usize,
        record_len: usize,
    ) -> Result<Self, AggrError> {
        let cap = 1usize << chunk_log2;
        if records.len() > cap || live_raw.len() != cap {
            return Err(AggrError::Shape {
                cap,
                got: records.len().max(live_raw.len()),
            });
        }
        let width = record_len.saturating_add(1);
        let mut values = vec![Val::ZERO; cap.saturating_mul(width)];
        for (b, rec) in records.iter().enumerate() {
            if rec.len() != record_len {
                return Err(AggrError::Shape {
                    cap: record_len,
                    got: rec.len(),
                });
            }
            let Some(row) = values.get_mut(b.saturating_mul(width)..(b + 1).saturating_mul(width))
            else {
                return Err(AggrError::Shape { cap, got: b });
            };
            for (dst, w) in row.iter_mut().zip(rec.words.iter()) {
                *dst = Val::from_u64(*w);
            }
            // live cell sits at index `record_len`.
            if let Some(cell) = row.get_mut(record_len) {
                *cell = *live_raw.get(b).unwrap_or(&Val::ZERO);
            }
        }
        // live for b >= records.len() comes from live_raw too (honest callers pass ZERO there).
        for b in records.len()..cap {
            let Some(cell) = values.get_mut(b.saturating_mul(width).saturating_add(record_len))
            else {
                return Err(AggrError::Shape { cap, got: b });
            };
            *cell = *live_raw.get(b).unwrap_or(&Val::ZERO);
        }
        Ok(Self {
            records: RowMajorMatrix::new(values, width),
            record_len,
        })
    }

    /// The liveness column index inside the preprocessed trace.
    pub fn live_col(&self) -> usize {
        self.record_len
    }
}

impl<F: Field> BaseAir<F> for RecordTable {
    fn width(&self) -> usize {
        1
    }

    fn num_public_values(&self) -> usize {
        NUM_PUBLIC_VALUES
    }

    fn preprocessed_trace(&self) -> Option<RowMajorMatrix<F>> {
        let cells: Vec<F> = self
            .records
            .values
            .iter()
            .map(|v| F::from_u64(v.as_canonical_u64()))
            .collect();
        let width = self.record_len.saturating_add(1);
        Some(RowMajorMatrix::new(cells, width))
    }

    fn preprocessed_width(&self) -> usize {
        self.record_len.saturating_add(1)
    }

    fn preprocessed_next_row_columns(&self) -> Vec<usize> {
        vec![self.record_len]
    }
}

impl<AB: InteractionBuilder> Air<AB> for RecordTable
where
    AB::F: Field,
{
    fn eval(&self, b: &mut AB) {
        if !groups::on("REC-LIVE") {
            return;
        }
        let main = b.main().current_slice()[0];
        let pre = b.preprocessed().current_slice()[self.record_len];
        let pre_next = b.preprocessed().next_slice()[0];
        // live_m = live_b on every row.
        b.assert_eq(main, pre);
        // live_b is boolean on every row.
        let one: AB::Expr = AB::Expr::ONE;
        b.assert_zero(pre.into() * (one.clone() - pre.into()));
        // On transitions, live_b − live_{b+1} ∈ {0, 1}: the column is monotone non-increasing
        // and boolean, so padding sits at the bottom of the chunk.
        let diff: AB::Expr = pre.into() - pre_next.into();
        b.when_transition().assert_zero(diff.clone() * (one - diff));
    }
}
