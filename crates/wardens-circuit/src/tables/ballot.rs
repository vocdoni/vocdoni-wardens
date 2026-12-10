//! T_ballot (STATEMENT.md §R-BAL, §R-PACK): the ballot-mode rules and the radix packing of one
//! ballot, all on row 0 under the preprocessed selector `active`. Other rows are unconstrained
//! and zero in honest traces. Bit columns are as wide as the policy's honest values need, and
//! absent groups (no uniqueness, `e < 3`) have no columns.

use core::ops::Range;

use p3_air::{AirBuilder, WindowAccess};
use p3_field::{Field, PrimeCharacteristicRing, PrimeField64};
use p3_lookup::{Count, InteractionBuilder};
use p3_matrix::dense::RowMajorMatrix;
use wardens_ballot::mode::{BallotError, BallotMode, check_ballot};
use wardens_ballot::packing::Packing;
use wardens_ballot::params::{PolicyError, StarkElectionParams};

use crate::blind::RING_MAIN;
use crate::bus::{BALLOT_OUT_BUS, TAG_BALLOT};
use crate::config::{MIN_TABLE_HEIGHT, Val};
use crate::groups;

pub const BAL_BITS: &str = "BAL-BITS";
pub const BAL_RANGE: &str = "BAL-RANGE";
pub const BAL_UNIQ: &str = "BAL-UNIQ";
pub const BAL_POW: &str = "BAL-POW";
pub const BAL_COST: &str = "BAL-COST";
pub const BAL_MIN: &str = "BAL-MIN";
pub const BAL_MAX: &str = "BAL-MAX";
pub const PACK_LANE: &str = "PACK-LANE";
pub const BUS_BALLOT: &str = "BUS-BALLOT";

pub const BALLOT_HEIGHT: usize = MIN_TABLE_HEIGHT;
/// Own preprocessed columns: `active` (1 on row 0 only).
pub const BALLOT_PRE_WIDTH: usize = 1;

/// Bits of `x`: the smallest `b` with `x < 2^b`.
fn bitlen(x: u64) -> usize {
    (u64::BITS - x.leading_zeros()) as usize
}

/// Bits per field of `v − min` and of `max − v` (STATEMENT.md §R-BAL). `max − min ≤ 1` takes no
/// bit column, and `max − min = 2^b − 1` needs only the lower decomposition.
pub fn value_bits(mode: &BallotMode) -> (usize, usize) {
    let d = mode.max_value.saturating_sub(mode.min_value);
    let b = bitlen(d);
    match d {
        0 | 1 => (0, 0),
        _ if d.checked_add(1).is_some_and(u64::is_power_of_two) => (b, 0),
        _ => (b, b),
    }
}

/// Bits of `cost − min_sum` and of `limit − cost`: wide enough for every honest ballot, whose
/// cost lies in `[min_sum, limit]` and `limit ≤ max_sum`, or `≤ max_weight` with
/// `cost_from_weight`. Below `2^62` for a validated policy.
pub fn cost_bits(mode: &BallotMode, max_weight: u64) -> usize {
    let limit = if mode.cost_from_weight {
        max_weight
    } else {
        mode.max_value_sum
    };
    bitlen(limit.saturating_sub(mode.min_value_sum))
}

/// Column ranges of the table's own main columns; empty ranges for absent groups.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BallotLayout {
    pub v: Range<usize>,
    /// Bits per field in `vlo` and in `vhi` ([`value_bits`]).
    pub lo_bits: usize,
    pub hi_bits: usize,
    pub vlo: Range<usize>,
    pub vhi: Range<usize>,
    pub inv: Range<usize>,
    pub p2: Range<usize>,
    pub cost: usize,
    pub clo: Range<usize>,
    pub chi: Range<usize>,
    pub weight: usize,
    pub lane: Range<usize>,
    pub width: usize,
}

/// One row seen through a [`BallotLayout`]. The layout varies with the policy, so this is a
/// view of slices rather than a `#[repr(C)]` struct.
pub struct BallotCols<'a, T> {
    pub v: &'a [T],
    pub vlo: &'a [T],
    pub vhi: &'a [T],
    pub inv: &'a [T],
    pub p2: &'a [T],
    pub cost: &'a T,
    pub clo: &'a [T],
    pub chi: &'a [T],
    pub weight: &'a T,
    pub lane: &'a [T],
}

/// Field `j`'s `w` bit cells of a per-field bit block; empty if out of range.
fn field_bits<T>(block: &[T], w: usize, j: usize) -> &[T] {
    block.get(j * w..(j + 1) * w).unwrap_or(&[])
}

impl BallotLayout {
    fn new(mode: &BallotMode, max_weight: u64, lanes: usize) -> Self {
        let n = usize::from(mode.num_fields);
        let (lo_bits, hi_bits) = value_bits(mode);
        let c = cost_bits(mode, max_weight);
        let mut at = 0;
        let mut take = |len: usize| {
            let r = at..at + len;
            at += len;
            r
        };
        let v = take(n);
        let vlo = take(n * lo_bits);
        let vhi = take(n * hi_bits);
        let inv = take(if mode.unique_values {
            n * (n - 1) / 2
        } else {
            0
        });
        let p2 = take(if mode.cost_exponent >= 3 { n } else { 0 });
        let cost = take(1).start;
        let clo = take(c);
        let chi = take(c);
        let weight = take(1).start;
        let lane = take(lanes);
        Self {
            v,
            lo_bits,
            hi_bits,
            vlo,
            vhi,
            inv,
            p2,
            cost,
            clo,
            chi,
            weight,
            lane,
            width: at,
        }
    }

    /// `None` only if `row` is narrower than the layout.
    pub fn cols<'a, T>(&self, row: &'a [T]) -> Option<BallotCols<'a, T>> {
        Some(BallotCols {
            v: row.get(self.v.clone())?,
            vlo: row.get(self.vlo.clone())?,
            vhi: row.get(self.vhi.clone())?,
            inv: row.get(self.inv.clone())?,
            p2: row.get(self.p2.clone())?,
            cost: row.get(self.cost)?,
            clo: row.get(self.clo.clone())?,
            chi: row.get(self.chi.clone())?,
            weight: row.get(self.weight)?,
            lane: row.get(self.lane.clone())?,
        })
    }
}

/// The ballot table of one election. Built only from a validated policy, so every value, cost
/// and comparison operand the constraints see is an integer below `2^62`, given the weight in
/// `[1, max_weight]` that `PROD-W` ties to the verifier's range-checked public weight.
#[derive(Clone, Debug)]
pub struct BallotAir {
    mode: BallotMode,
    max_weight: u64,
    packing: Packing,
}

impl BallotAir {
    /// From the election policy; revalidates it (its public fields may have changed since `new`).
    pub fn new(params: &StarkElectionParams) -> Result<Self, PolicyError> {
        params.validate()?;
        Ok(Self::from_parts(
            params.mode,
            params.max_weight,
            params.packing(),
        ))
    }

    /// From a mode alone, deriving the packing as the policy does.
    pub fn from_mode(
        mode: BallotMode,
        max_weight: u64,
        census_size: u32,
    ) -> Result<Self, PolicyError> {
        mode.validate(max_weight)?;
        let packing = Packing::derive(&mode, max_weight, census_size)?;
        Ok(Self::from_parts(mode, max_weight, packing))
    }

    fn from_parts(mode: BallotMode, max_weight: u64, packing: Packing) -> Self {
        Self {
            mode,
            max_weight,
            packing,
        }
    }

    pub fn mode(&self) -> &BallotMode {
        &self.mode
    }

    pub fn max_weight(&self) -> u64 {
        self.max_weight
    }

    pub fn packing(&self) -> Packing {
        self.packing
    }

    pub fn layout(&self) -> BallotLayout {
        BallotLayout::new(
            &self.mode,
            self.max_weight,
            usize::from(self.packing.lanes),
        )
    }

    /// `(lane, 2^(B·slot))` of field `j`.
    fn slot(&self, j: usize) -> (usize, u64) {
        let k = usize::from(self.packing.slots);
        let shift = u32::from(self.packing.bits) * (j % k) as u32;
        // shift ≤ 63 − B < 63 for a derived packing; checked_shl keeps a bad one from panicking.
        (j / k, 1u64.checked_shl(shift).unwrap_or(0))
    }

    pub(crate) fn eval<AB: InteractionBuilder>(&self, b: &mut AB) {
        let local: Vec<AB::Var> = b.main().current_slice().to_vec();
        let active = b.preprocessed().current_slice().first().copied();
        let layout = self.layout();
        let (Some(c), Some(active)) = (layout.cols(&local), active) else {
            // Unreachable: every builder sizes the window from `width()`. Fail closed anyway.
            b.assert_zero(AB::Expr::ONE);
            return;
        };
        let k = |x: u64| AB::Expr::from_u64(x);
        let bits = |bs: &[AB::Var]| -> AB::Expr {
            (bs.iter().enumerate())
                .map(|(i, &x)| x.into() * k(1u64 << i))
                .sum()
        };
        let m = &self.mode;
        let weight: AB::Expr = (*c.weight).into();
        let cost: AB::Expr = (*c.cost).into();

        if groups::on(BAL_BITS) {
            let mut g = b.when(active);
            for &x in (c.vlo.iter())
                .chain(c.vhi)
                .chain(c.clo)
                .chain(c.chi)
            {
                g.assert_bool(x);
            }
        }
        if groups::on(BAL_RANGE) {
            let mut g = b.when(active);
            let (lo, hi) = (layout.lo_bits, layout.hi_bits);
            for (j, &v) in c.v.iter().enumerate() {
                let above_min = v.into() - k(m.min_value);
                if m.max_value.saturating_sub(m.min_value) == 1 {
                    g.assert_bool(above_min);
                    continue;
                }
                g.assert_eq(above_min, bits(field_bits(c.vlo, lo, j)));
                if hi > 0 {
                    g.assert_eq(k(m.max_value) - v.into(), bits(field_bits(c.vhi, hi, j)));
                }
            }
        }
        if m.unique_values && groups::on(BAL_UNIQ) {
            let mut g = b.when(active);
            let n = c.v.len();
            let pairs = (0..n).flat_map(|x| (x + 1..n).map(move |y| (x, y)));
            for ((x, y), &inv) in pairs.zip(c.inv) {
                if let (Some(&va), Some(&vb)) = (c.v.get(x), c.v.get(y)) {
                    g.assert_one((va.into() - vb.into()) * inv.into());
                }
            }
        }
        if groups::on(BAL_POW) {
            let mut g = b.when(active);
            for (&v, &p2) in c.v.iter().zip(c.p2) {
                g.assert_eq(p2, v.into() * v.into());
            }
        }
        if groups::on(BAL_COST) {
            let sum: AB::Expr = match m.cost_exponent {
                1 => c.v.iter().map(|&v| v.into()).sum(),
                2 => c.v.iter().map(|&v| v.into() * v.into()).sum(),
                _ => (c.v.iter().zip(c.p2))
                    .map(|(&v, &p2)| p2.into() * v.into())
                    .sum(),
            };
            b.when(active).assert_eq(cost.clone(), sum);
        }
        if groups::on(BAL_MIN) {
            b.when(active)
                .assert_eq(cost.clone() - k(m.min_value_sum), bits(c.clo));
        }
        if groups::on(BAL_MAX) {
            let limit = if m.cost_from_weight {
                weight.clone()
            } else {
                k(m.max_value_sum)
            };
            b.when(active).assert_eq(limit - cost, bits(c.chi));
        }
        if groups::on(PACK_LANE) {
            let mut packed = vec![AB::Expr::ZERO; c.lane.len()];
            for (j, &v) in c.v.iter().enumerate() {
                let (l, pow) = self.slot(j);
                if let Some(acc) = packed.get_mut(l) {
                    *acc += v.into() * k(pow);
                }
            }
            let mut g = b.when(active);
            for (&lane, p) in c.lane.iter().zip(packed) {
                if m.weighted {
                    g.assert_eq(lane, weight.clone() * p);
                } else {
                    g.assert_eq(lane, p);
                }
            }
        }
        if groups::on(BUS_BALLOT) {
            let fields: Vec<AB::Expr> = [k(TAG_BALLOT.into()), weight]
                .into_iter()
                .chain(c.lane.iter().map(|&x| x.into()))
                .collect();
            b.push_interaction(BALLOT_OUT_BUS, fields, Count::bounded(active.into(), 1));
        }
    }
}

/// `active`: 1 on row 0, 0 elsewhere.
pub(crate) fn ballot_preprocessed<F: Field>() -> RowMajorMatrix<F> {
    RowMajorMatrix::new_col((0..BALLOT_HEIGHT).map(|r| F::from_bool(r == 0)).collect())
}

/// Full-width trace of `Table::Ballot` (own columns, then zero ring columns for
/// `tables::fill_ring`). Refuses a ballot that breaks the mode, so no failing trace is proved.
pub fn ballot_trace(
    air: &BallotAir,
    votes: &[u64],
    weight: u64,
) -> Result<RowMajorMatrix<Val>, BallotError> {
    check_ballot(&air.mode, votes, weight, air.max_weight)?;
    Ok(fill_trace(air, votes, weight))
}

/// Trace of the given values without checking them: an invalid ballot gives a trace that fails
/// its constraints.
pub(crate) fn fill_trace(air: &BallotAir, votes: &[u64], weight: u64) -> RowMajorMatrix<Val> {
    let l = air.layout();
    let width = l.width + RING_MAIN;
    let mut trace = RowMajorMatrix::new(Val::zero_vec(BALLOT_HEIGHT * width), width);
    if let Some(row) = trace.values.get_mut(..l.width) {
        for (cell, &v) in row[l.v.clone()].iter_mut().zip(votes) {
            *cell = Val::from_u64(v);
        }
        row[l.weight] = Val::from_u64(weight);
        derive(air, row, Stage::Ranges);
    }
    trace
}

/// Order in which row-0 columns are derived from earlier ones; tests overwrite one column and
/// re-derive the later stages so that only the target group is broken.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Stage {
    Ranges,
    Pow,
    Cost,
    CostBits,
    Lanes,
}

fn write_bits(cells: &mut [Val], x: u64) {
    for (i, cell) in cells.iter_mut().enumerate() {
        *cell = Val::from_bool((x >> i) & 1 == 1);
    }
}

/// Recomputes stages `from..` of row 0 from the cells already written. Bit columns get the low
/// bits of the wrapped integer difference, so an out-of-range value leaves an unmet constraint.
fn derive(air: &BallotAir, row: &mut [Val], from: Stage) {
    let l = air.layout();
    let m = air.mode;
    let n = l.v.len();
    let canon = |x: Val| x.as_canonical_u64();
    // Cells are read in place: no copy of the votes outlives the trace.
    let v = |row: &[Val], j: usize| row[l.v.start + j];
    let weight = row[l.weight];
    if from <= Stage::Ranges {
        for j in 0..n {
            let vj = canon(v(row, j));
            let lo = l.vlo.start + j * l.lo_bits;
            let hi = l.vhi.start + j * l.hi_bits;
            write_bits(&mut row[lo..lo + l.lo_bits], vj.wrapping_sub(m.min_value));
            write_bits(&mut row[hi..hi + l.hi_bits], m.max_value.wrapping_sub(vj));
        }
        let pairs = (0..n).flat_map(|a| (a + 1..n).map(move |b| (a, b)));
        for (i, (a, b)) in l.inv.clone().zip(pairs) {
            row[i] = (v(row, a) - v(row, b)).try_inverse().unwrap_or(Val::ZERO);
        }
    }
    if from <= Stage::Pow {
        for (j, i) in l.p2.clone().enumerate() {
            row[i] = v(row, j).square();
        }
    }
    if from <= Stage::Cost {
        row[l.cost] = (0..n)
            .map(|j| match m.cost_exponent {
                1 => v(row, j),
                2 => v(row, j).square(),
                _ => row[l.p2.start + j] * v(row, j),
            })
            .sum();
    }
    if from <= Stage::CostBits {
        let cost = canon(row[l.cost]);
        let limit = if m.cost_from_weight {
            canon(weight)
        } else {
            m.max_value_sum
        };
        write_bits(&mut row[l.clo.clone()], cost.wrapping_sub(m.min_value_sum));
        write_bits(&mut row[l.chi.clone()], limit.wrapping_sub(cost));
    }
    if from <= Stage::Lanes {
        let scale = if m.weighted { weight } else { Val::ONE };
        row[l.lane.clone()].fill(Val::ZERO);
        for j in 0..n {
            let (lane, pow) = air.slot(j);
            row[l.lane.start + lane] += scale * v(row, j) * Val::from_u64(pow);
        }
    }
}

/// Test-only `ballot_out` receiver standing in for T_prod (`PROD-BALLOT`): its preprocessed
/// columns hold `active` and the tuple the verifier expects on row 0. Gated by `BUS-BALLOT` too,
/// so the kill switch removes both ends.
#[cfg(test)]
#[derive(Clone, Debug)]
pub struct BallotSink {
    pub tuple: Vec<u64>,
}

#[cfg(test)]
impl BallotSink {
    pub fn preprocessed_width(&self) -> usize {
        1 + self.tuple.len()
    }

    pub fn preprocessed<F: Field>(&self) -> RowMajorMatrix<F> {
        let w = self.preprocessed_width();
        let mut values = F::zero_vec(BALLOT_HEIGHT * w);
        values[0] = F::ONE;
        for (cell, &x) in values[1..w].iter_mut().zip(&self.tuple) {
            *cell = F::from_u64(x);
        }
        RowMajorMatrix::new(values, w)
    }

    pub fn eval<AB: InteractionBuilder>(&self, b: &mut AB) {
        let pre: Vec<AB::Var> = b.preprocessed().current_slice().to_vec();
        if groups::on(BUS_BALLOT) {
            let fields = pre[1..self.preprocessed_width()].to_vec();
            b.push_interaction(BALLOT_OUT_BUS, fields, -Count::bounded(pre[0].into(), 1));
        }
    }
}

#[cfg(test)]
mod tests {
    use std::panic::{AssertUnwindSafe, catch_unwind};

    use p3_air::symbolic::AirLayout;
    use p3_batch_stark::{BatchProof, ProverData};
    use p3_lookup::InteractionSymbolicBuilder;
    use p3_matrix::Matrix;
    use wardens_protocol::params::MAX_CENSUS_WEIGHT;

    use super::*;
    use crate::blind::{RingValues, unmasked_terminal, with_ring_disabled};
    use crate::config::{Challenge, Config, ProverConfig, PublicConfig};
    use crate::groups::with_disabled;
    use crate::stark::{StarkError, prove, setup, verify};
    use crate::tables::{Table, fill_ring};

    fn mode(n: u8, e: u8, (min, max): (u64, u64), (min_sum, max_sum): (u64, u64)) -> BallotMode {
        BallotMode {
            num_fields: n,
            min_value: min,
            max_value: max,
            unique_values: false,
            cost_exponent: e,
            max_value_sum: max_sum,
            min_value_sum: min_sum,
            cost_from_weight: false,
            weighted: false,
        }
    }

    fn air(m: BallotMode, max_weight: u64) -> BallotAir {
        BallotAir::from_mode(m, max_weight, 1000).unwrap()
    }

    /// The tuple row 0 of `trace` sends; a sink built from it balances the bus whatever the
    /// prover wrote, so only the table's own constraints can reject.
    fn sent_tuple(air: &BallotAir, trace: &RowMajorMatrix<Val>) -> Vec<u64> {
        let row = &trace.values[..air.layout().width];
        [
            u64::from(TAG_BALLOT),
            row[air.layout().weight].as_canonical_u64(),
        ]
        .into_iter()
        .chain(
            row[air.layout().lane.clone()]
                .iter()
                .map(|x| x.as_canonical_u64()),
        )
        .collect()
    }

    fn batch(
        air: &BallotAir,
        trace: RowMajorMatrix<Val>,
        tuple: Vec<u64>,
    ) -> (Vec<Table>, Vec<RowMajorMatrix<Val>>) {
        let sink = RowMajorMatrix::new(Val::zero_vec(BALLOT_HEIGHT * RING_MAIN), RING_MAIN);
        (
            vec![
                Table::Ballot(air.clone()),
                Table::BallotSink(BallotSink { tuple }),
            ],
            vec![trace, sink],
        )
    }

    struct Proved {
        pd: ProverData<Config>,
        proof: BatchProof<Config>,
        traces: Vec<RowMajorMatrix<Val>>,
    }

    /// `rho: None` leaves the ring columns zero.
    fn prove_verify(
        airs: &[Table],
        mut traces: Vec<RowMajorMatrix<Val>>,
        rho: Option<&RingValues>,
    ) -> Result<Proved, StarkError> {
        if let Some(rho) = rho {
            fill_ring(airs, &mut traces, rho);
        }
        let heights: Vec<usize> = traces.iter().map(Matrix::height).collect();
        let pvs = vec![vec![]; airs.len()];
        let pd = setup(&PublicConfig::new(), airs, &heights)?;
        let proof = prove(&ProverConfig::from_os()?, &pd, airs, &traces, &pvs)?;
        let vd = setup(&PublicConfig::new(), airs, &heights)?;
        verify(
            &PublicConfig::new(),
            &vd.common,
            airs,
            &heights,
            &proof,
            &pvs,
        )?;
        Ok(Proved { pd, proof, traces })
    }

    fn run(air: &BallotAir, trace: RowMajorMatrix<Val>, tuple: Vec<u64>) -> Result<(), StarkError> {
        let (airs, traces) = batch(air, trace, tuple);
        prove_verify(&airs, traces, Some(&RingValues::from_os(airs.len())?)).map(|_| ())
    }

    /// Release: the verifier rejects with `want` in its error. Debug: the prover's constraint
    /// check may panic first.
    fn assert_rejected(air: &BallotAir, trace: &RowMajorMatrix<Val>, tuple: &[u64], want: &str) {
        match catch_unwind(AssertUnwindSafe(|| run(air, trace.clone(), tuple.to_vec()))) {
            Err(_) if cfg!(debug_assertions) => {}
            Err(_) => panic!("prover panicked in a release build"),
            Ok(Err(StarkError::Verify(e))) => assert!(e.contains(want), "rejected for {e}"),
            Ok(other) => panic!("cheat not rejected: {other:?}"),
        }
    }

    /// The cheat is rejected, and accepted once `group` is off: `group` is what rejects it.
    fn assert_caught_by(group: &'static str, air: &BallotAir, trace: RowMajorMatrix<Val>) {
        let tuple = sent_tuple(air, &trace);
        assert_rejected(air, &trace, &tuple, "OodEvaluationMismatch");
        with_disabled(&[group], || run(air, trace, tuple)).unwrap();
    }

    /// The cheat is rejected with any one of `groups` off and accepted with all of them off:
    /// together they reject it, and no other group does.
    fn assert_caught_by_all(
        groups: &[&'static str],
        air: &BallotAir,
        trace: RowMajorMatrix<Val>,
    ) {
        let tuple = sent_tuple(air, &trace);
        assert_rejected(air, &trace, &tuple, "OodEvaluationMismatch");
        for &g in groups {
            with_disabled(&[g], || assert_rejected(air, &trace, &tuple, "OodEvaluationMismatch"));
        }
        with_disabled(groups, || run(air, trace, tuple)).unwrap();
    }

    fn row<'a>(air: &BallotAir, trace: &'a mut RowMajorMatrix<Val>) -> &'a mut [Val] {
        &mut trace.values[..air.layout().width]
    }

    fn honest(air: &BallotAir, votes: &[u64], weight: u64) {
        let trace = ballot_trace(air, votes, weight).unwrap();
        let lanes = air.packing.pack(&air.mode, votes, weight).unwrap();
        let tuple = sent_tuple(air, &trace);
        assert_eq!(tuple[1], weight);
        assert_eq!(tuple[2..], lanes[..]);
        run(air, trace, tuple).unwrap();
    }

    #[test]
    fn honest_ballots_prove_and_verify() {
        honest(&air(mode(1, 1, (0, 1), (0, 1)), 1), &[1], 1);
        let mut m = mode(4, 2, (1, 15), (4, 400));
        m.unique_values = true;
        m.weighted = true;
        honest(&air(m, 100), &[15, 1, 7, 3], 100);
        let mut m = mode(8, 3, (0, 800_000), (0, (1 << 62) - 1));
        honest(&air(m, 1), &[800_000; 8], 1);
        m.unique_values = true;
        honest(
            &air(m, 1),
            &[0, 1, 2, 3, 799_996, 799_997, 799_998, 800_000],
            1,
        );
        (m.num_fields, m.max_value) = (32, 500_000);
        let votes: Vec<u64> = (0..32).map(|j| 500_000 - 3 * j).collect();
        honest(&air(m, 1), &votes, 1);
        let approval = mode(64, 1, (0, 1), (0, 64));
        let votes: Vec<u64> = (0..64).map(|j| j % 2).collect();
        honest(&air(approval, 1), &votes, 1);
        let mut m = mode(4, 1, (0, 10), (2, 0));
        m.cost_from_weight = true;
        honest(&air(m, 50), &[10, 10, 10, 10], 40);
        honest(&air(m, 50), &[0, 2, 0, 0], 2);
        let mut m = mode(8, 2, (0, 3), (0, 72));
        m.weighted = true;
        let a = air(m, 1000);
        assert!(a.packing.lanes > 1);
        honest(&a, &[3, 0, 1, 2, 3, 3, 0, 1], 999);
        let mut m = mode(1, 3, (0, (1 << 20) - 1), (0, (1 << 62) - 1));
        m.weighted = true;
        honest(
            &air(m, MAX_CENSUS_WEIGHT),
            &[(1 << 20) - 1],
            MAX_CENSUS_WEIGHT,
        );
    }

    #[test]
    fn ballot_trace_refuses_invalid_ballots() {
        let a = air(mode(2, 1, (1, 5), (0, 10)), 3);
        assert_eq!(
            ballot_trace(&a, &[0, 1], 1).unwrap_err(),
            BallotError::VoteRange
        );
        assert_eq!(
            ballot_trace(&a, &[1], 1).unwrap_err(),
            BallotError::VoteCount
        );
        assert_eq!(
            ballot_trace(&a, &[1, 1], 4).unwrap_err(),
            BallotError::Weight
        );
    }

    #[test]
    fn constraint_degree_at_most_3() {
        for (unique, weighted, cfw) in [(true, true, false), (true, false, true)] {
            for e in 1..=3 {
                let mut m = mode(8, e, (0, 100), (0, 1000));
                (m.unique_values, m.weighted, m.cost_from_weight) = (unique, weighted, cfw);
                let t = Table::Ballot(air(m, 7));
                let sym = InteractionSymbolicBuilder::<Val, Challenge>::from_air(
                    &t,
                    AirLayout::from_air::<Val>(&t),
                );
                let max = (sym.base_constraints().iter())
                    .map(|c| c.degree_multiple())
                    .max();
                assert_eq!(max, Some(3), "e = {e}");
            }
        }
    }

    // --- negative tests: one per group, each with its kill switch ---

    #[test]
    fn neg_bal_range_below_min() {
        let a = air(mode(2, 1, (2, 5), (0, 10)), 1);
        assert_caught_by(BAL_RANGE, &a, fill_trace(&a, &[1, 3], 1));
    }

    #[test]
    fn neg_bal_range_above_max() {
        let a = air(mode(2, 1, (2, 5), (0, 10)), 1);
        assert_caught_by(BAL_RANGE, &a, fill_trace(&a, &[6, 3], 1));
    }

    #[test]
    fn neg_bal_bits_two() {
        let a = air(mode(2, 1, (0, 5), (0, 10)), 7);
        let mut trace = fill_trace(&a, &[1, 1], 3);
        // cost − min_sum = 2 written as 2·2^0 instead of 1·2^1.
        let clo = a.layout().clo.start;
        row(&a, &mut trace)[clo] = Val::TWO;
        row(&a, &mut trace)[clo + 1] = Val::ZERO;
        assert_caught_by(BAL_BITS, &a, trace);
    }

    #[test]
    fn neg_bal_bits_minus_one_fakes_range() {
        let a = air(mode(2, 1, (0, 5), (0, 10)), 1);
        let mut trace = fill_trace(&a, &[6, 3], 1);
        // max − v = −1 balanced by a "bit" equal to −1: BAL-RANGE holds, only BAL-BITS fails.
        let (hi, w) = (a.layout().vhi.start, a.layout().hi_bits);
        row(&a, &mut trace)[hi..hi + w].fill(Val::ZERO);
        row(&a, &mut trace)[hi] = Val::NEG_ONE;
        assert_caught_by(BAL_BITS, &a, trace);
    }

    #[test]
    fn neg_bal_uniq_duplicate() {
        let mut m = mode(3, 1, (0, 5), (0, 15));
        m.unique_values = true;
        let a = air(m, 1);
        assert_caught_by(BAL_UNIQ, &a, fill_trace(&a, &[4, 2, 4], 1));
    }

    #[test]
    fn neg_bal_pow_fake_square() {
        let a = air(mode(2, 3, (0, 5), (0, 30)), 1);
        // True cost 27 + 27 = 54 > 30; claim 3² = 1 so the cost is 1·3 + 9·3 = 30.
        let mut trace = fill_trace(&a, &[3, 3], 1);
        let r = row(&a, &mut trace);
        r[a.layout().p2.start] = Val::ONE;
        derive(&a, r, Stage::Cost);
        assert_eq!(r[a.layout().cost], Val::from_u64(30));
        assert_caught_by(BAL_POW, &a, trace);
    }

    /// With `e = 2` the squares are read from `v` (no `p2` column); with `e = 3` the cubes are
    /// `p2·v`. An understated cost is rejected by `BAL-COST` alone in both.
    #[test]
    fn neg_bal_cost_square_and_cube_understated() {
        for (e, limit) in [(2, 10), (3, 30)] {
            let a = air(mode(2, e, (0, 5), (0, limit)), 1);
            assert!(a.layout().p2.len() == if e == 3 { 2 } else { 0 });
            let mut trace = fill_trace(&a, &[3, 3], 1);
            let r = row(&a, &mut trace);
            r[a.layout().cost] = Val::from_u64(limit);
            derive(&a, r, Stage::CostBits);
            assert_caught_by(BAL_COST, &a, trace);
        }
    }

    #[test]
    fn neg_bal_cost_understated() {
        let a = air(mode(2, 1, (0, 9), (0, 10)), 1);
        let mut trace = fill_trace(&a, &[9, 9], 1);
        let r = row(&a, &mut trace);
        r[a.layout().cost] = Val::from_u64(10);
        derive(&a, r, Stage::CostBits);
        assert_caught_by(BAL_COST, &a, trace);
    }

    #[test]
    fn neg_bal_min_cost_below_min_sum() {
        let a = air(mode(2, 1, (0, 9), (5, 10)), 1);
        assert_caught_by(BAL_MIN, &a, fill_trace(&a, &[2, 2], 1));
    }

    #[test]
    fn neg_bal_max_cost_above_max_sum() {
        let a = air(mode(2, 1, (0, 9), (0, 10)), 1);
        assert_caught_by(BAL_MAX, &a, fill_trace(&a, &[5, 6], 1));
    }

    #[test]
    fn neg_bal_max_cost_above_weight() {
        let mut m = mode(2, 1, (0, 9), (0, 0));
        m.cost_from_weight = true;
        let a = air(m, 20);
        assert_caught_by(BAL_MAX, &a, fill_trace(&a, &[5, 6], 10));
    }

    /// Policy-sized value columns (`value_bits`): two decompositions of `b = bitlen(max − min)`
    /// bits, one when `max − min = 2^b − 1`, none when `max − min ≤ 1`.
    #[test]
    fn value_bits_follow_the_range() {
        let bits = |min, max| value_bits(&mode(1, 1, (min, max), (0, 1 << 30)));
        assert_eq!(bits(5, 5), (0, 0));
        assert_eq!(bits(0, 1), (0, 0));
        assert_eq!(bits(3, 4), (0, 0));
        assert_eq!(bits(0, 2), (2, 2));
        assert_eq!(bits(0, 3), (2, 0));
        assert_eq!(bits(1, 8), (3, 0));
        assert_eq!(bits(0, 5), (3, 3));
        assert_eq!(bits(0, 1000), (10, 10));
        assert_eq!(bits(0, (1 << 20) - 1), (20, 0));
        assert_eq!(bits(1, (1 << 20) - 1), (20, 20));
        let c = |cfw: bool, (min_sum, max_sum), max_weight| {
            let mut m = mode(1, 1, (0, 1), (min_sum, max_sum));
            m.cost_from_weight = cfw;
            cost_bits(&m, max_weight)
        };
        assert_eq!(c(false, (0, 15), 1), 4);
        assert_eq!(c(false, (0, 16), 1), 5);
        assert_eq!(c(false, (5, 20), 1), 4);
        assert_eq!(c(false, (3, 3), 1), 0);
        assert_eq!(c(false, (0, (1 << 62) - 1), 1), 62);
        assert_eq!(c(true, (0, 999), 50), 6);
        assert_eq!(c(true, (2, 0), MAX_CENSUS_WEIGHT), 32);
    }

    /// At every width shape: `max + 1` and `min − 1` are rejected by `BAL-RANGE` alone, and
    /// `max` and `min` prove. The cost bound is wide enough that only the range can reject.
    #[test]
    fn neg_bal_range_one_past_each_end_at_every_width() {
        let ranges = [
            (5, 5),
            (0, 1),
            (3, 4),
            (0, 2),
            (0, 3),
            (1, 8),
            (0, 5),
            (0, 255),
            (7, 1000),
            (0, (1 << 20) - 1),
            (1, (1 << 20) - 1),
        ];
        for (min, max) in ranges {
            let a = air(mode(2, 1, (min, max), (0, 1 << 22)), 1);
            honest(&a, &[min, max], 1);
            assert_caught_by(BAL_RANGE, &a, fill_trace(&a, &[max + 1, min], 1));
            if min > 0 {
                assert_caught_by(BAL_RANGE, &a, fill_trace(&a, &[max, min - 1], 1));
            }
        }
    }

    /// `max + 1` with the decomposition filled by a non-Boolean top cell, so `BAL-RANGE` holds:
    /// `BAL-BITS` alone rejects it, for one decomposition (`0..3`, `0..255`, `0..2^20−1`) and
    /// for two (`0..5`).
    #[test]
    fn neg_bal_bits_value_past_the_width() {
        for (min, max) in [(0, 3), (0, 255), (0, (1 << 20) - 1), (0, 5)] {
            let a = air(mode(1, 1, (min, max), (0, 1 << 22)), 1);
            let l = a.layout();
            let mut trace = fill_trace(&a, &[max + 1], 1);
            let r = row(&a, &mut trace);
            // v − min = max + 1 − min: the top cell carries the overflow as 2 (or more).
            let x = max + 1 - min;
            let top = l.lo_bits - 1;
            write_bits(&mut r[l.vlo.start..l.vlo.start + top], x);
            r[l.vlo.start + top] = Val::from_u64(x >> top);
            if l.hi_bits > 0 {
                // max − v = −1: one cell of −1.
                r[l.vhi.clone()].fill(Val::ZERO);
                r[l.vhi.start] = Val::NEG_ONE;
            }
            assert_caught_by(BAL_BITS, &a, trace);
        }
    }

    /// Policy-sized cost columns: cost `min_sum` and `limit` prove; `limit + 1` is rejected by
    /// `BAL-MAX` and `min_sum − 1` by `BAL-MIN`. At a span `limit − min_sum = 2^c − 1` (and 0)
    /// neither fits the other decomposition either, so the two groups reject it together.
    #[test]
    fn neg_bal_cost_one_past_each_bound_at_every_width() {
        for (min_sum, max_sum) in [(0, 15), (5, 20), (0, 16), (3, 9), (4, 4)] {
            let a = air(mode(2, 1, (0, 20), (min_sum, max_sum)), 1);
            honest(&a, &[min_sum / 2, min_sum - min_sum / 2], 1);
            honest(&a, &[max_sum / 2, max_sum - max_sum / 2], 1);
            let full = (max_sum - min_sum + 1).is_power_of_two();
            let check = |group, cost: u64| {
                let trace = fill_trace(&a, &[cost / 2, cost - cost / 2], 1);
                if full {
                    assert_caught_by_all(&[BAL_MIN, BAL_MAX], &a, trace);
                } else {
                    assert_caught_by(group, &a, trace);
                }
            };
            check(BAL_MAX, max_sum + 1);
            if min_sum > 0 {
                check(BAL_MIN, min_sum - 1);
            }
        }
    }

    /// `cost_from_weight` at the largest census weight: the cost columns are 32 bits wide, a
    /// cost equal to the weight proves and one above it is rejected by `BAL-MAX`.
    #[test]
    fn neg_bal_max_cost_from_weight_at_the_weight_cap() {
        let mut m = mode(4, 3, (0, (1 << 20) - 1), (0, 0));
        m.cost_from_weight = true;
        let a = air(m, MAX_CENSUS_WEIGHT);
        assert_eq!(a.layout().clo.len(), 32);
        // 1625³ = 4,291,015,625 ≤ 2^32 − 1 < 1626³.
        let w = 1625u64.pow(3);
        honest(&a, &[1625, 0, 0, 0], w);
        honest(&a, &[1625, 0, 0, 0], MAX_CENSUS_WEIGHT);
        assert_caught_by(BAL_MAX, &a, fill_trace(&a, &[1625, 0, 0, 1], w));
        // 1626³ needs 33 bits: neither decomposition holds it.
        assert_caught_by_all(
            &[BAL_MIN, BAL_MAX],
            &a,
            fill_trace(&a, &[1626, 0, 0, 0], MAX_CENSUS_WEIGHT),
        );
    }

    /// `unique_values` over a power-of-two range (one decomposition): a permutation of `0..3`
    /// proves and a duplicate is rejected by `BAL-UNIQ` alone.
    #[test]
    fn neg_bal_uniq_duplicate_over_a_full_range() {
        let mut m = mode(4, 2, (0, 3), (0, 36));
        m.unique_values = true;
        let a = air(m, 1);
        assert_eq!((a.layout().lo_bits, a.layout().hi_bits), (2, 0));
        honest(&a, &[3, 0, 2, 1], 1);
        assert_caught_by(BAL_UNIQ, &a, fill_trace(&a, &[3, 0, 3, 1], 1));
    }

    /// At 24 fields: a cost one above `max_value_sum` and a value above `max_value` in the last
    /// field are each rejected by their group alone.
    #[test]
    fn neg_twenty_four_fields_cost_and_range() {
        let mut m = mode(24, 2, (0, 255), (0, 24 * 100));
        m.weighted = true;
        let a = air(m, 1 << 20);
        let mut votes = [10u64; 24];
        votes[0] = 11;
        assert_eq!(
            check_ballot(&a.mode, &votes, 3, 1 << 20),
            Err(BallotError::CostAboveLimit)
        );
        assert_caught_by(BAL_MAX, &a, fill_trace(&a, &votes, 3));
        m.max_value_sum = 24 * 256 * 256;
        let a = air(m, 1 << 20);
        let mut votes = [10u64; 24];
        votes[23] = 256;
        assert_eq!(
            check_ballot(&a.mode, &votes, 3, 1 << 20),
            Err(BallotError::VoteRange)
        );
        assert_caught_by(BAL_RANGE, &a, fill_trace(&a, &votes, 3));
    }

    /// At 64 fields: a cost one above `max_value_sum` and a value above `max_value` in the last
    /// field; at 32 unique fields, a duplicate. Each is rejected by its group alone.
    #[test]
    fn neg_field_maxima_cost_range_and_duplicate() {
        let a = air(mode(64, 1, (0, 1), (0, 32)), 1);
        let mut votes = [0u64; 64];
        votes[..33].fill(1);
        assert_eq!(
            check_ballot(&a.mode, &votes, 1, 1),
            Err(BallotError::CostAboveLimit)
        );
        assert_caught_by(BAL_MAX, &a, fill_trace(&a, &votes, 1));
        let mut votes = [0u64; 64];
        votes[63] = 2;
        assert_eq!(
            check_ballot(&a.mode, &votes, 1, 1),
            Err(BallotError::VoteRange)
        );
        assert_caught_by(BAL_RANGE, &a, fill_trace(&a, &votes, 1));
        let mut m = mode(32, 1, (0, 63), (0, 32 * 63));
        m.unique_values = true;
        let a = air(m, 1);
        let mut votes: Vec<u64> = (0..32).collect();
        votes[31] = 0;
        assert_eq!(
            check_ballot(&a.mode, &votes, 1, 1),
            Err(BallotError::Duplicate)
        );
        assert_caught_by(BAL_UNIQ, &a, fill_trace(&a, &votes, 1));
    }

    /// The cheat verifies once `group` is off: `group` alone rejects it.
    fn assert_killed_by(group: &'static str, air: &BallotAir, trace: RowMajorMatrix<Val>) {
        let tuple = sent_tuple(air, &trace);
        with_disabled(&[group], || run(air, trace, tuple)).unwrap();
    }

    /// A weighted ballot whose lane packs the votes without the weight (`weight = 5`).
    fn lane_without_the_weight() -> (BallotAir, RowMajorMatrix<Val>) {
        let mut m = mode(2, 1, (0, 9), (0, 10));
        m.weighted = true;
        let a = air(m, 5);
        let mut trace = fill_trace(&a, &[1, 2], 5);
        let unweighted = a.packing.pack(&a.mode, &[1, 2], 1).unwrap();
        row(&a, &mut trace)[a.layout().lane.start] = Val::from_u64(unweighted[0]);
        (a, trace)
    }

    #[test]
    fn neg_pack_lane_weighted_lane_without_the_weight() {
        let (a, trace) = lane_without_the_weight();
        let tuple = sent_tuple(&a, &trace);
        assert_rejected(&a, &trace, &tuple, "OodEvaluationMismatch");
    }

    #[test]
    fn kill_pack_lane_weighted_lane_without_the_weight_verifies() {
        let (a, trace) = lane_without_the_weight();
        assert_killed_by(PACK_LANE, &a, trace);
    }

    fn lane_not_packing() -> (BallotAir, RowMajorMatrix<Val>) {
        let a = air(mode(2, 1, (0, 9), (0, 10)), 1);
        let mut trace = fill_trace(&a, &[1, 2], 1);
        row(&a, &mut trace)[a.layout().lane.start] += Val::ONE;
        (a, trace)
    }

    #[test]
    fn neg_pack_lane_not_packing() {
        let (a, trace) = lane_not_packing();
        let tuple = sent_tuple(&a, &trace);
        assert_rejected(&a, &trace, &tuple, "OodEvaluationMismatch");
    }

    #[test]
    fn kill_pack_lane_not_packing_verifies() {
        let (a, trace) = lane_not_packing();
        assert_killed_by(PACK_LANE, &a, trace);
    }

    #[test]
    fn neg_pack_lane_weighted_moves_a_vote() {
        let mut m = mode(2, 1, (0, 9), (0, 10));
        m.weighted = true;
        let a = air(m, 5);
        let mut trace = fill_trace(&a, &[1, 2], 5);
        // Lane says (2, 1)·5 instead of (1, 2)·5.
        let swapped = a.packing.pack(&a.mode, &[2, 1], 5).unwrap();
        row(&a, &mut trace)[a.layout().lane.start] = Val::from_u64(swapped[0]);
        assert_caught_by(PACK_LANE, &a, trace);
    }

    #[test]
    fn neg_bus_ballot_lane_differs_from_receiver() {
        let a = air(mode(2, 1, (0, 9), (0, 10)), 3);
        let trace = ballot_trace(&a, &[1, 2], 3).unwrap();
        let mut tuple = sent_tuple(&a, &trace);
        tuple[2] += 1;
        assert_rejected(&a, &trace, &tuple, "Lookup");
        let mut tuple = sent_tuple(&a, &trace);
        tuple[1] -= 1;
        assert_rejected(&a, &trace, &tuple, "Lookup");
    }

    #[test]
    fn kill_bus_ballot_lane_differs_from_receiver_verifies() {
        let a = air(mode(2, 1, (0, 9), (0, 10)), 3);
        let trace = ballot_trace(&a, &[1, 2], 3).unwrap();
        let mut tuple = sent_tuple(&a, &trace);
        tuple[2] += 1;
        with_disabled(&[BUS_BALLOT], || run(&a, trace, tuple)).unwrap();
    }

    /// On T_ballot, its published terminal hides the `ballot_out` sum with the ring on,
    /// and equals the recomputation from public challenges with the ring off.
    #[test]
    fn ac9b_ballot_terminal_masked() {
        let mut m = mode(4, 2, (0, 7), (0, 100));
        m.weighted = true;
        let a = air(m, 9);
        let trace = ballot_trace(&a, &[7, 0, 3, 5], 9).unwrap();
        let tuple = sent_tuple(&a, &trace);
        let (airs, traces) = batch(&a, trace, tuple);
        let terminal = |p: &Proved, i: usize| p.proof.lookup_terminals[i].map(|t| t.0);
        let unmasked = |p: &Proved, i: usize| {
            let pvs = vec![vec![]; airs.len()];
            unmasked_terminal(&airs, i, &p.traces, &pvs, &p.proof, &p.pd.common)
        };

        let on = prove_verify(&airs, traces.clone(), Some(&RingValues::seeded(2, 11))).unwrap();
        for i in 0..airs.len() {
            assert!(unmasked(&on, i).is_some(), "table {i}");
            assert_ne!(unmasked(&on, i), terminal(&on, i), "table {i}");
        }
        with_ring_disabled(|| {
            let off = prove_verify(&airs, traces, None).unwrap();
            for i in 0..airs.len() {
                assert!(unmasked(&off, i).is_some(), "table {i}");
                assert_eq!(unmasked(&off, i), terminal(&off, i), "table {i}");
            }
        });
    }
}
