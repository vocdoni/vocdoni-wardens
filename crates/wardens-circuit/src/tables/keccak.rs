//! T_keccak (STATEMENT.md §KECCAK): the upstream `KeccakAir`, unmodified, one permutation per 24
//! rows. On the final round row of each used permutation (`kexp`) it sends the 25 input and 25
//! output lanes on `keccak`, tagged with the permutation index `kperm` the verifier fixes.

use p3_air::{Air, BaseAir, WindowAccess};
use p3_field::{Field, PrimeCharacteristicRing};
use p3_keccak_air::{
    KeccakAir, KeccakCols, NUM_KECCAK_COLS, NUM_ROUNDS, U64_LIMBS, generate_trace_rows,
};
use p3_lookup::{Count, InteractionBuilder};
use p3_matrix::dense::RowMajorMatrix;
use p3_uni_stark::SubAirBuilder;
use wardens_protocol::params::MAX_NU;

use crate::blind::RING_MAIN;
use crate::bus::{KECCAK_BUS, TAG_KECCAK};
use crate::config::{MIN_TABLE_HEIGHT, Val};
use crate::groups;

pub const KEC_AIR: &str = "KEC-AIR";
pub const KEC_SEND: &str = "KEC-SEND";

pub const KECCAK_WIDTH: usize = NUM_KECCAK_COLS;
/// Own preprocessed columns: `kperm`, `kexp`.
pub const KECCAK_PRE_WIDTH: usize = 2;
/// One stream permutation per warden: `ν` at the largest warden count.
pub const MAX_PERMS: usize = MAX_NU as usize;

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum KeccakError {
    #[error("permutation count out of range")]
    Perms,
    #[error("permutation inputs do not match the statement")]
    Inputs,
}

/// The permutation table of one statement; every permutation is exported.
#[derive(Clone, Debug)]
pub struct KeccakTable {
    perms: usize,
}

impl KeccakTable {
    /// `perms` in `1..=MAX_PERMS`.
    pub fn new(perms: usize) -> Result<Self, KeccakError> {
        if perms == 0 || perms > MAX_PERMS {
            return Err(KeccakError::Perms);
        }
        Ok(Self { perms })
    }

    /// Any positive permutation count: for statements outside the ballot circuit (the warden
    /// tally proof), whose permutation count grows with its ballots.
    pub fn with_perms(perms: usize) -> Result<Self, KeccakError> {
        if perms == 0 {
            return Err(KeccakError::Perms);
        }
        Ok(Self { perms })
    }

    /// A power of two of at least the ZK minimum, fixed by the permutation count alone.
    pub fn height(&self) -> usize {
        (NUM_ROUNDS * self.perms)
            .next_power_of_two()
            .max(MIN_TABLE_HEIGHT)
    }

    pub fn perms(&self) -> usize {
        self.perms
    }

    /// `kperm = r / 24`; `kexp` on the final round row of every permutation.
    pub fn preprocessed<F: Field>(&self) -> RowMajorMatrix<F> {
        let values = (0..self.height())
            .flat_map(|r| {
                let p = r / NUM_ROUNDS;
                let last = r % NUM_ROUNDS == NUM_ROUNDS - 1;
                [F::from_usize(p), F::from_bool(last && p < self.perms)]
            })
            .collect();
        RowMajorMatrix::new(values, KECCAK_PRE_WIDTH)
    }

    pub fn main_next_row_columns() -> Vec<usize> {
        <KeccakAir as BaseAir<Val>>::main_next_row_columns(&KeccakAir {})
    }

    pub fn max_constraint_degree() -> Option<usize> {
        <KeccakAir as BaseAir<Val>>::max_constraint_degree(&KeccakAir {})
    }

    pub fn eval<AB: InteractionBuilder>(&self, b: &mut AB) {
        if groups::on(KEC_AIR) {
            let mut sub = SubAirBuilder::<AB, KeccakAir, AB::Var>::new(b, 0..NUM_KECCAK_COLS);
            KeccakAir {}.eval(&mut sub);
        }
        if !groups::on(KEC_SEND) {
            return;
        }
        let local: Vec<AB::Var> = b.main().current_slice().to_vec();
        let pre: Vec<AB::Var> = b.preprocessed().current_slice().to_vec();
        let (Some(cols), Some(&kperm), Some(&kexp)) =
            (local.get(..NUM_KECCAK_COLS), pre.first(), pre.get(1))
        else {
            // Unreachable: every builder sizes the window from `width()`. Fail closed anyway.
            b.assert_zero(AB::Expr::ONE);
            return;
        };
        let cols: &KeccakCols<AB::Var> = core::borrow::Borrow::borrow(cols);
        for y in 0..5 {
            for x in 0..5 {
                let lane = (x + 5 * y) as u32;
                let tag = |io: u32| {
                    AB::Expr::from_u32(TAG_KECCAK + 2 * lane + io)
                        + kperm.into() * AB::Expr::from_u32(64)
                };
                let input = cols.preimage[y][x].map(Into::into);
                let output: [AB::Expr; U64_LIMBS] =
                    core::array::from_fn(|l| cols.a_prime_prime_prime(y, x, l).into());
                for (io, limbs) in [(0, input), (1, output)] {
                    let fields = core::iter::once(tag(io)).chain(limbs);
                    b.push_interaction(KECCAK_BUS, fields, Count::bounded(kexp.into(), 1));
                }
            }
        }
    }
}

/// Full-width trace of `Table::Keccak` (zero ring columns) for exactly `t.perms()` inputs.
pub fn keccak_trace(
    t: &KeccakTable,
    inputs: &[[u64; 25]],
) -> Result<RowMajorMatrix<Val>, KeccakError> {
    if inputs.len() != t.perms {
        return Err(KeccakError::Inputs);
    }
    Ok(fill_keccak(inputs, t.height()))
}

/// Rows of `inputs`, then all-zero permutations up to `height` rows; no shape check.
/// `padded` holds `K_i` and shares and is moved into upstream `generate_trace_rows`, which
/// drops it unwiped; no upstream API borrows, so this copy is not zeroized.
pub fn fill_keccak(inputs: &[[u64; 25]], height: usize) -> RowMajorMatrix<Val> {
    let mut padded = inputs.to_vec();
    padded.resize((height / NUM_ROUNDS).max(inputs.len()), [0; 25]);
    let mut inner = generate_trace_rows::<Val>(padded, 0);
    let width = KECCAK_WIDTH + RING_MAIN;
    let mut t = RowMajorMatrix::new(Val::zero_vec(height * width), width);
    for (dst, src) in
        (t.values.chunks_exact_mut(width)).zip(inner.values.as_chunks::<KECCAK_WIDTH>().0)
    {
        dst[..KECCAK_WIDTH].copy_from_slice(src);
    }
    inner.values.fill(Val::ZERO);
    core::hint::black_box(&inner.values);
    t
}

#[cfg(test)]
mod tests {
    use p3_air::symbolic::AirLayout;
    use p3_field::PrimeField64;
    use p3_lookup::InteractionSymbolicBuilder;

    use super::*;
    use crate::config::Challenge;
    use crate::tables::Table;
    use crate::tables::tmss::KEC_RECV;
    use crate::tables::tmss::testkit::{Case, assert_bus_caught, assert_caught_by, honest_case};

    #[test]
    fn shape_and_lookup_columns() {
        assert_eq!(KeccakTable::new(0).err(), Some(KeccakError::Perms));
        assert_eq!(
            KeccakTable::new(MAX_PERMS + 1).err(),
            Some(KeccakError::Perms)
        );
        let t = KeccakTable::new(5).unwrap();
        assert_eq!(
            keccak_trace(&t, &[[0; 25]; 4]).err(),
            Some(KeccakError::Inputs)
        );
        let t = Table::Keccak(t);
        let sym = InteractionSymbolicBuilder::<Val, Challenge>::from_air(
            &t,
            AirLayout::from_air::<Val>(&t),
        );
        let max = (sym.base_constraints().iter())
            .map(|c| c.degree_multiple())
            .max();
        assert_eq!(max, Some(3));
        // 50 sends and the ring pair: 52 fraction columns and one accumulator, i.e. 53
        // extension columns (106 base columns) of LogUp aux trace.
        assert_eq!(sym.global_interactions().len(), 52);
    }

    #[test]
    fn exported_rows_are_final_rounds_of_used_permutations() {
        let t = KeccakTable::new(7).unwrap();
        let pre = t.preprocessed::<Val>();
        let kexp: Vec<usize> = (0..t.height())
            .filter(|&r| pre.values[r * KECCAK_PRE_WIDTH + 1] == Val::ONE)
            .collect();
        let want: Vec<usize> = (0..7).map(|p| 24 * p + 23).collect();
        assert_eq!(kexp, want);
    }

    /// One permutation per warden: 128 rows up to ν = 5, 256 up to 10 and 512 up to 16.
    #[test]
    fn height_follows_permutation_count() {
        for (perms, height) in [
            (1, 128),
            (5, 128),
            (6, 256),
            (10, 256),
            (11, 512),
            (16, 512),
        ] {
            assert_eq!(KeccakTable::new(perms).unwrap().height(), height, "{perms}");
        }
        assert_eq!(KeccakTable::new(0).err(), Some(KeccakError::Perms));
        assert_eq!(KeccakTable::new(17).err(), Some(KeccakError::Perms));
        assert_eq!(KeccakTable::with_perms(0).err(), Some(KeccakError::Perms));
        let t = KeccakTable::with_perms(4098).unwrap();
        assert_eq!((t.height(), t.perms()), (131_072, 4098));
        let kexp = t
            .preprocessed::<Val>()
            .values
            .chunks(KECCAK_PRE_WIDTH)
            .filter(|r| r[1] == Val::ONE)
            .count();
        assert_eq!(kexp, 4098);
    }

    /// One output bit of lane 24 (capacity, read by no mask or commitment) forged in T_keccak
    /// and in T_tmss alike: the bus balances, so only the upstream permutation constraints see it.
    #[test]
    fn neg_kec_air_forged_output() {
        let mut c: Case = honest_case(3, 2, 2);
        let r = c.row_of(2);
        let w = c.keccak.width;
        let row = r * NUM_ROUNDS + NUM_ROUNDS - 1;
        let cols: &mut KeccakCols<Val> = core::borrow::BorrowMut::borrow_mut(
            &mut c.keccak.values[row * w..row * w + NUM_KECCAK_COLS],
        );
        let cell = &mut cols.a_prime_prime[4][4][0];
        *cell = Val::from_u64(cell.as_canonical_u64() ^ 1);
        let col = c.air.layout().out + 4 * 24;
        let x = c.get(r, col) ^ 1;
        c.tmss_row(r)[col] = Val::from_u64(x);
        assert_caught_by(KEC_AIR, &c);
    }

    /// T_keccak proves two permutations in swapped order: its tags come from the verifier's
    /// `kperm`, so T_tmss's inputs and outputs no longer match.
    #[test]
    fn neg_kec_send_perms_swapped() {
        let mut c: Case = honest_case(3, 2, 2);
        let mut swapped = c.keccak_inputs();
        swapped.swap(0, 2);
        c.keccak = fill_keccak(&swapped, c.kec.height());
        assert_bus_caught(&[KEC_SEND, KEC_RECV], &c);
    }
}
