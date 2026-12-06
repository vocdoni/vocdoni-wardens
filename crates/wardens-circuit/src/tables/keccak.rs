//! T_keccak (STATEMENT.md §KECCAK): the upstream `KeccakAir`, unmodified, one permutation per 24
//! rows. On the final round row of each used permutation (`kexp`) it sends the 25 input and 25
//! output lanes on `keccak`, tagged with the permutation index `kperm` the verifier fixes.

use core::ops::Range;

use p3_air::{Air, BaseAir, WindowAccess};
use p3_field::{Field, PrimeCharacteristicRing};
use p3_keccak_air::{
    KeccakAir, KeccakCols, NUM_KECCAK_COLS, NUM_ROUNDS, U64_LIMBS, generate_trace_rows,
};
use p3_lookup::{Count, InteractionBuilder};
use p3_matrix::dense::RowMajorMatrix;
use p3_uni_stark::SubAirBuilder;

use crate::blind::RING_MAIN;
use crate::bus::{KECCAK_BUS, TAG_KECCAK};
use crate::config::{MIN_TABLE_HEIGHT, Val};
use crate::groups;
use crate::tables::sponge::SpongeError;

pub const KEC_AIR: &str = "KEC-AIR";
pub const KEC_SEND: &str = "KEC-SEND";

pub const KECCAK_WIDTH: usize = NUM_KECCAK_COLS;
/// Own preprocessed columns: `kperm`, `kexp`.
pub const KECCAK_PRE_WIDTH: usize = 2;
/// `10 + ν + 2` at the largest warden count, ν = 16.
pub const MAX_PERMS: usize = 28;

/// The permutation table of one statement; permutations `export` are exported.
#[derive(Clone, Debug)]
pub struct KeccakTable {
    perms: usize,
    export: Range<usize>,
}

impl KeccakTable {
    /// `perms` in `1..=MAX_PERMS`; every permutation is exported.
    pub fn new(perms: usize) -> Result<Self, SpongeError> {
        if perms == 0 || perms > MAX_PERMS {
            return Err(SpongeError::Perms);
        }
        Ok(Self {
            perms,
            export: 0..perms,
        })
    }

    /// Any positive permutation count, every one exported: for statements outside the ballot
    /// circuit (the warden tally proof), whose permutation count grows with its ballots.
    pub fn with_perms(perms: usize) -> Result<Self, SpongeError> {
        if perms == 0 {
            return Err(SpongeError::Perms);
        }
        Ok(Self {
            perms,
            export: 0..perms,
        })
    }

    /// Test-only: export just `export`, a sub-range of `0..perms`.
    #[cfg(test)]
    pub(crate) fn exporting(perms: usize, export: Range<usize>) -> Result<Self, SpongeError> {
        if export.end > perms {
            return Err(SpongeError::Perms);
        }
        Ok(Self {
            export,
            ..Self::new(perms)?
        })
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

    /// `kperm = r / 24`; `kexp` on the final round row of every exported permutation.
    pub fn preprocessed<F: Field>(&self) -> RowMajorMatrix<F> {
        let values = (0..self.height())
            .flat_map(|r| {
                let p = r / NUM_ROUNDS;
                let last = r % NUM_ROUNDS == NUM_ROUNDS - 1;
                [
                    F::from_usize(p),
                    F::from_bool(last && self.export.contains(&p)),
                ]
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
) -> Result<RowMajorMatrix<Val>, SpongeError> {
    if inputs.len() != t.perms {
        return Err(SpongeError::Inputs);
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
    use p3_lookup::InteractionSymbolicBuilder;

    use super::*;
    use crate::config::Challenge;
    use crate::tables::Table;
    use crate::tables::sponge::testkit::{Case, assert_bus_caught, assert_caught_by, honest};
    use crate::tables::sponge::{PERM_SIB, SPG_KIN, SPG_KOUT, SPONGE_PERMS};

    #[test]
    fn shape_and_lookup_columns() {
        assert_eq!(KeccakTable::new(0).err(), Some(SpongeError::Perms));
        assert_eq!(
            KeccakTable::new(MAX_PERMS + 1).err(),
            Some(SpongeError::Perms)
        );
        let t = KeccakTable::new(SPONGE_PERMS).unwrap();
        assert_eq!(
            keccak_trace(&t, &[[0; 25]; 8]).err(),
            Some(SpongeError::Inputs)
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
        let t = KeccakTable::new(SPONGE_PERMS).unwrap();
        let pre = t.preprocessed::<Val>();
        let kexp: Vec<usize> = (0..t.height())
            .filter(|&r| pre.values[r * KECCAK_PRE_WIDTH + 1] == Val::ONE)
            .collect();
        let want: Vec<usize> = (0..SPONGE_PERMS).map(|p| 24 * p + 23).collect();
        assert_eq!(kexp, want);
    }

    #[test]
    fn height_follows_permutation_count() {
        for (perms, height) in [
            (9, 256),
            (10, 256),
            (11, 512),
            (21, 512),
            (22, 1024),
            (28, 1024),
        ] {
            assert_eq!(KeccakTable::new(perms).unwrap().height(), height, "{perms}");
        }
        assert_eq!(KeccakTable::new(0).err(), Some(SpongeError::Perms));
        assert_eq!(KeccakTable::new(29).err(), Some(SpongeError::Perms));
        assert_eq!(KeccakTable::with_perms(0).err(), Some(SpongeError::Perms));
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

    #[test]
    fn exporting_marks_only_the_range() {
        let t = KeccakTable::exporting(12, 10..12).unwrap();
        let pre = t.preprocessed::<Val>();
        let kexp: Vec<usize> = (0..t.height())
            .filter(|&r| pre.values[r * KECCAK_PRE_WIDTH + 1] == Val::ONE)
            .collect();
        assert_eq!(kexp, [263, 287]);
        assert_eq!(
            KeccakTable::exporting(12, 10..13).err(),
            Some(SpongeError::Perms)
        );
    }

    /// One output bit forged in T_keccak and in T_sponge alike: the bus balances, so only the
    /// upstream permutation constraints see it.
    #[test]
    fn neg_kec_air_forged_output() {
        let mut c: Case = honest();
        let (p, lane) = (PERM_SIB, 24);
        c.flip_keccak_output_bit(p, lane);
        c.flip_out_bit(lane, p, 0);
        assert_caught_by(KEC_AIR, &c);
    }

    /// T_keccak proves two permutations in swapped order: its tags come from the verifier's
    /// `kperm`, so the sponge's inputs and outputs no longer match.
    #[test]
    fn neg_kec_send_perms_swapped() {
        let mut c: Case = honest();
        let mut swapped = c.inputs.clone();
        swapped.swap(3, 4);
        c.keccak = fill_keccak(&swapped, KeccakTable::new(SPONGE_PERMS).unwrap().height());
        assert_bus_caught(&[KEC_SEND, SPG_KIN, SPG_KOUT], &c);
    }
}
