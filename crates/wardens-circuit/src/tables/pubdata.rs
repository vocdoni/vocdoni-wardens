//! Per-ballot public-data tables of L1/L2 (STATEMENT.md §R-MLDSA, §SPONGE, §Levels): their
//! preprocessed columns hold `c`, `w1` and `c̃` as the verifier rebuilds them from the proof's
//! extras, so the preprocessed commitment binds the tables to those public values. Main = ring
//! columns only.

use ballot::keccak_ref::Sponge;
use ballot::mldsa_ref::{C_TILDE_LEN, K, MldsaError, N, SIB_BLOCK, sample_in_ball_block};
use p3_air::WindowAccess;
use p3_field::{Field, PrimeCharacteristicRing};
use p3_lookup::{Count, InteractionBuilder};
use p3_matrix::dense::RowMajorMatrix;

use crate::bus::{C_COEF_BUS, CTILDE_BUS, TAG_C, TAG_CT, TAG_W1, W1_BUS};
use crate::config::MIN_TABLE_HEIGHT;
use crate::groups;

pub const PUB_C: &str = "PUB-C";
pub const PUB_W1: &str = "PUB-W1";
pub const PUB_CT: &str = "PUB-CT";

pub const PUBC_HEIGHT: usize = N;
/// `(TAG_C + m, c[m])`.
pub const PUBC_PRE_WIDTH: usize = 2;
/// 16-bit limbs of `w1Encode(w1)`: four 4-bit coefficients each.
pub const W1_LIMBS: usize = K * N / 4;
pub const PUBW1_HEIGHT: usize = W1_LIMBS.next_power_of_two();
/// `(tag, limb, used)`.
pub const PUBW1_PRE_WIDTH: usize = 3;
pub const PUBCT_HEIGHT: usize = MIN_TABLE_HEIGHT;
/// `(TAG_CT + ℓ, limb0..3, used)`.
pub const PUBCT_PRE_WIDTH: usize = 6;

/// `c = SampleInBall(c_tilde)` from the first SHAKE256 squeeze block; `Exhausted` if it needs
/// more (the statement fixes one block, spec R-MLDSA).
pub fn challenge(c_tilde: &[u8; C_TILDE_LEN]) -> Result<[i8; N], MldsaError> {
    let mut xof = Sponge::shake256();
    xof.absorb(c_tilde);
    let mut block = [0u8; SIB_BLOCK];
    xof.squeeze(&mut block);
    sample_in_ball_block(&block).map(|(c, _)| c)
}

/// `limb[64·i + g] = Σ_{u<4} w1[i][4g+u]·16^u`: bytes `2g`, `2g+1` of polynomial `i` in
/// w1Encode, little-endian.
pub fn w1_limbs(w1: &[[u8; N]; K]) -> Box<[u64; W1_LIMBS]> {
    let mut limbs = Box::new([0u64; W1_LIMBS]);
    for (out, poly) in limbs.as_chunks_mut::<{ N / 4 }>().0.iter_mut().zip(w1) {
        for (limb, nibbles) in out.iter_mut().zip(poly.as_chunks::<4>().0) {
            *limb = (nibbles.iter().rev()).fold(0, |acc, &x| 16 * acc + u64::from(x & 15));
        }
    }
    limbs
}

/// PubC: sends `(TAG_C + m, c[m])` on `c_coef` once per row (row `m`), constant count.
#[derive(Clone, Debug)]
pub struct PubCAir {
    c: Box<[i64; N]>,
}

impl PubCAir {
    pub fn new(c: &[i8; N]) -> Self {
        Self {
            c: Box::new(c.map(i64::from)),
        }
    }

    /// Any coefficients, for tests that play a verifier fed by the prover's trace.
    #[cfg(test)]
    pub(crate) fn from_coeffs(c: [i64; N]) -> Self {
        Self { c: Box::new(c) }
    }

    pub(crate) fn preprocessed<F: Field>(&self) -> RowMajorMatrix<F> {
        let values = (self.c.iter().enumerate())
            .flat_map(|(m, &c)| [F::from_u32(TAG_C + m as u32), F::from_i64(c)])
            .collect();
        RowMajorMatrix::new(values, PUBC_PRE_WIDTH)
    }

    pub(crate) fn eval<AB: InteractionBuilder>(&self, b: &mut AB) {
        let pre: Vec<AB::Var> = b.preprocessed().current_slice().to_vec();
        let (Some(&tag), Some(&c)) = (pre.first(), pre.get(1)) else {
            b.assert_zero(AB::Expr::ONE);
            return;
        };
        if groups::on(PUB_C) {
            b.push_interaction(C_COEF_BUS, [tag, c], 1);
        }
    }
}

/// PubW1: receives the 384 limbs `(TAG_W1 + 64·i + g, limb)` on `w1`, count `−used`.
#[derive(Clone, Debug)]
pub struct PubW1Air {
    limbs: Box<[u64; W1_LIMBS]>,
}

impl PubW1Air {
    pub fn new(w1: &[[u8; N]; K]) -> Self {
        Self {
            limbs: w1_limbs(w1),
        }
    }

    /// Any limbs, for tests that play a verifier fed by the prover's trace.
    #[cfg(test)]
    pub(crate) fn from_limbs(limbs: Box<[u64; W1_LIMBS]>) -> Self {
        Self { limbs }
    }

    pub(crate) fn preprocessed<F: Field>(&self) -> RowMajorMatrix<F> {
        let mut m =
            RowMajorMatrix::new(F::zero_vec(PUBW1_HEIGHT * PUBW1_PRE_WIDTH), PUBW1_PRE_WIDTH);
        for ((r, row), &limb) in m
            .values
            .as_chunks_mut::<PUBW1_PRE_WIDTH>()
            .0
            .iter_mut()
            .enumerate()
            .zip(self.limbs.iter())
        {
            row.copy_from_slice(&[F::from_u32(TAG_W1 + r as u32), F::from_u64(limb), F::ONE]);
        }
        m
    }

    pub(crate) fn eval<AB: InteractionBuilder>(&self, b: &mut AB) {
        let pre: Vec<AB::Var> = b.preprocessed().current_slice().to_vec();
        let (Some(&tag), Some(&limb), Some(&used)) = (pre.first(), pre.get(1), pre.get(2)) else {
            b.assert_zero(AB::Expr::ONE);
            return;
        };
        if groups::on(PUB_W1) {
            b.push_interaction(W1_BUS, [tag, limb], -Count::bounded(used.into(), 1));
        }
    }
}

/// PubCt: receives the six lanes `(TAG_CT + ℓ, limb0..3)` of `c̃` on `ctilde`, count `−used`.
#[derive(Clone, Debug)]
pub struct PubCtAir {
    c_tilde: [u8; C_TILDE_LEN],
}

impl PubCtAir {
    pub fn new(c_tilde: &[u8; C_TILDE_LEN]) -> Self {
        Self { c_tilde: *c_tilde }
    }

    pub(crate) fn preprocessed<F: Field>(&self) -> RowMajorMatrix<F> {
        let mut m =
            RowMajorMatrix::new(F::zero_vec(PUBCT_HEIGHT * PUBCT_PRE_WIDTH), PUBCT_PRE_WIDTH);
        let rows = m.values.as_chunks_mut::<PUBCT_PRE_WIDTH>().0.iter_mut();
        for ((l, row), lane) in rows.enumerate().zip(self.c_tilde.as_chunks::<8>().0) {
            row[0] = F::from_u32(TAG_CT + l as u32);
            for (cell, limb) in row[1..5].iter_mut().zip(lane.as_chunks::<2>().0) {
                *cell = F::from_u16(u16::from_le_bytes(*limb));
            }
            row[5] = F::ONE;
        }
        m
    }

    pub(crate) fn eval<AB: InteractionBuilder>(&self, b: &mut AB) {
        let pre: Vec<AB::Var> = b.preprocessed().current_slice().to_vec();
        let (Some(fields), Some(&used)) = (pre.get(..5), pre.get(5)) else {
            b.assert_zero(AB::Expr::ONE);
            return;
        };
        if groups::on(PUB_CT) {
            let fields = fields.to_vec();
            b.push_interaction(CTILDE_BUS, fields, -Count::bounded(used.into(), 1));
        }
    }
}

#[cfg(test)]
mod tests {
    use ballot::mldsa_ref::w1_encode;

    use super::*;

    #[test]
    fn w1_limbs_are_the_w1encode_bytes() {
        let mut w1 = [[0u8; N]; K];
        for (i, poly) in w1.iter_mut().enumerate() {
            for (m, x) in poly.iter_mut().enumerate() {
                *x = ((7 * i + 3 * m + m / 5) % 16) as u8;
            }
        }
        let enc = w1_encode(&w1);
        let limbs = w1_limbs(&w1);
        for (limb, bytes) in limbs.iter().zip(enc.as_chunks::<2>().0) {
            assert_eq!(*limb, u64::from(u16::from_le_bytes(*bytes)));
        }
    }
}
