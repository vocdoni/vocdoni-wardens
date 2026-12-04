//! T_poly (STATEMENT.md §R-MLDSA): the lattice core of ML-DSA-65 verification,
//! `w1 = UseHint(h, A·z − c·t1·2^13)` with `‖z‖∞ ≤ 524091` and `Σh ≤ 55`. Row `r` holds
//! coefficient `m = 255 − r` of every polynomial. The identity over `Z[X]/(X^256 + 1)` is checked
//! by 1536 accumulators that evaluate it at the 256 roots of `X^256 + 1` (F10); the AIR constants
//! `Â`, `T̂` come from the election's CSP key, which the verifier trusts, never from a proof.

use std::sync::Arc;

use ballot::cspvk::CspVk;
use ballot::mldsa_ref::{ALPHA, GAMMA2, K, L, MldsaWitness, N, OMEGA, Q, QUOT_BOUND, Z_BOUND};
use p3_air::{AirBuilder, WindowAccess};
use p3_field::{Field, PrimeCharacteristicRing, PrimeField64};
use p3_lookup::{Count, InteractionBuilder};
use p3_matrix::dense::RowMajorMatrix;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::blind::RING_MAIN;
use crate::bus::{C_COEF_BUS, TAG_C, TAG_W1, W1_BUS};
use crate::config::Val;
use crate::groups;

pub const POLY_BITS: &str = "POLY-BITS";
pub const POLY_ZR: &str = "POLY-ZR";
pub const POLY_C: &str = "POLY-C";
pub const POLY_DEC: &str = "POLY-DEC";
pub const POLY_QR: &str = "POLY-QR";
pub const POLY_HINT: &str = "POLY-HINT";
pub const POLY_HSUM: &str = "POLY-HSUM";
pub const POLY_W1: &str = "POLY-W1";
pub const POLY_ACC: &str = "POLY-ACC";

pub const POLY_HEIGHT: usize = N;

const ZBITS: usize = 20;
const MBITS: usize = 18;
const QBITS: usize = 31;
const NBITS: usize = 4;
const HSBITS: usize = 6;
/// `2·Z_BOUND`: `z + Z_BOUND` and `2·Z_BOUND − (z + Z_BOUND)` both in 20 bits iff `|z| ≤ Z_BOUND`.
const Z_SPAN: i64 = 2 * Z_BOUND;
/// `Q` is stored as `Q + 2^30` in 31 bits, so `Q ∈ [−2^30, 2^30)`.
const Q_OFFSET: i64 = 1 << 30;
const _: () = assert!(Z_SPAN < 1 << ZBITS && GAMMA2 < 1 << MBITS && QUOT_BOUND < Q_OFFSET);
const _: () = assert!(OMEGA < 1 << HSBITS && K * N < 1 << 16);

// Main columns.
const ZB: usize = 0;
const ZS: usize = ZB + L * ZBITS;
const Z: usize = ZS + L * ZBITS;
const C: usize = Z + L;
/// Start of the 85-column block of each `w1_i`.
const BLK: usize = C + 1;
// Offsets inside a block.
const R1B: usize = 0;
const MB: usize = R1B + NBITS;
const SB: usize = MB + MBITS;
const NEG: usize = SB + MBITS;
const ZINV: usize = NEG + 1;
const POS: usize = ZINV + 1;
const SINV: usize = POS + 1;
const ZQ: usize = SINV + 1;
const R0: usize = ZQ + 1;
const QB: usize = R0 + 1;
const H: usize = QB + QBITS;
const DD: usize = H + 1;
const WB: usize = DD + 1;
const W: usize = WB + NBITS;
const U: usize = W + 1;
const BLOCK: usize = U + 1;
const HSUM: usize = BLK + K * BLOCK;
const HS: usize = HSUM + 1;
const ACC: usize = HS + HSBITS;
pub const POLY_WIDTH: usize = ACC + K * N;

const fn at(i: usize, off: usize) -> usize {
    BLK + i * BLOCK + off
}

const fn acc(i: usize, k: usize) -> usize {
    ACC + i * N + k
}

// Preprocessed columns.
const MTAG: usize = 0;
const GSTART_NEXT: usize = 1;
const LEND: usize = 2;
const LIDX: usize = 3;
pub const POLY_PRE_WIDTH: usize = 4;

/// The lattice table of one election: its constants are the CSP key's evaluations at the roots.
#[derive(Clone, Debug)]
pub struct PolyAir {
    vk: Arc<CspVk>,
}

impl PolyAir {
    pub fn new(vk: Arc<CspVk>) -> Self {
        Self { vk }
    }

    pub fn vk(&self) -> &Arc<CspVk> {
        &self.vk
    }

    /// `Â[i][j][k]`, `T̂[i][k]` and `w_k`, or `None` for a key with wrong table lengths.
    fn constants(&self) -> Option<(&[u64], &[u64], &[u64; N])> {
        let v = &*self.vk;
        (v.a_eval.len() == K * L * N && v.t_eval.len() == K * N).then_some((
            &v.a_eval[..],
            &v.t_eval[..],
            &v.roots,
        ))
    }

    pub(crate) fn eval<AB: InteractionBuilder>(&self, b: &mut AB) {
        let main = b.main();
        let local: Vec<AB::Var> = main.current_slice().to_vec();
        let next: Vec<AB::Var> = main.next_slice().to_vec();
        let pre: Vec<AB::Var> = b.preprocessed().current_slice().to_vec();
        let consts = self.constants();
        let Some((a_eval, t_eval, roots)) = consts.filter(|_| {
            local.len() >= POLY_WIDTH && next.len() >= POLY_WIDTH && pre.len() >= POLY_PRE_WIDTH
        }) else {
            // Unreachable: windows are sized from the AIR and CspVk builds full tables.
            b.assert_zero(AB::Expr::ONE);
            return;
        };
        let f = |x: u64| AB::F::from_u64(x);
        let k = |x: u64| AB::Expr::from_u64(x);
        let bits = |row: &[AB::Var], start: usize, n: usize| -> AB::Expr {
            (0..n).map(|t| row[start + t].into() * f(1 << t)).sum()
        };
        let col = |row: &[AB::Var], c: usize| -> AB::Expr { row[c].into() };
        let c: AB::Expr = col(&local, C);
        let w1 = |row: &[AB::Var], i: usize| bits(row, at(i, WB), NBITS);

        if groups::on(POLY_BITS) {
            for i in 0..K {
                for x in (at(i, R1B)..at(i, R1B) + NBITS)
                    .chain(at(i, WB)..at(i, WB) + NBITS)
                    .chain([at(i, NEG), at(i, H), at(i, POS)])
                {
                    b.assert_bool(local[x]);
                }
            }
        }
        if groups::on(POLY_ZR) {
            for &x in &local[ZB..Z] {
                b.assert_bool(x);
            }
            for j in 0..L {
                let zv = bits(&local, ZB + j * ZBITS, ZBITS);
                b.assert_eq(col(&local, Z + j), zv.clone() - k(Z_BOUND as u64));
                b.assert_eq(k(Z_SPAN as u64) - zv, bits(&local, ZS + j * ZBITS, ZBITS));
            }
        }
        if groups::on(POLY_C) {
            b.push_interaction(C_COEF_BUS, [col(&pre, MTAG), c.clone()], -1);
            b.assert_zero(c.clone() * (c.clone() - AB::Expr::ONE) * (c.clone() + AB::Expr::ONE));
        }
        for i in 0..K {
            let r1 = bits(&local, at(i, R1B), NBITS);
            let mag = bits(&local, at(i, MB), MBITS);
            let s = bits(&local, at(i, SB), MBITS);
            let [neg, zinv, pos, sinv, zq, r0] =
                [NEG, ZINV, POS, SINV, ZQ, R0].map(|o| col(&local, at(i, o)));
            if groups::on(POLY_DEC) {
                for &x in &local[at(i, MB)..at(i, NEG)] {
                    b.assert_bool(x);
                }
                let mz = mag.clone() * zinv.clone();
                b.assert_eq(mag.clone() + s.clone(), k(GAMMA2 as u64));
                b.assert_zero(mag.clone() - mag.clone() * mz.clone());
                b.assert_zero(neg.clone() - neg.clone() * mz.clone());
                b.assert_eq(pos.clone() + neg.clone(), mz);
                b.assert_one(zq.clone() + s.clone() * sinv);
                b.assert_zero(s * zq.clone());
                b.assert_zero(neg.clone() * zq * r1.clone());
                b.assert_eq(r0.clone(), mag.clone() - neg.double() * mag);
            }
            if groups::on(POLY_QR) {
                for &x in &local[at(i, QB)..at(i, QB) + QBITS] {
                    b.assert_bool(x);
                }
                let qv = bits(&local, at(i, QB), QBITS) - k(Q_OFFSET as u64);
                let u = r1.clone() * f(ALPHA as u64) + r0 + qv * f(Q as u64);
                b.assert_eq(col(&local, at(i, U)), u);
            }
            if groups::on(POLY_HINT) {
                let [h, d] = [H, DD].map(|o| col(&local, at(i, o)));
                b.assert_eq(d.clone(), h * (pos.double() - AB::Expr::ONE));
                let e = w1(&local, i) - r1 - d;
                let sixteen = k(16);
                b.assert_zero(e.clone() * (e.clone() - sixteen.clone()) * (e + sixteen));
            }
        }
        if groups::on(POLY_HSUM) {
            for &x in &local[HS..HS + HSBITS] {
                b.assert_bool(x);
            }
            let hs = |row: &[AB::Var]| -> AB::Expr { (0..K).map(|i| col(row, at(i, H))).sum() };
            let hsum = col(&local, HSUM);
            b.when_first_row().assert_eq(hsum.clone(), hs(&local));
            b.when_transition()
                .assert_eq(col(&next, HSUM), hsum.clone() + hs(&next));
            b.when_last_row()
                .assert_eq(k(OMEGA as u64) - hsum, bits(&local, HS, HSBITS));
        }
        if groups::on(POLY_W1) {
            let restart = AB::Expr::ONE - col(&pre, GSTART_NEXT);
            for i in 0..K {
                let wi = col(&local, at(i, W));
                b.when_first_row().assert_eq(wi.clone(), w1(&local, i));
                b.when_transition().assert_eq(
                    col(&next, at(i, W)),
                    restart.clone() * wi.clone() * f(16) + w1(&next, i),
                );
                let tag = col(&pre, LIDX) + k(u64::from(TAG_W1) + 64 * i as u64);
                b.push_interaction(W1_BUS, [tag, wi], Count::bounded(pre[LEND].into(), 1));
            }
        }
        if groups::on(POLY_ACC) {
            let z: [AB::Expr; L] = core::array::from_fn(|j| col(&local, Z + j));
            for i in 0..K {
                let u = col(&local, at(i, U));
                for (kk, &w) in roots.iter().enumerate() {
                    let e = (0..L)
                        .map(|j| z[j].clone() * f(a_eval[(i * L + j) * N + kk]))
                        .sum::<AB::Expr>()
                        - c.clone() * f(t_eval[i * N + kk])
                        - u.clone();
                    let d = col(&local, acc(i, kk));
                    let wd = d.clone() * f(w);
                    b.when_first_row().assert_zero(d);
                    b.when_transition()
                        .assert_eq(col(&next, acc(i, kk)), wd.clone() + e.clone());
                    b.when_last_row().assert_zero(wd + e);
                }
            }
        }
    }
}

/// `mtag = TAG_C + m`, `gstart_next` (row `r + 1` starts a limb: `r ≡ 3 mod 4`), `lend` (row `r`
/// ends a limb: `r ≡ 3 mod 4`), `lidx = m / 4`.
pub(crate) fn poly_preprocessed<F: Field>() -> RowMajorMatrix<F> {
    let values = (0..POLY_HEIGHT)
        .flat_map(|r| {
            let m = N - 1 - r;
            [
                F::from_u32(TAG_C + m as u32),
                F::from_bool((r + 1) % 4 == 0),
                F::from_bool(r % 4 == 3),
                F::from_usize(m / 4),
            ]
        })
        .collect();
    RowMajorMatrix::new(values, POLY_PRE_WIDTH)
}

/// Integer values the trace is a function of. Honest values come from an `MldsaWitness`; tests
/// edit them (e.g. a hint of 2, a negative zero) to build cheating traces. Indexed `[poly][m]`.
#[derive(Zeroize, ZeroizeOnDrop)]
#[cfg_attr(test, derive(Clone))]
pub(crate) struct PolyValues {
    pub z: [[i64; N]; L],
    pub c: [i64; N],
    pub h: [[i64; N]; K],
    pub r1: [[i64; N]; K],
    /// `|r0|` and its sign; an honest zero is non-negative.
    pub mag: [[i64; N]; K],
    pub neg: [[bool; N]; K],
    pub quot: [[i64; N]; K],
    pub w1: [[i64; N]; K],
}

impl PolyValues {
    /// Filled in place on the heap, so no copy of the witness is left on the stack.
    pub(crate) fn from_witness(w: &MldsaWitness) -> Box<Self> {
        let mut v = Box::new(PolyValues {
            z: [[0; N]; L],
            c: [0; N],
            h: [[0; N]; K],
            r1: [[0; N]; K],
            mag: [[0; N]; K],
            neg: [[false; N]; K],
            quot: [[0; N]; K],
            w1: [[0; N]; K],
        });
        for (dst, src) in v.z.iter_mut().flatten().zip(w.z.iter().flatten()) {
            *dst = i64::from(*src);
        }
        for (dst, src) in v.c.iter_mut().zip(&w.c) {
            *dst = i64::from(*src);
        }
        for i in 0..K {
            for m in 0..N {
                v.h[i][m] = i64::from(w.h[i][m]);
                v.r1[i][m] = i64::from(w.r1[i][m]);
                v.mag[i][m] = i64::from(w.r0[i][m]).abs();
                v.neg[i][m] = w.r0[i][m] < 0;
                v.quot[i][m] = w.quot[i][m];
                v.w1[i][m] = i64::from(w.w1[i][m]);
            }
        }
        v
    }
}

/// Full-width trace of `Table::Poly` from a witness `verify_with_witness` accepted (own columns,
/// then zero ring columns for `tables::fill_ring`).
pub fn poly_trace(air: &PolyAir, w: &MldsaWitness) -> RowMajorMatrix<Val> {
    fill_trace(air, &PolyValues::from_witness(w))
}

/// Trace of the given values without checking them: values that break the statement give a
/// trace that fails its constraints.
pub(crate) fn fill_trace(air: &PolyAir, v: &PolyValues) -> RowMajorMatrix<Val> {
    let width = POLY_WIDTH + RING_MAIN;
    let mut t = RowMajorMatrix::new(Val::zero_vec(POLY_HEIGHT * width), width);
    for (r, row) in t.values.chunks_exact_mut(width).enumerate() {
        fill_row(row, v, N - 1 - r);
    }
    derive_sums(&mut t);
    derive_acc(air, &mut t, None);
    t
}

/// Low `cells.len()` bits of `x` (two's complement for negative values), so an out-of-range
/// value leaves an unmet constraint.
fn write_bits(cells: &mut [Val], x: i64) {
    for (i, cell) in cells.iter_mut().enumerate() {
        *cell = Val::from_bool((x >> i) & 1 == 1);
    }
}

fn fill_row(row: &mut [Val], v: &PolyValues, m: usize) {
    for j in 0..L {
        let zv = v.z[j][m] + Z_BOUND;
        write_bits(&mut row[ZB + j * ZBITS..ZB + (j + 1) * ZBITS], zv);
        write_bits(&mut row[ZS + j * ZBITS..ZS + (j + 1) * ZBITS], Z_SPAN - zv);
        row[Z + j] = Val::from_i64(v.z[j][m]);
    }
    row[C] = Val::from_i64(v.c[m]);
    for i in 0..K {
        let (r1, mag, neg) = (v.r1[i][m], v.mag[i][m], v.neg[i][m]);
        let (quot, h, w1) = (v.quot[i][m], v.h[i][m], v.w1[i][m]);
        let s = GAMMA2 - mag;
        let pos = mag != 0 && !neg;
        let r0 = if neg { -mag } else { mag };
        let cell = |o: usize| at(i, o);
        write_bits(&mut row[cell(R1B)..cell(R1B) + NBITS], r1);
        write_bits(&mut row[cell(MB)..cell(MB) + MBITS], mag);
        write_bits(&mut row[cell(SB)..cell(SB) + MBITS], s);
        row[cell(NEG)] = Val::from_bool(neg);
        row[cell(ZINV)] = Val::from_i64(mag).try_inverse().unwrap_or(Val::ZERO);
        row[cell(POS)] = Val::from_bool(pos);
        row[cell(SINV)] = Val::from_i64(s).try_inverse().unwrap_or(Val::ZERO);
        row[cell(ZQ)] = Val::from_bool(s == 0);
        row[cell(R0)] = Val::from_i64(r0);
        write_bits(&mut row[cell(QB)..cell(QB) + QBITS], quot + Q_OFFSET);
        row[cell(H)] = Val::from_i64(h);
        row[cell(DD)] = Val::from_i64(if pos { h } else { -h });
        write_bits(&mut row[cell(WB)..cell(WB) + NBITS], w1);
        row[cell(U)] = Val::from_i64(r1 * ALPHA + r0 + Q * quot);
    }
}

fn rows(t: &mut RowMajorMatrix<Val>) -> core::slice::ChunksExactMut<'_, Val> {
    let width = t.width;
    t.values.chunks_exact_mut(width)
}

fn bits_val(row: &[Val], start: usize, n: usize) -> Val {
    (0..n).map(|t| row[start + t] * Val::from_u64(1 << t)).sum()
}

/// Hint running sum `H`, its last-row slack bits `hs` and the w1 limb accumulators `W` from the
/// row columns.
pub(crate) fn derive_sums(t: &mut RowMajorMatrix<Val>) {
    let mut hsum = Val::ZERO;
    let mut w = [Val::ZERO; K];
    for (r, row) in rows(t).enumerate() {
        hsum += (0..K).map(|i| row[at(i, H)]).sum::<Val>();
        row[HSUM] = hsum;
        row[HS..HS + HSBITS].fill(Val::ZERO);
        if r == POLY_HEIGHT - 1 {
            let slack = (Val::from_usize(OMEGA) - hsum).as_canonical_u64();
            write_bits(&mut row[HS..HS + HSBITS], slack as i64);
        }
        for (i, wi) in w.iter_mut().enumerate() {
            let restart = r % 4 == 0;
            let nib = bits_val(row, at(i, WB), NBITS);
            *wi = if restart {
                nib
            } else {
                *wi * Val::from_u8(16) + nib
            };
            row[at(i, W)] = *wi;
        }
    }
}

/// Accumulators `D` from the row's `z`, `c` and `u` columns: `D = init` (zero unless given) on
/// row 0 and `D' = w_k·D + E` after it, so they satisfy every transition.
pub(crate) fn derive_acc(air: &PolyAir, t: &mut RowMajorMatrix<Val>, init: Option<&[Val]>) {
    let Some((a_eval, t_eval, roots)) = air.constants() else {
        return;
    };
    let a: Vec<Val> = a_eval.iter().map(|&x| Val::from_u64(x)).collect();
    let te: Vec<Val> = t_eval.iter().map(|&x| Val::from_u64(x)).collect();
    let w: Vec<Val> = roots.iter().map(|&x| Val::from_u64(x)).collect();
    let mut d: Vec<Val> = init.map_or_else(|| vec![Val::ZERO; K * N], <[Val]>::to_vec);
    for row in rows(t) {
        row[ACC..ACC + K * N].copy_from_slice(&d);
        let z: [Val; L] = core::array::from_fn(|j| row[Z + j]);
        let c = row[C];
        for i in 0..K {
            let u = row[at(i, U)];
            for kk in 0..N {
                let e = (0..L).map(|j| z[j] * a[(i * L + j) * N + kk]).sum::<Val>()
                    - c * te[i * N + kk]
                    - u;
                let x = &mut d[i * N + kk];
                *x = *x * w[kk] + e;
            }
        }
    }
    d.fill(Val::ZERO);
    core::hint::black_box(&d);
}

#[cfg(test)]
mod tests {
    use std::panic::{AssertUnwindSafe, catch_unwind};
    use std::sync::OnceLock;

    use ballot::mldsa_ref::{
        MldsaWitness, credential_message, decompose, expand_a, use_hint, verify_with_witness,
    };
    use ballot::rq_ref::{eval_at_roots, lattice_y};
    use p3_air::symbolic::AirLayout;
    use p3_lookup::InteractionSymbolicBuilder;
    use p3_matrix::Matrix;
    use rand::SeedableRng;
    use rand::rngs::StdRng;
    use wardens_crypto::UserSigningKey;

    use super::*;
    use crate::blind::RingValues;
    use crate::config::{Challenge, ProverConfig, PublicConfig};
    use crate::groups::with_disabled;
    use crate::stark::{StarkError, prove, setup, verify};
    use crate::tables::pubdata::{PubCAir, PubW1Air, W1_LIMBS};
    use crate::tables::{Table, fill_ring};

    fn csp_key(seed: u8) -> (UserSigningKey, Arc<CspVk>) {
        let sk = UserSigningKey::from_seed(&[seed; 32]);
        let vk = CspVk::from_bytes(sk.public_key().as_bytes()).unwrap();
        (sk, Arc::new(vk))
    }

    /// The witness of a real CSP credential over `(eid, eid, 1)`.
    fn signed(sk: &UserSigningKey, vk: &CspVk, eid: [u8; 32]) -> Box<MldsaWitness> {
        let mut rng = StdRng::seed_from_u64(u64::from(eid[0]));
        let tuple = csp::credential_tuple(&eid, &eid, 1);
        let sig = sk.sign(csp::CREDENTIAL_TAG, &tuple, &mut rng).unwrap();
        Box::new(verify_with_witness(vk, &credential_message(&eid, &eid, 1), &sig).unwrap())
    }

    /// Key 1 and the values of one of its signatures, shared.
    fn base() -> &'static (PolyAir, PolyValues) {
        static BASE: OnceLock<(PolyAir, PolyValues)> = OnceLock::new();
        BASE.get_or_init(|| {
            let (sk, vk) = csp_key(1);
            let w = signed(&sk, &vk, [3; 32]);
            (PolyAir::new(vk), (*PolyValues::from_witness(&w)).clone())
        })
    }

    fn base_values() -> Box<PolyValues> {
        Box::new(base().1.clone())
    }

    fn hints(v: &PolyValues) -> i64 {
        v.h.iter().flatten().sum()
    }

    /// Recomputes `r1`, `r0`, `quot` and `w1` from `z`, `c` and `h` as `verify_with_witness`
    /// does, with `A` and `t1` of `vk`.
    fn rederive(vk: &CspVk, v: &mut PolyValues) {
        let z = v.z.map(|p| p.map(|x| x as i32));
        let y = lattice_y(&vk.a_coeff, &vk.t1_2d, &z, &v.c.map(|x| x as i8));
        for (i, yi) in y.iter().enumerate() {
            for (m, &yv) in yi.iter().enumerate() {
                let red = yv.rem_euclid(Q) as u32;
                let (r1, r0) = decompose(red);
                let (r1, r0) = (i64::from(r1), i64::from(r0));
                v.r1[i][m] = r1;
                v.mag[i][m] = r0.abs();
                v.neg[i][m] = r0 < 0;
                v.quot[i][m] = (yv - r1 * ALPHA - r0) / Q;
                v.w1[i][m] = i64::from(use_hint(v.h[i][m] != 0, red));
            }
        }
    }

    /// Shifts `z_0[0]` by the smallest `δ` that gives some coefficient `(i, m)` a decomposition
    /// with `pred(r1, r0)`, re-derives every value and returns `(i, m)`.
    fn shift_until(
        vk: &CspVk,
        v: &mut PolyValues,
        pred: impl Fn(i64, i64) -> bool,
    ) -> (usize, usize) {
        let z = v.z.map(|p| p.map(|x| x as i32));
        let y = lattice_y(&vk.a_coeff, &vk.t1_2d, &z, &v.c.map(|x| x as i8));
        for d in 1..400_000i64 {
            for delta in [d, -d] {
                if (v.z[0][0] + delta).abs() > Z_BOUND {
                    continue;
                }
                for (i, (yi, ai)) in y.iter().zip(vk.a_coeff.iter()).enumerate() {
                    for (m, (&y0, &a)) in yi.iter().zip(&ai[0]).enumerate() {
                        let yv = y0 + delta * i64::from(a);
                        let (r1, r0) = decompose(yv.rem_euclid(Q) as u32);
                        if pred(i64::from(r1), i64::from(r0)) {
                            v.z[0][0] += delta;
                            rederive(vk, v);
                            return (i, m);
                        }
                    }
                }
            }
        }
        panic!("no shift of z_0[0] reaches the decomposition");
    }

    fn signed_val(x: Val) -> i64 {
        let u = x.as_canonical_u64();
        if u > Val::ORDER_U64 / 2 {
            -((Val::ORDER_U64 - u) as i64)
        } else {
            u as i64
        }
    }

    fn cell(t: &mut RowMajorMatrix<Val>, m: usize, c: usize) -> &mut Val {
        let w = t.width;
        &mut t.values[(N - 1 - m) * w + c]
    }

    /// PubC and PubW1 built from what `trace` sends, playing a verifier that agrees with the
    /// prover: only T_poly's own constraints can reject.
    fn pub_tables(trace: &RowMajorMatrix<Val>) -> (PubCAir, PubW1Air) {
        let row = |r: usize| &trace.values[r * trace.width..(r + 1) * trace.width];
        let mut c = [0i64; N];
        let mut limbs = Box::new([0u64; W1_LIMBS]);
        for r in 0..N {
            let m = N - 1 - r;
            c[m] = signed_val(row(r)[C]);
            if r % 4 == 3 {
                for i in 0..K {
                    limbs[64 * i + m / 4] = row(r)[at(i, W)].as_canonical_u64();
                }
            }
        }
        (PubCAir::from_coeffs(c), PubW1Air::from_limbs(limbs))
    }

    fn run_with(
        air: &PolyAir,
        trace: RowMajorMatrix<Val>,
        (pc, pw): (PubCAir, PubW1Air),
    ) -> Result<(), StarkError> {
        let airs = [Table::Poly(air.clone()), Table::PubC(pc), Table::PubW1(pw)];
        let ring = |h: usize| RowMajorMatrix::new(Val::zero_vec(h * RING_MAIN), RING_MAIN);
        let mut traces = vec![trace, ring(N), ring(airs[2].height())];
        fill_ring(&airs, &mut traces, &RingValues::from_os(airs.len())?);
        let heights: Vec<usize> = traces.iter().map(Matrix::height).collect();
        let pvs = vec![vec![]; airs.len()];
        let pd = setup(&PublicConfig::new(), &airs, &heights)?;
        let proof = prove(&ProverConfig::from_os()?, &pd, &airs, &traces, &pvs)?;
        let vd = setup(&PublicConfig::new(), &airs, &heights)?;
        verify(
            &PublicConfig::new(),
            &vd.common,
            &airs,
            &heights,
            &proof,
            &pvs,
        )
    }

    fn run(air: &PolyAir, trace: RowMajorMatrix<Val>) -> Result<(), StarkError> {
        let pubs = pub_tables(&trace);
        run_with(air, trace, pubs)
    }

    /// Release: the verifier rejects with `want` in its error. Debug: the prover's constraint
    /// check may panic first.
    fn assert_rejected(
        air: &PolyAir,
        trace: &RowMajorMatrix<Val>,
        pubs: Option<(PubCAir, PubW1Air)>,
        want: &str,
    ) {
        let pubs = pubs.unwrap_or_else(|| pub_tables(trace));
        match catch_unwind(AssertUnwindSafe(|| run_with(air, trace.clone(), pubs))) {
            Err(_) if cfg!(debug_assertions) => {}
            Err(_) => panic!("prover panicked in a release build"),
            Ok(Err(StarkError::Verify(e))) => assert!(e.contains(want), "rejected for {e}"),
            Ok(other) => panic!("cheat not rejected: {other:?}"),
        }
    }

    fn assert_constraint_fails(air: &PolyAir, trace: &RowMajorMatrix<Val>) {
        assert_rejected(air, trace, None, "OodEvaluationMismatch");
    }

    /// The cheat is accepted once `groups` are off: they are what rejects it.
    fn assert_killed_by(groups: &[&'static str], air: &PolyAir, trace: RowMajorMatrix<Val>) {
        with_disabled(groups, || run(air, trace)).unwrap();
    }

    fn honest_trace(v: &PolyValues) -> RowMajorMatrix<Val> {
        fill_trace(&base().0, v)
    }

    #[test]
    fn honest_signature_proves_and_verifies() {
        let (sk, vk) = csp_key(2);
        let w = signed(&sk, &vk, [9; 32]);
        let air = PolyAir::new(vk);
        let trace = poly_trace(&air, &w);
        let pubs = (PubCAir::new(&w.c), PubW1Air::new(&w.w1));
        run_with(&air, trace, pubs).unwrap();
    }

    #[test]
    fn honest_zero_and_maximum_hint_counts_verify() {
        let (air, _) = base();
        let mut v = base_values();
        v.h = [[0; N]; K];
        rederive(air.vk(), &mut v);
        run(air, fill_trace(air, &v)).unwrap();
        for (n, h) in v.h.iter_mut().flatten().step_by(7).enumerate() {
            *h = i64::from(n < OMEGA);
        }
        assert_eq!(hints(&v), OMEGA as i64);
        rederive(air.vk(), &mut v);
        run(air, fill_trace(air, &v)).unwrap();
    }

    #[test]
    fn constraint_degree_at_most_3() {
        let t = Table::Poly(base().0.clone());
        let sym = InteractionSymbolicBuilder::<Val, Challenge>::from_air(
            &t,
            AirLayout::from_air::<Val>(&t),
        );
        let max = (sym.base_constraints().iter())
            .map(|c| c.degree_multiple())
            .max();
        assert_eq!(max, Some(3));
    }

    #[test]
    fn trace_shape_and_accumulators_close() {
        let (air, v) = base();
        let t = fill_trace(air, v);
        assert_eq!((t.height(), t.width), (POLY_HEIGHT, POLY_WIDTH + RING_MAIN));
        assert_eq!(POLY_WIDTH, 2259);
        // The last-row constraint `w_k·D + E = 0` holds for every accumulator.
        let mut probe = t.clone();
        let init: Vec<Val> = vec![Val::ZERO; K * N];
        derive_acc(air, &mut probe, Some(&init));
        assert_eq!(probe.values, t.values);
    }

    // --- POLY-ZR: |z| ≤ 524091 ---

    fn with_z(z: i64) -> RowMajorMatrix<Val> {
        let (air, _) = base();
        let mut v = base_values();
        v.z[2][17] = z;
        rederive(air.vk(), &mut v);
        fill_trace(air, &v)
    }

    #[test]
    fn z_at_the_bound_verifies() {
        run(&base().0, with_z(Z_BOUND)).unwrap();
        run(&base().0, with_z(-Z_BOUND)).unwrap();
    }

    #[test]
    fn neg_poly_zr_z_524092() {
        assert_constraint_fails(&base().0, &with_z(Z_BOUND + 1));
        assert_constraint_fails(&base().0, &with_z(-Z_BOUND - 1));
    }

    #[test]
    fn kill_poly_zr_z_524092_verifies() {
        assert_killed_by(&[POLY_ZR], &base().0, with_z(Z_BOUND + 1));
    }

    // --- POLY-QR: u = r1·2γ2 + r0 + q·Q with Q ∈ [−2^30, 2^30) ---

    /// `Q + 2^30` re-encoded with one bit equal to 2 (bits `t, t+1` = `0, 1` become `2, 0`), so
    /// `Σ qb·2^k` and `u` are unchanged.
    fn q_bit_two() -> RowMajorMatrix<Val> {
        let (air, v) = base();
        let mut t = fill_trace(air, v);
        let qv = v.quot[1][40] + Q_OFFSET;
        let b = (0..QBITS - 1).find(|&b| (qv >> b) & 3 == 2).unwrap();
        *cell(&mut t, 40, at(1, QB) + b) = Val::TWO;
        *cell(&mut t, 40, at(1, QB) + b + 1) = Val::ZERO;
        t
    }

    #[test]
    fn neg_poly_qr_q_bit_two() {
        assert_constraint_fails(&base().0, &q_bit_two());
    }

    #[test]
    fn kill_poly_qr_q_bit_two_verifies() {
        assert_killed_by(&[POLY_QR], &base().0, q_bit_two());
    }

    #[test]
    fn neg_poly_qr_u_off_by_q() {
        let (air, v) = base();
        let mut t = fill_trace(air, v);
        *cell(&mut t, 9, at(4, U)) += Val::from_i64(Q);
        derive_acc(air, &mut t, None);
        // u no longer matches its decomposition, and the identity breaks too.
        assert_constraint_fails(air, &t);
    }

    // --- POLY-DEC: the F10 representation ---

    /// `r0 = −γ2` with `r1 ≠ 0`: the coefficient `r1·2γ2 + γ2` rewritten as `(r1 + 1, −γ2)`,
    /// which flips its hint from up to down.
    fn minus_gamma2_with_r1() -> RowMajorMatrix<Val> {
        let (air, _) = base();
        let mut v = base_values();
        let (i, m) = shift_until(air.vk(), &mut v, |r1, r0| r0 == GAMMA2 && r1 < 15);
        v.h[i][m] = 1;
        rederive(air.vk(), &mut v);
        assert_eq!(v.w1[i][m], v.r1[i][m] + 1);
        v.r1[i][m] += 1;
        v.neg[i][m] = true;
        v.w1[i][m] = v.r1[i][m] - 1;
        fill_trace(air, &v)
    }

    #[test]
    fn neg_poly_dec_minus_gamma2_with_r1_nonzero() {
        assert_constraint_fails(&base().0, &minus_gamma2_with_r1());
    }

    #[test]
    fn kill_poly_dec_minus_gamma2_with_r1_nonzero_verifies() {
        assert_killed_by(&[POLY_DEC], &base().0, minus_gamma2_with_r1());
    }

    #[test]
    fn neg_poly_dec_negative_zero() {
        let (air, _) = base();
        let mut v = base_values();
        let (i, m) = shift_until(air.vk(), &mut v, |_, r0| r0 == 0);
        v.neg[i][m] = true;
        let t = fill_trace(air, &v);
        assert_constraint_fails(air, &t);
        assert_killed_by(&[POLY_DEC], air, t);
    }

    #[test]
    fn neg_poly_dec_mag_above_gamma2() {
        let (air, _) = base();
        let mut v = base_values();
        // A negative r0 near −γ2 rewritten as (r1 − 1, 2γ2 − |r0|), magnitude in (γ2, 2^18).
        let (i, m) = shift_until(air.vk(), &mut v, |r1, r0| {
            r1 >= 1 && r0 < 0 && -r0 > GAMMA2 - 256 && -r0 < GAMMA2
        });
        v.r1[i][m] -= 1;
        v.mag[i][m] = ALPHA - v.mag[i][m];
        v.neg[i][m] = false;
        assert!(v.mag[i][m] > GAMMA2 && v.mag[i][m] < 1 << MBITS);
        v.w1[i][m] = if v.h[i][m] == 1 {
            (v.r1[i][m] + 1) % 16
        } else {
            v.r1[i][m]
        };
        let t = fill_trace(air, &v);
        assert_constraint_fails(air, &t);
        assert_killed_by(&[POLY_DEC], air, t);
    }

    // --- POLY-HINT: UseHint, including both wraps ---

    /// A coefficient with `(r1, sign of r0)` given, its hint set and `w1` re-derived.
    fn hinted(r1: i64, positive: bool) -> (Box<PolyValues>, usize, usize) {
        let (air, _) = base();
        let mut v = base_values();
        let pos = (0..K * N)
            .map(|x| (x / N, x % N))
            .find(|&(i, m)| v.r1[i][m] == r1 && (v.mag[i][m] != 0 && !v.neg[i][m]) == positive)
            .unwrap();
        v.h[pos.0][pos.1] = 1;
        rederive(air.vk(), &mut v);
        (v, pos.0, pos.1)
    }

    #[test]
    fn hint_wraps_verify() {
        let (v, i, m) = hinted(15, true);
        assert_eq!(v.w1[i][m], 0);
        run(&base().0, honest_trace(&v)).unwrap();
        let (v, i, m) = hinted(0, false);
        assert_eq!(v.w1[i][m], 15);
        run(&base().0, honest_trace(&v)).unwrap();
    }

    #[test]
    fn neg_poly_hint_wrong_w1_on_wrap_up() {
        let (mut v, i, m) = hinted(15, true);
        v.w1[i][m] = 15;
        let t = honest_trace(&v);
        assert_constraint_fails(&base().0, &t);
        assert_killed_by(&[POLY_HINT], &base().0, t);
    }

    #[test]
    fn neg_poly_hint_wrong_w1_on_wrap_down() {
        let (mut v, i, m) = hinted(0, false);
        v.w1[i][m] = 1;
        let t = honest_trace(&v);
        assert_constraint_fails(&base().0, &t);
        assert_killed_by(&[POLY_HINT], &base().0, t);
    }

    // --- POLY-BITS ---

    #[test]
    fn neg_poly_bits_hint_two() {
        let mut v = base_values();
        let (i, m) = (0..K * N)
            .map(|x| (x / N, x % N))
            .find(|&(i, m)| v.h[i][m] == 0)
            .unwrap();
        // h = 2 moves w1 two steps; POLY-HINT's cubic still holds with d = ±2.
        v.h[i][m] = 2;
        let up = v.mag[i][m] != 0 && !v.neg[i][m];
        v.w1[i][m] = (v.r1[i][m] + if up { 2 } else { 14 }) % 16;
        let t = honest_trace(&v);
        assert_constraint_fails(&base().0, &t);
        assert_killed_by(&[POLY_BITS], &base().0, t);
    }

    // --- POLY-HSUM: Σh ≤ 55 ---

    fn hint_count(n: i64) -> RowMajorMatrix<Val> {
        let (air, _) = base();
        let mut v = base_values();
        let mut extra = n - v.h.iter().flatten().sum::<i64>();
        for h in v.h.iter_mut().flatten().filter(|h| **h == 0) {
            if extra == 0 {
                break;
            }
            *h = 1;
            extra -= 1;
        }
        assert_eq!(hints(&v), n);
        rederive(air.vk(), &mut v);
        fill_trace(air, &v)
    }

    #[test]
    fn neg_poly_hsum_56_hints() {
        run(&base().0, hint_count(OMEGA as i64)).unwrap();
        assert_constraint_fails(&base().0, &hint_count(OMEGA as i64 + 1));
    }

    #[test]
    fn kill_poly_hsum_56_hints_verifies() {
        assert_killed_by(&[POLY_HSUM], &base().0, hint_count(OMEGA as i64 + 1));
    }

    // --- POLY-C ---

    #[test]
    fn neg_poly_c_not_ternary() {
        let (air, _) = base();
        let mut v = base_values();
        let m = v.c.iter().position(|&c| c == 1).unwrap();
        v.c[m] = 2;
        rederive(air.vk(), &mut v);
        let t = fill_trace(air, &v);
        assert_constraint_fails(air, &t);
    }

    #[test]
    fn neg_poly_c_differs_from_public_c() {
        let (air, v) = base();
        let t = fill_trace(air, v);
        let (_, pw) = pub_tables(&t);
        let mut c = v.c;
        let m = c.iter().position(|&x| x == 0).unwrap();
        c[m] = 1;
        assert_rejected(air, &t, Some((PubCAir::from_coeffs(c), pw)), "Lookup");
    }

    // --- POLY-W1 and PUB-W1 ---

    #[test]
    fn neg_poly_w1_limb_not_the_nibbles() {
        let (air, v) = base();
        let mut t = fill_trace(air, v);
        // The limb sent on row m = 4 (group 1) is off by one; PubW1 receives what is sent.
        *cell(&mut t, 4, at(3, W)) += Val::ONE;
        assert_constraint_fails(air, &t);
        assert_killed_by(&[POLY_W1], air, t);
    }

    #[test]
    fn neg_pub_w1_limb_changed() {
        let (air, v) = base();
        let t = fill_trace(air, v);
        let mut w1 = [[0u8; N]; K];
        for (dst, src) in w1.iter_mut().zip(&v.w1) {
            *dst = src.map(|x| x as u8);
        }
        w1[5][255] ^= 1;
        let pc = PubCAir::from_coeffs(v.c);
        assert_rejected(air, &t, Some((pc, PubW1Air::new(&w1))), "Lookup");
    }

    #[test]
    fn neg_pub_c_coefficient_changed() {
        let (air, v) = base();
        let t = fill_trace(air, v);
        let (_, pw) = pub_tables(&t);
        let mut c = v.c;
        let m = c.iter().position(|&x| x != 0).unwrap();
        c[m] = -c[m];
        assert_rejected(air, &t, Some((PubCAir::from_coeffs(c), pw)), "Lookup");
        with_disabled(&[POLY_C], || run(air, t)).unwrap();
    }

    // --- POLY-ACC: the identity at the 256 roots, F10 boundaries ---

    fn wrong_u_at(m: usize) -> (PolyAir, RowMajorMatrix<Val>) {
        let (air, _) = base();
        let mut v = base_values();
        v.quot[2][m] += 1;
        (air.clone(), fill_trace(air, &v))
    }

    #[test]
    fn neg_poly_acc_coefficient_changed_at_m0_only() {
        let (air, t) = wrong_u_at(0);
        assert_constraint_fails(&air, &t);
        assert_killed_by(&[POLY_ACC], &air, t);
    }

    #[test]
    fn neg_poly_acc_nonzero_first_row_cancels_a_wrong_u() {
        let (air, mut t) = wrong_u_at(100);
        // Residual R = w·D + E on the last row; starting from D = R gives w^256·R + R = 0 there.
        let (a_eval, t_eval, roots) = air.constants().unwrap();
        let row = t.values[(N - 1) * t.width..].to_vec();
        let init: Vec<Val> = (0..K * N)
            .map(|x| {
                let (i, kk) = (x / N, x % N);
                let e = (0..L)
                    .map(|j| row[Z + j] * Val::from_u64(a_eval[(i * L + j) * N + kk]))
                    .sum::<Val>()
                    - row[C] * Val::from_u64(t_eval[i * N + kk])
                    - row[at(i, U)];
                row[acc(i, kk)] * Val::from_u64(roots[kk]) + e
            })
            .collect();
        derive_acc(&air, &mut t, Some(&init));
        let last = &t.values[(N - 1) * t.width..];
        assert!((0..K * N).all(|x| {
            let (i, kk) = (x / N, x % N);
            let e = (0..L)
                .map(|j| last[Z + j] * Val::from_u64(a_eval[(i * L + j) * N + kk]))
                .sum::<Val>()
                - last[C] * Val::from_u64(t_eval[i * N + kk])
                - last[at(i, U)];
            last[acc(i, kk)] * Val::from_u64(roots[kk]) + e == Val::ZERO
        }));
        assert_constraint_fails(&air, &t);
    }

    #[test]
    fn neg_poly_acc_signature_under_another_key() {
        let (sk, vk) = csp_key(4);
        let w = signed(&sk, &vk, [3; 32]);
        let v = PolyValues::from_witness(&w);
        // Accumulated under key 1's constants every transition holds; only the identity fails.
        assert_constraint_fails(&base().0, &fill_trace(&base().0, &v));
        let own = PolyAir::new(vk);
        run(&own, fill_trace(&own, &v)).unwrap();
    }

    #[test]
    fn neg_poly_acc_changed_constant_under_the_same_key() {
        let (air, v) = base();
        let mut vk = (**air.vk()).clone();
        vk.a_eval[(2 * L + 3) * N + 77] += 1;
        let other = PolyAir::new(Arc::new(vk));
        assert_constraint_fails(&other, &fill_trace(&other, v));
        let mut vk = (**air.vk()).clone();
        vk.t_eval[5 * N + 200] += 1;
        let other = PolyAir::new(Arc::new(vk));
        assert_constraint_fails(&other, &fill_trace(&other, v));
    }

    #[test]
    fn neg_poly_acc_ntt_domain_a_as_coefficients() {
        let (air, v) = base();
        // ExpandA's output is in the q-NTT domain; reading it as coefficients is another matrix.
        let mut vk = (**air.vk()).clone();
        let mut rho = [0u8; 32];
        rho.copy_from_slice(&csp_key(1).0.public_key().as_bytes()[..32]);
        vk.a_coeff = expand_a(&rho);
        vk.a_eval = (vk.a_coeff.iter().flatten())
            .flat_map(|p| eval_at_roots(&p.map(u64::from)))
            .collect();
        let other = PolyAir::new(Arc::new(vk));
        assert_constraint_fails(&other, &fill_trace(&other, v));
    }
}
