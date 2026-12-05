//! T_cpoly (README §T_cpoly): the lattice part of the complaint. Row `r` holds coefficient
//! `m = 255 − r` of every polynomial; `s`, `e` and Encrypt's noise are CBD of PRF outputs T_hash
//! computes. Four ring identities (the key `t = A·s + e`, the
//! decryption `v' − sᵀ·u'`, and the re-encryption `u = Aᵀ·r + e1`, `v = tᵀ·r + e2 + μ`) hold over
//! `Z[X]/(X^256 + 1)` with range-checked quotients, checked by 2048 accumulators that evaluate
//! them at the 256 roots of `X^256 + 1` (as T_poly, circuit STATEMENT.md §R-MLDSA).

use std::sync::Arc;

use ballot::rq_ref::{eval_at_roots, roots};
use p3_air::{AirBuilder, WindowAccess};
use p3_field::{Field, PrimeCharacteristicRing, PrimeField64};
use p3_lookup::{Count, InteractionBuilder};
use p3_matrix::dense::RowMajorMatrix;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::Val;
use crate::groups;
use crate::hash::{CPL_BUS, PRF_LIMBS, TAG_EQH, TAG_M, TAG_PRF, first_set, inv_or_zero};
use crate::native::{
    Ciphertext, DU, DV, HALF_Q, K, N, PRF_CALLS, PRF_LEN, Poly, PublicKey, Q, SLOTS, cbd2,
    compress, modq, mul_add,
};
use subtle::{Choice, ConstantTimeEq};

pub const CP_Q1: &str = "CP-Q1";
pub const CP_KEY: &str = "CP-KEY";
pub const CP_BIT: &str = "CP-BIT";
pub const CP_RND: &str = "CP-RND";
pub const CP_Q2: &str = "CP-Q2";
pub const CP_DEC: &str = "CP-DEC";
pub const CP_M: &str = "CP-M";
pub const CP_MSEND: &str = "CP-MSEND";
pub const CP_CBD: &str = "CP-CBD";
pub const CP_PW: &str = "CP-PW";
pub const CP_PRF: &str = "CP-PRF";
pub const CP_UR: &str = "CP-UR";
pub const CP_QU: &str = "CP-QU";
pub const CP_ENCU: &str = "CP-ENCU";
pub const CP_CU: &str = "CP-CU";
pub const CP_VR: &str = "CP-VR";
pub const CP_QV: &str = "CP-QV";
pub const CP_ENCV: &str = "CP-ENCV";
pub const CP_CV: &str = "CP-CV";
pub const CP_EQC: &str = "CP-EQC";
pub const CP_EQK: &str = "CP-EQK";
pub const CP_PICK: &str = "CP-PICK";
pub const CP_EQH: &str = "CP-EQH";
pub const CP_NOTBOTH: &str = "CP-NOTBOTH";

pub const CPOLY_HEIGHT: usize = N;
/// Public values: the eight LE words of the statement digest (transcript only).
pub const CPOLY_PUBLIC_VALUES: usize = 8;

/// Quotients are stored as `Q + 2^11` in 12 bits: `Q ∈ [−2048, 2048)`, honest `|Q| ≤ 1538`.
pub(crate) const QBITS: usize = 12;
pub(crate) const Q_OFFSET: i64 = 1 << 11;
/// `y + 832` and `1664 − b − (y + 832)` in 11 bits: `y ∈ [−832, 832 − b]`.
const YBITS: usize = 11;
pub(crate) const Y_OFF: i64 = 832;
const Y_SPAN: i64 = 1664;
/// A value in `[0, q)`: it and `q − 1` minus it in 12 bits.
const VBITS: usize = 12;
/// `Compress_10` quotients reach 1024 (11 bits), `Compress_4` ones 16 (5 bits).
const C10BITS: usize = 11;
const C4BITS: usize = 5;
const _: () = assert!(Q - 1 < 1 << VBITS && Y_SPAN < 1 << YBITS);
const _: () = assert!((1 << DU) * (Q - 1) + Q / 2 < Q << C10BITS);
const _: () = assert!((1 << DV) * (Q - 1) + Q / 2 < Q << C4BITS);

/// Accumulator ids: key rows `i`, decryption, `u_i`, `v`.
const ID_KEY: usize = 0;
const ID_DEC: usize = K;
const ID_U: usize = K + 1;
const ID_V: usize = 2 * K + 1;
const IDS: usize = 2 * K + 2;

/// CBD slot of `s_0` (then `s_1`, `s_2`, `e_0..2`): KeyGen's PRF outputs follow Encrypt's.
const KEY0: usize = PRF_CALLS;

// Main columns.
pub(crate) const Q1B: usize = 0;
pub(crate) const B: usize = Q1B + K * QBITS;
pub(crate) const YB: usize = B + 1;
pub(crate) const YS: usize = YB + YBITS;
pub(crate) const Q2B: usize = YS + YBITS;
pub(crate) const RB: usize = Q2B + QBITS;
pub(crate) const PW: usize = RB + 4 * SLOTS;
pub(crate) const MW: usize = PW + SLOTS;
/// The blocks of `u_0..2` and `v`: value bits, slack bits, quotient bits, compress quotient and
/// remainder bits.
const UBLK: usize = MW + 1;
const VBLK: usize = UBLK + K * cblk_len(C10BITS);
pub(crate) const PK: usize = VBLK + cblk_len(C4BITS);
pub(crate) const PI: usize = PK + K + 1;
pub(crate) const EQC: usize = PI + K + 1;
const PKS: usize = EQC + 1;
pub(crate) const EQH: usize = PKS + 1;
const ACC: usize = EQH + 1;
pub const CPOLY_WIDTH: usize = ACC + IDS * N;

const fn cblk_len(cbits: usize) -> usize {
    4 * VBITS + cbits + QBITS
}

/// Offsets of one compressed polynomial's block.
#[derive(Clone, Copy)]
pub(crate) struct Cblk {
    pub val: usize,
    pub slack: usize,
    pub quot: usize,
    pub c: usize,
    pub rem: usize,
    pub rslack: usize,
    pub cbits: usize,
    pub d: u32,
}

pub(crate) const fn cblk(x: usize) -> Cblk {
    let (base, cbits, d) = if x < K {
        (UBLK + x * cblk_len(C10BITS), C10BITS, DU)
    } else {
        (VBLK, C4BITS, DV)
    };
    Cblk {
        val: base,
        slack: base + VBITS,
        quot: base + 2 * VBITS,
        c: base + 2 * VBITS + QBITS,
        rem: base + 2 * VBITS + QBITS + cbits,
        rslack: base + 3 * VBITS + QBITS + cbits,
        cbits,
        d,
    }
}

const fn acc(id: usize, k: usize) -> usize {
    ACC + id * N + k
}

// Preprocessed columns.
const P_C: usize = 0;
const P_GSTART_NEXT: usize = K + 1;
const P_LEND: usize = P_GSTART_NEXT + 1;
const P_LIDX: usize = P_LEND + 1;
const P_MSTART_NEXT: usize = P_LIDX + 1;
const P_MEND: usize = P_MSTART_NEXT + 1;
const P_MIDX: usize = P_MEND + 1;
const P_FIRST: usize = P_MIDX + 1;
pub const CPOLY_PRE_WIDTH: usize = P_FIRST + 1;

/// The verifier's constants of one complaint: evaluations at the roots of `A`, `t`, `u'`, `v'`
/// (all coefficients in `[0, q)`), and the ciphertext's compressed coefficients.
#[derive(Debug)]
pub struct CpolyConsts {
    pub roots: [u64; N],
    /// `A_ij(w_k)` at `(i·K + j)·N + k`.
    pub a_eval: Vec<u64>,
    /// `t_i(w_k)` at `i·N + k`.
    pub t_eval: Vec<u64>,
    /// `u'_j(w_k)` at `j·N + k`.
    pub u_eval: Vec<u64>,
    pub v_eval: [u64; N],
    /// `ByteDecode_10(c1)`, then `ByteDecode_4(c2)`.
    pub c: [Poly; K + 1],
}

fn eval(p: &Poly) -> [u64; N] {
    eval_at_roots(&p.map(|c| c as u64))
}

impl CpolyConsts {
    pub fn new(pk: &PublicKey, ct: &Ciphertext) -> Self {
        Self {
            roots: roots(),
            a_eval: pk.a.iter().flatten().flat_map(eval).collect(),
            t_eval: pk.t.iter().flat_map(eval).collect(),
            u_eval: ct.u.iter().flat_map(eval).collect(),
            v_eval: eval(&ct.v),
            c: [ct.c1[0], ct.c1[1], ct.c1[2], ct.c2],
        }
    }
}

#[derive(Clone, Debug)]
pub struct CpolyAir {
    c: Arc<CpolyConsts>,
}

/// The row's values as field elements, read the same way by the AIR and by `derive_acc`.
struct RowTerms<T> {
    s: [T; K],
    e: [T; K],
    q1: [T; K],
    b: T,
    y: T,
    q2: T,
    cbd: [T; SLOTS],
    u: [T; K],
    qu: [T; K],
    v: T,
    qv: T,
}

fn row_terms<T, V>(row: &[V]) -> RowTerms<T>
where
    T: PrimeCharacteristicRing + Clone,
    V: Into<T> + Copy,
{
    let col = |c: usize| -> T { row[c].into() };
    let bits = |start: usize, n: usize| -> T {
        (0..n).map(|t| col(start + t) * T::from_u64(1 << t)).sum()
    };
    let off = |x: T| x - T::from_i64(Q_OFFSET);
    let bit = |n: usize, t: usize| col(RB + 4 * n + t);
    let cbd = |n: usize| bit(n, 0) + bit(n, 1) - bit(n, 2) - bit(n, 3);
    RowTerms {
        s: core::array::from_fn(|j| cbd(KEY0 + j)),
        e: core::array::from_fn(|i| cbd(KEY0 + K + i)),
        q1: core::array::from_fn(|i| off(bits(Q1B + i * QBITS, QBITS))),
        b: col(B),
        y: bits(YB, YBITS) - T::from_i64(Y_OFF),
        q2: off(bits(Q2B, QBITS)),
        cbd: core::array::from_fn(cbd),
        u: core::array::from_fn(|i| bits(cblk(i).val, VBITS)),
        qu: core::array::from_fn(|i| off(bits(cblk(i).quot, QBITS))),
        v: bits(cblk(K).val, VBITS),
        qv: off(bits(cblk(K).quot, QBITS)),
    }
}

impl CpolyAir {
    pub fn new(pk: &PublicKey, ct: &Ciphertext) -> Self {
        Self {
            c: Arc::new(CpolyConsts::new(pk, ct)),
        }
    }

    pub fn consts(&self) -> &CpolyConsts {
        &self.c
    }

    /// The constant `C(w_k)` of identity `id`'s last-row check `w_k·D + E + C = 0`.
    fn target(&self, id: usize, k: usize) -> Option<u64> {
        let c = &self.c;
        match id {
            ID_KEY..ID_DEC => Some((-Val::from_u64(c.t_eval[id * N + k])).as_canonical_u64()),
            ID_DEC => Some(c.v_eval[k]),
            _ => None,
        }
    }

    /// `E` of identity `id` at root `k` from the row terms.
    fn identity<T: PrimeCharacteristicRing + Clone>(
        &self,
        t: &RowTerms<T>,
        id: usize,
        k: usize,
    ) -> T {
        let c = &self.c;
        let f = |x: u64| T::from_u64(x);
        let q = T::from_i64(Q);
        let half = T::from_i64(HALF_Q);
        match id {
            ID_KEY..ID_DEC => {
                let i = id - ID_KEY;
                (0..K)
                    .map(|j| t.s[j].clone() * f(c.a_eval[(i * K + j) * N + k]))
                    .sum::<T>()
                    + t.e[i].clone()
                    - t.q1[i].clone() * q
            }
            ID_DEC => {
                -(0..K)
                    .map(|j| t.s[j].clone() * f(c.u_eval[j * N + k]))
                    .sum::<T>()
                    - t.b.clone() * half
                    - t.y.clone()
                    - t.q2.clone() * q
            }
            ID_U..ID_V => {
                let i = id - ID_U;
                (0..K)
                    .map(|j| t.cbd[j].clone() * f(c.a_eval[(j * K + i) * N + k]))
                    .sum::<T>()
                    + t.cbd[K + i].clone()
                    - t.u[i].clone()
                    - t.qu[i].clone() * q
            }
            _ => {
                (0..K)
                    .map(|j| t.cbd[j].clone() * f(c.t_eval[j * N + k]))
                    .sum::<T>()
                    + t.cbd[2 * K].clone()
                    + t.b.clone() * half
                    - t.v.clone()
                    - t.qv.clone() * q
            }
        }
    }

    pub fn preprocessed<F: Field>(&self) -> RowMajorMatrix<F> {
        let values = (0..CPOLY_HEIGHT)
            .flat_map(|r| {
                let m = N - 1 - r;
                let mut row = [F::ZERO; CPOLY_PRE_WIDTH];
                for (x, p) in self.c.c.iter().enumerate() {
                    row[P_C + x] = F::from_i64(p[m]);
                }
                row[P_GSTART_NEXT] = F::from_bool((r + 1) % 4 == 0);
                row[P_LEND] = F::from_bool(r % 4 == 3);
                row[P_LIDX] = F::from_usize(m / 4);
                row[P_MSTART_NEXT] = F::from_bool((r + 1) % 16 == 0);
                row[P_MEND] = F::from_bool(r % 16 == 15);
                row[P_MIDX] = F::from_usize(m / 16);
                row[P_FIRST] = F::from_bool(r == 0);
                row
            })
            .collect();
        RowMajorMatrix::new(values, CPOLY_PRE_WIDTH)
    }

    pub fn eval<AB: InteractionBuilder>(&self, b: &mut AB) {
        let main = b.main();
        let local: Vec<AB::Var> = main.current_slice().to_vec();
        let next: Vec<AB::Var> = main.next_slice().to_vec();
        let pre: Vec<AB::Var> = b.preprocessed().current_slice().to_vec();
        if local.len() < CPOLY_WIDTH || next.len() < CPOLY_WIDTH || pre.len() < CPOLY_PRE_WIDTH {
            // Unreachable: every builder sizes the windows from the AIR. Fail closed anyway.
            b.assert_zero(AB::Expr::ONE);
            return;
        }
        let k = |x: i64| AB::Expr::from_i64(x);
        let col = |row: &[AB::Var], c: usize| -> AB::Expr { row[c].into() };
        let bits = |row: &[AB::Var], start: usize, n: usize| -> AB::Expr {
            (0..n).map(|t| col(row, start + t) * k(1 << t)).sum()
        };
        let x = |c: usize| -> AB::Expr { pre[c].into() };
        let assert_bits = |b: &mut AB, start: usize, n: usize| {
            for &v in &local[start..start + n] {
                b.assert_bool(v);
            }
        };
        let t: RowTerms<AB::Expr> = row_terms(&local);

        if groups::on(CP_Q1) {
            assert_bits(b, Q1B, K * QBITS);
        }
        if groups::on(CP_BIT) {
            b.assert_bool(local[B]);
        }
        if groups::on(CP_RND) {
            assert_bits(b, YB, 2 * YBITS);
            let slack = k(Y_SPAN) - col(&local, B) - bits(&local, YB, YBITS);
            b.assert_eq(bits(&local, YS, YBITS), slack);
        }
        if groups::on(CP_Q2) {
            assert_bits(b, Q2B, QBITS);
        }
        // m' limb j = Σ_u b[16j + u]·2^u, summed over the 16 rows of the limb (m descending).
        let mw = col(&local, MW);
        if groups::on(CP_M) {
            b.when_first_row().assert_eq(mw.clone(), col(&local, B));
            let restart = AB::Expr::ONE - x(P_MSTART_NEXT);
            b.when_transition()
                .assert_eq(col(&next, MW), restart * mw.double() + col(&next, B));
        }
        if groups::on(CP_MSEND) {
            let tag = x(P_MIDX) + AB::Expr::from_u32(TAG_M);
            b.push_interaction(CPL_BUS, [tag, mw], Count::bounded(x(P_MEND), 1));
        }
        // PRF limb g = Σ_u nibble[4g + u]·16^u; coefficient m's noise is b0 + b1 − b2 − b3, so
        // Boolean bits put s, e and Encrypt's noise in [−2, 2] with the CBD_2 distribution.
        if groups::on(CP_CBD) {
            assert_bits(b, RB, 4 * SLOTS);
        }
        let nib = |row: &[AB::Var], n: usize| bits(row, RB + 4 * n, 4);
        let restart = AB::Expr::ONE - x(P_GSTART_NEXT);
        for n in 0..SLOTS {
            let pw = col(&local, PW + n);
            if groups::on(CP_PW) {
                b.when_first_row().assert_eq(pw.clone(), nib(&local, n));
                b.when_transition().assert_eq(
                    col(&next, PW + n),
                    restart.clone() * pw.clone() * k(16) + nib(&next, n),
                );
            }
            if groups::on(CP_PRF) {
                let tag = x(P_LIDX) + AB::Expr::from_u32(TAG_PRF + (PRF_LIMBS * n) as u32);
                b.push_interaction(CPL_BUS, [tag, pw], -Count::bounded(x(P_LEND), 1));
            }
        }
        for xi in 0..=K {
            let cb = cblk(xi);
            let [g_range, g_quot] = if xi < K {
                [CP_UR, CP_QU]
            } else {
                [CP_VR, CP_QV]
            };
            let g_comp = if xi < K { CP_CU } else { CP_CV };
            let val = bits(&local, cb.val, VBITS);
            if groups::on(g_range) {
                assert_bits(b, cb.val, 2 * VBITS);
                b.assert_eq(bits(&local, cb.slack, VBITS), k(Q - 1) - val.clone());
            }
            if groups::on(g_quot) {
                assert_bits(b, cb.quot, QBITS);
            }
            // Compress_d(x) = c mod 2^d with 2^d·x + ⌊q/2⌋ = q·c + rem, rem ∈ [0, q).
            if groups::on(g_comp) {
                assert_bits(b, cb.c, cb.cbits);
                assert_bits(b, cb.rem, 2 * VBITS);
                let rem = bits(&local, cb.rem, VBITS);
                b.assert_eq(bits(&local, cb.rslack, VBITS), k(Q - 1) - rem.clone());
                b.assert_eq(
                    val * k(1 << cb.d) + k(Q / 2),
                    bits(&local, cb.c, cb.cbits) * k(Q) + rem,
                );
            }
        }
        // eqC = [c' == ct], both ways: eqC = 1 forces every compressed coefficient equal (CP-EQC);
        // eqC = 0 needs exactly one picked coefficient whose difference has an inverse (CP-PICK).
        let eqc = col(&local, EQC);
        if groups::on(CP_EQC) {
            b.assert_bool(eqc.clone());
            for xi in 0..=K {
                let cb = cblk(xi);
                let d = bits(&local, cb.c, cb.d as usize) - x(P_C + xi);
                b.assert_zero(eqc.clone() * d);
            }
        }
        if groups::on(CP_EQK) {
            b.when_transition().assert_eq(col(&next, EQC), eqc.clone());
        }
        if groups::on(CP_PICK) {
            for xi in 0..=K {
                let cb = cblk(xi);
                let d = bits(&local, cb.c, cb.d as usize) - x(P_C + xi);
                let pick = col(&local, PK + xi);
                b.assert_bool(pick.clone());
                b.assert_zero(pick * (d * col(&local, PI + xi) - AB::Expr::ONE));
            }
            let picks = |row: &[AB::Var]| -> AB::Expr { (0..=K).map(|xi| col(row, PK + xi)).sum() };
            let pks = col(&local, PKS);
            b.when_first_row().assert_eq(pks.clone(), picks(&local));
            b.when_transition()
                .assert_eq(col(&next, PKS), pks.clone() + picks(&next));
            b.when_last_row().assert_eq(pks + eqc, AB::Expr::ONE);
        }
        if groups::on(CP_EQH) {
            let fields = [AB::Expr::from_u32(TAG_EQH), col(&local, EQH)];
            b.push_interaction(CPL_BUS, fields, -Count::bounded(x(P_FIRST), 1));
        }
        if groups::on(CP_NOTBOTH) {
            b.when_first_row()
                .assert_zero(col(&local, EQC) * col(&local, EQH));
        }
        let groups_on = [
            groups::on(CP_KEY),
            groups::on(CP_DEC),
            groups::on(CP_ENCU),
            groups::on(CP_ENCV),
        ];
        for id in 0..IDS {
            let on = match id {
                ID_KEY..ID_DEC => groups_on[0],
                ID_DEC => groups_on[1],
                ID_U..ID_V => groups_on[2],
                _ => groups_on[3],
            };
            if !on {
                continue;
            }
            for (kk, &w) in self.c.roots.iter().enumerate() {
                let e = self.identity(&t, id, kk);
                let d = col(&local, acc(id, kk));
                let wd = d.clone() * AB::F::from_u64(w);
                b.when_first_row().assert_zero(d);
                b.when_transition()
                    .assert_eq(col(&next, acc(id, kk)), wd.clone() + e.clone());
                let last = match self.target(id, kk) {
                    Some(c) => wd + e + AB::Expr::from_u64(c),
                    None => wd + e,
                };
                b.when_last_row().assert_zero(last);
            }
        }
    }
}

/// Integer values the T_cpoly trace is a function of, indexed `[poly][m]`. Honest values come
/// from `CpolyValues::new`; tests edit them to build cheating traces.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub(crate) struct CpolyValues {
    /// PRF outputs of the CBD slots (Encrypt's seven, then KeyGen's six) and their CBD noise,
    /// which tests may edit apart from the bytes.
    pub prf: [[u8; PRF_LEN]; SLOTS],
    pub noise: [Poly; SLOTS],
    pub q1: [Poly; K],
    /// `m'` bits.
    pub b: Poly,
    pub y: Poly,
    pub q2: Poly,
    /// `u_0..2` then `v`, each with its reduction quotient and `Compress_d` quotient, remainder.
    pub val: [Poly; K + 1],
    pub quot: [Poly; K + 1],
    pub c: [Poly; K + 1],
    pub rem: [Poly; K + 1],
    pub eqc: bool,
    /// `poly·N + m` of the coefficient whose difference is inverted when `eqc = 0`.
    pub pick: u32,
    pub eqh: bool,
}

/// `q`-reduction `(x mod q, (x − x mod q)/q)`.
fn reduce(x: i64) -> (i64, i64) {
    let r = modq(x);
    (r, (x - r) / Q)
}

impl CpolyValues {
    /// Every value from the PRF outputs and the public side; the same work whatever the
    /// ciphertext.
    pub(crate) fn new(
        pk: &PublicKey,
        ct: &Ciphertext,
        prf: &[[u8; PRF_LEN]; SLOTS],
        eqh: bool,
    ) -> Box<Self> {
        let mut v = Box::new(CpolyValues {
            prf: *prf,
            noise: core::array::from_fn(|n| cbd2(&prf[n])),
            q1: [[0; N]; K],
            b: [0; N],
            y: [0; N],
            q2: [0; N],
            val: [[0; N]; K + 1],
            quot: [[0; N]; K + 1],
            c: [[0; N]; K + 1],
            rem: [[0; N]; K + 1],
            eqc: false,
            pick: 0,
            eqh,
        });
        v.key_part(pk);
        v.dec_part(ct);
        v.enc_part(pk, ct);
        v
    }

    pub(crate) fn s(&self) -> &[Poly] {
        &self.noise[KEY0..KEY0 + K]
    }

    pub(crate) fn e(&self) -> &[Poly] {
        &self.noise[KEY0 + K..]
    }

    /// `q1 = (A·s + e − t)/q`.
    pub(crate) fn key_part(&mut self, pk: &PublicKey) {
        for i in 0..K {
            let mut x = self.e()[i];
            for (aij, sj) in pk.a[i].iter().zip(self.s()) {
                mul_add(&mut x, aij, sj);
            }
            for ((q, xm), tm) in self.q1[i].iter_mut().zip(&x).zip(&pk.t[i]) {
                *q = (xm - tm) / Q;
            }
            x.zeroize();
        }
    }

    /// `b = Compress_1(w)`, `y` and `q2` for `w = v' − sᵀ·u'`.
    pub(crate) fn dec_part(&mut self, ct: &Ciphertext) {
        let mut w = ct.v;
        for (uj, sj) in ct.u.iter().zip(self.s()) {
            let mut su = [0i64; N];
            mul_add(&mut su, uj, sj);
            for (x, s) in w.iter_mut().zip(&su) {
                *x -= s;
            }
            su.zeroize();
        }
        for (m, &wm) in w.iter().enumerate() {
            let b = compress(1, modq(wm));
            // y ≡ w − b·⌈q/2⌋ centered: in [−832, 832 − b] exactly when b is Compress_1(w).
            let (r, _) = reduce(wm - HALF_Q * b);
            let y = r - Q * i64::from(r > Q / 2);
            self.b[m] = b;
            self.y[m] = y;
            self.q2[m] = (wm - HALF_Q * b - y) / Q;
        }
        w.zeroize();
    }

    /// `u = Aᵀ·r + e1`, `v = tᵀ·r + e2 + ⌈q/2⌋·b` reduced and compressed, from Encrypt's noise
    /// slots `r_0..2, e1_0..2, e2`, then the `eqC` flag.
    pub(crate) fn enc_part(&mut self, pk: &PublicKey, ct: &Ciphertext) {
        let noise = &self.noise;
        let mut sums = [[0i64; N]; K + 1];
        for (i, sum) in sums.iter_mut().take(K).enumerate() {
            *sum = noise[K + i];
            for (aj, rj) in pk.a.iter().zip(noise.iter()) {
                mul_add(sum, &aj[i], rj);
            }
        }
        sums[K] = core::array::from_fn(|m| noise[2 * K][m] + HALF_Q * self.b[m]);
        for (tj, rj) in pk.t.iter().zip(noise.iter()) {
            mul_add(&mut sums[K], tj, rj);
        }
        for (xi, sum) in sums.iter().enumerate() {
            let d = if xi < K { DU } else { DV };
            for (m, &x) in sum.iter().enumerate() {
                let (val, quot) = reduce(x);
                let num = (val << d) + Q / 2;
                self.val[xi][m] = val;
                self.quot[xi][m] = quot;
                self.c[xi][m] = num / Q;
                self.rem[xi][m] = num % Q;
            }
        }
        sums.zeroize();
        self.refresh_eq(ct);
    }

    /// `eqC` and the first differing coefficient from the compress quotients `c`, by a
    /// constant-time scan of all 1024.
    pub(crate) fn refresh_eq(&mut self, ct: &Ciphertext) {
        let differs = (0..=K).flat_map(|xi| {
            let d = if xi < K { DU } else { DV };
            let c = &self.c[xi];
            (0..N).map(move |m| {
                let low = (c[m] & ((1 << d) - 1)) as u64;
                !low.ct_eq(&(ct_coeff(ct, xi, m) as u64))
            })
        });
        let (found, pick) = first_set(differs);
        self.eqc = bool::from(!found);
        self.pick = pick;
    }

    /// Whether every value is in the range its constraints allow (an honest witness always is);
    /// no early exit.
    pub(crate) fn in_range(&self) -> bool {
        let q = |x: &i64| (-Q_OFFSET..Q_OFFSET).contains(x);
        let mut ok = self.q1.iter().flatten().fold(true, |a, x| a & q(x));
        ok &= self.q2.iter().fold(true, |a, x| a & q(x));
        ok &= self.quot.iter().flatten().fold(true, |a, x| a & q(x));
        (0..N).fold(ok, |a, m| {
            a & (-Y_OFF..=Y_OFF - self.b[m]).contains(&self.y[m])
        })
    }
}

fn ct_coeff(ct: &Ciphertext, xi: usize, m: usize) -> i64 {
    if xi < K { ct.c1[xi][m] } else { ct.c2[m] }
}

/// Low `cells.len()` bits of `x` (two's complement when negative), so an out-of-range value
/// leaves an unmet constraint.
fn write_bits(cells: &mut [Val], x: i64) {
    for (i, cell) in cells.iter_mut().enumerate() {
        *cell = Val::from_bool((x >> i) & 1 == 1);
    }
}

/// Full-width T_cpoly trace (`ring` zero columns appended) from `v`, without checking it.
pub(crate) fn fill_cpoly(air: &CpolyAir, v: &CpolyValues, ring: usize) -> RowMajorMatrix<Val> {
    let width = CPOLY_WIDTH + ring;
    let mut t = RowMajorMatrix::new(Val::zero_vec(CPOLY_HEIGHT * width), width);
    for (r, row) in t.values.chunks_exact_mut(width).enumerate() {
        fill_row(air, row, v, N - 1 - r);
    }
    derive(air, &mut t);
    t
}

fn fill_row(air: &CpolyAir, row: &mut [Val], v: &CpolyValues, m: usize) {
    for j in 0..K {
        write_bits(&mut row[Q1B + j * QBITS..][..QBITS], v.q1[j][m] + Q_OFFSET);
    }
    row[B] = Val::from_i64(v.b[m]);
    write_bits(&mut row[YB..YS], v.y[m] + Y_OFF);
    write_bits(&mut row[YS..Q2B], Y_SPAN - v.b[m] - v.y[m] - Y_OFF);
    write_bits(&mut row[Q2B..RB], v.q2[m] + Q_OFFSET);
    for (n, bytes) in v.prf.iter().enumerate() {
        let nib = i64::from(bytes[m / 2] >> (4 * (m % 2)));
        write_bits(&mut row[RB + 4 * n..][..4], nib);
    }
    for xi in 0..=K {
        let cb = cblk(xi);
        let (val, rem) = (v.val[xi][m], v.rem[xi][m]);
        write_bits(&mut row[cb.val..][..VBITS], val);
        write_bits(&mut row[cb.slack..][..VBITS], Q - 1 - val);
        write_bits(&mut row[cb.quot..][..QBITS], v.quot[xi][m] + Q_OFFSET);
        write_bits(&mut row[cb.c..][..cb.cbits], v.c[xi][m]);
        write_bits(&mut row[cb.rem..][..VBITS], rem);
        write_bits(&mut row[cb.rslack..][..VBITS], Q - 1 - rem);
        let low = v.c[xi][m] & ((1 << cb.d) - 1);
        let d = Val::from_i64(low - air.c.c[xi][m]);
        let picked = v.pick.ct_eq(&((xi * N + m) as u32)) & !Choice::from(u8::from(v.eqc));
        row[PK + xi] = Val::from_u8(picked.unwrap_u8());
        row[PI + xi] = inv_or_zero(d);
    }
    row[EQC] = Val::from_bool(v.eqc);
    row[EQH] = Val::from_bool(v.eqh);
}

/// Running columns (`MW`, `PW`, `PKS`) and accumulators from the row cells, so they satisfy
/// every transition whatever the cells hold.
pub(crate) fn derive(air: &CpolyAir, t: &mut RowMajorMatrix<Val>) {
    let width = t.width;
    let (mut mw, mut pks) = (Val::ZERO, Val::ZERO);
    let mut pw = [Val::ZERO; SLOTS];
    let bits = |row: &[Val], start: usize, n: usize| -> Val {
        (0..n).map(|i| row[start + i] * Val::from_u64(1 << i)).sum()
    };
    for (r, row) in t.values.chunks_exact_mut(width).enumerate() {
        mw = if r % 16 == 0 {
            row[B]
        } else {
            mw.double() + row[B]
        };
        row[MW] = mw;
        for (n, p) in pw.iter_mut().enumerate() {
            let nib = bits(row, RB + 4 * n, 4);
            *p = if r % 4 == 0 {
                nib
            } else {
                *p * Val::from_u8(16) + nib
            };
            row[PW + n] = *p;
        }
        pks += (0..=K).map(|xi| row[PK + xi]).sum::<Val>();
        row[PKS] = pks;
    }
    let w: Vec<Val> = air.c.roots.iter().map(|&x| Val::from_u64(x)).collect();
    let mut d = vec![Val::ZERO; IDS * N];
    for row in t.values.chunks_exact_mut(width) {
        row[ACC..ACC + IDS * N].copy_from_slice(&d);
        let terms: RowTerms<Val> = row_terms(row);
        for id in 0..IDS {
            for (kk, &wk) in w.iter().enumerate() {
                let x = &mut d[id * N + kk];
                *x = *x * wk + air.identity(&terms, id, kk);
            }
        }
    }
    d.fill(Val::ZERO);
    core::hint::black_box(&d);
}

#[cfg(test)]
mod tests {
    use super::*;

    /// CP-RND's range is exactly Compress_1: for every residue `x` and bit `b`, some
    /// `y ∈ [−832, 832 − b]` has `x ≡ ⌈q/2⌋·b + y (mod q)` iff `b = Compress_1(x)`.
    #[test]
    fn rounding_range_is_compress_1() {
        for x in 0..Q {
            for b in 0..2 {
                let fits = (-Y_OFF..=Y_OFF - b).any(|y| (HALF_Q * b + y - x).rem_euclid(Q) == 0);
                assert_eq!(fits, compress(1, x) == b, "x {x} b {b}");
            }
        }
    }

    /// Every bit group of the layout fits its range: the widest honest values and the `p/2`
    /// bound of the identities (README §Soundness).
    #[test]
    fn identities_stay_below_half_p() {
        let ring = (K as i64) * (N as i64) * (Q - 1) * 2;
        let quot = Q * Q_OFFSET;
        let worst = ring + Q + HALF_Q + (1 << YBITS) + quot;
        assert!(worst < 1 << 25 && (worst as u64) < Val::ORDER_U64 / 2);
        assert!(
            (ring + Q + HALF_Q + Y_OFF) / Q < Q_OFFSET,
            "honest quotients fit"
        );
    }
}
