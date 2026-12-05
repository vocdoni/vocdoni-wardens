//! T_hash (README §T_hash): one row per Keccak-f permutation of the statement, each a fresh
//! single-block sponge. Row 0 is `G = SHA3-512(m' || H(ek))`, rows 1..=7 are
//! `PRF(r', N) = SHAKE256(r' || N)` and row 8 is the wardens stream
//! `SHAKE256(76 02 04 i || K' || ctx)`. Each row receives its permutation from T_keccak under a
//! tag the verifier fixes; private limbs travel on the `cpl` bus to and from T_cpoly.

use ballot::keccak_ref::keccak_f1600;
use circuit::bus::{KECCAK_BUS, TAG_KECCAK};
use circuit::config::MIN_TABLE_HEIGHT;
use p3_air::WindowAccess;
use p3_field::{Field, PrimeCharacteristicRing, PrimeField64};
use p3_lookup::{Count, InteractionBuilder};
use p3_matrix::dense::RowMajorMatrix;
use zeroize::Zeroizing;

use crate::Val;
use crate::groups;
use crate::native::PRF_CALLS;

pub const CG_RECV: &str = "CG-RECV";
pub const CG_BLK: &str = "CG-BLK";
pub const CG_HEK: &str = "CG-HEK";
pub const CG_CTX: &str = "CG-CTX";
pub const CG_M: &str = "CG-M";
pub const CG_K: &str = "CG-K";
pub const CG_R: &str = "CG-R";
pub const CG_PRF: &str = "CG-PRF";
pub const CG_EQH: &str = "CG-EQH";

/// The statement's private limb bus, `(tag, value)`, between T_cpoly and T_hash.
pub const CPL_BUS: &str = "cpl";
/// `eqH`, T_hash → T_cpoly.
pub const TAG_EQH: u32 = 1;
/// Limb `j < 16` of `m'`, T_cpoly → G.
pub const TAG_M: u32 = 0x10;
/// Limb `j < 16` of `r'`, G → each PRF row.
pub const TAG_R: u32 = 0x20;
/// Limb `j < 16` of `K'`, G → stream.
pub const TAG_K: u32 = 0x30;
/// Limb `g < 64` of PRF output `N`: `TAG_PRF + 64·N + g`, PRF row → T_cpoly.
pub const TAG_PRF: u32 = 0x100;

pub const PERMS: usize = 2 + PRF_CALLS;
pub const ROW_G: usize = 0;
pub const ROW_STREAM: usize = PERMS - 1;
pub const HASH_HEIGHT: usize = MIN_TABLE_HEIGHT;
const _: () = assert!(PERMS <= HASH_HEIGHT && ROW_STREAM == 1 + PRF_CALLS);

/// 16-bit limbs of the 17 SHAKE256 rate lanes of a permutation input.
pub const IN_LIMBS: usize = 68;
/// 16-bit limbs of all 25 output lanes.
pub const OUT_LIMBS: usize = 100;
const RATE_LANES: usize = 17;
const LANES: usize = 25;
/// `r'` is G's output bytes 32..64, limbs 16..31.
const R_OUT: usize = 16;
/// PRF output limbs: 128 bytes.
pub const PRF_LIMBS: usize = 64;
/// `76 02` as a LE limb, then `04 i`.
const HDR0: u16 = 0x0276;
const KIND_STREAM: u64 = 0x04;

// Main columns.
pub(crate) const IN: usize = 0;
pub(crate) const OUT: usize = IN + IN_LIMBS;
pub(crate) const EQH: usize = OUT + OUT_LIMBS;
pub(crate) const PICK: usize = EQH + 1;
pub(crate) const PINV: usize = PICK + 16;
pub const HASH_WIDTH: usize = PINV + 16;

// Preprocessed columns.
const USED: usize = 0;
const GROW: usize = 1;
const PROW: usize = 2;
const SROW: usize = 3;
const TAG0: usize = 4;
const PRFN: usize = 5;
pub const HASH_PRE_WIDTH: usize = 6;

/// What fixes input limb `j` of a row kind; one rule per limb and kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Limb {
    Const(u16),
    /// Limb `j` of `m'`, received from T_cpoly.
    Msg(usize),
    /// Limb `j` of `H(ek)`.
    Hek(usize),
    /// Limb `j` of `r'`, received from G.
    R(usize),
    /// `N | 0x1F << 8`: the PRF counter byte then the SHAKE padding.
    PrfN,
    /// Limb `j` of `K'`, received from G.
    Key(usize),
    /// `0x04 | i << 8`.
    Index,
    /// Limb `j` of ctx.
    Ctx(usize),
}

/// G absorbs `m' || H(ek)` (64 bytes) at SHA3-512's rate of 72 bytes: `0x06` at byte 64, `0x80`
/// at byte 71, and lanes 9..16 are capacity, zero.
pub(crate) fn g_rule(j: usize) -> Limb {
    match j {
        0..16 => Limb::Msg(j),
        16..32 => Limb::Hek(j - 16),
        32 => Limb::Const(0x0006),
        35 => Limb::Const(0x8000),
        _ => Limb::Const(0),
    }
}

/// PRF rows absorb `r' || N` (33 bytes) at SHAKE256's rate.
pub(crate) fn prf_rule(j: usize) -> Limb {
    match j {
        0..16 => Limb::R(j),
        16 => Limb::PrfN,
        _ if j == IN_LIMBS - 1 => Limb::Const(0x8000),
        _ => Limb::Const(0),
    }
}

/// The stream row absorbs `76 02 04 i || K' || ctx` (68 bytes), as `wardens_crypto::shake_keyed`.
pub(crate) fn stream_rule(j: usize) -> Limb {
    match j {
        0 => Limb::Const(HDR0),
        1 => Limb::Index,
        2..18 => Limb::Key(j - 2),
        18..34 => Limb::Ctx(j - 18),
        34 => Limb::Const(0x001F),
        _ if j == IN_LIMBS - 1 => Limb::Const(0x8000),
        _ => Limb::Const(0),
    }
}

/// Little-endian limb `j` of `b`.
pub(crate) fn le16(b: &[u8; 32], j: usize) -> u16 {
    u16::from_le_bytes([b[2 * j], b[2 * j + 1]])
}

/// The hash table of one complaint: `H(ek)`, the warden index, ctx and `h` are AIR constants.
#[derive(Clone, Debug)]
pub struct HashAir {
    pub h_ek: [u8; 32],
    pub index: u8,
    pub ctx: [u8; 32],
    pub h: [u8; 32],
}

impl HashAir {
    pub fn preprocessed<F: Field>(&self) -> RowMajorMatrix<F> {
        let mut m = RowMajorMatrix::new(F::zero_vec(HASH_HEIGHT * HASH_PRE_WIDTH), HASH_PRE_WIDTH);
        for (r, row) in m
            .values
            .as_chunks_mut::<HASH_PRE_WIDTH>()
            .0
            .iter_mut()
            .enumerate()
        {
            if r >= PERMS {
                continue;
            }
            row[USED] = F::ONE;
            row[GROW] = F::from_bool(r == ROW_G);
            row[PROW] = F::from_bool(r != ROW_G && r != ROW_STREAM);
            row[SROW] = F::from_bool(r == ROW_STREAM);
            row[TAG0] = F::from_u64(u64::from(TAG_KECCAK) + 64 * r as u64);
            if r != ROW_G && r != ROW_STREAM {
                row[PRFN] = F::from_usize(r - 1);
            }
        }
        m
    }

    pub fn eval<AB: InteractionBuilder>(&self, b: &mut AB) {
        let main = b.main();
        let local: Vec<AB::Var> = main.current_slice().to_vec();
        let pre: Vec<AB::Var> = b.preprocessed().current_slice().to_vec();
        if local.len() < HASH_WIDTH || pre.len() < HASH_PRE_WIDTH {
            // Unreachable: every builder sizes the windows from the AIR. Fail closed anyway.
            b.assert_zero(AB::Expr::ONE);
            return;
        }
        let k = |x: u64| AB::Expr::from_u64(x);
        let x = |c: usize| -> AB::Expr { pre[c].into() };
        let inp = |j: usize| -> AB::Expr { local[IN + j].into() };
        let out = |j: usize| -> AB::Expr { local[OUT + j].into() };
        let (grow, prow, srow) = (x(GROW), x(PROW), x(SROW));

        // All 50 lane tuples of the row's permutation; the capacity input is the constant 0.
        if groups::on(CG_RECV) {
            for lane in 0..LANES {
                let tag = |io: usize| x(TAG0) + AB::Expr::from_usize(2 * lane + io);
                let input = (0..4).map(|t| {
                    if lane < RATE_LANES {
                        inp(4 * lane + t)
                    } else {
                        AB::Expr::ZERO
                    }
                });
                let output = (0..4).map(|t| out(4 * lane + t));
                let count = || -Count::bounded(x(USED), 1);
                let fields: Vec<AB::Expr> = core::iter::once(tag(0)).chain(input).collect();
                b.push_interaction(KECCAK_BUS, fields, count());
                let fields: Vec<AB::Expr> = core::iter::once(tag(1)).chain(output).collect();
                b.push_interaction(KECCAK_BUS, fields, count());
            }
        }
        if groups::on(CG_BLK) {
            for j in 0..IN_LIMBS {
                // Constant rules, merged across row kinds that share the constant.
                let rules = [
                    (g_rule(j), &grow),
                    (prf_rule(j), &prow),
                    (stream_rule(j), &srow),
                ];
                let mut done = [false; 3];
                for a in 0..3 {
                    let Limb::Const(c) = rules[a].0 else { continue };
                    if done[a] {
                        continue;
                    }
                    let mut sel = AB::Expr::ZERO;
                    for (bk, (rule, s)) in rules.iter().enumerate() {
                        if *rule == Limb::Const(c) {
                            done[bk] = true;
                            sel += (*s).clone();
                        }
                    }
                    b.assert_zero(sel * (inp(j) - k(c.into())));
                }
                if prf_rule(j) == Limb::PrfN {
                    b.assert_zero(prow.clone() * (inp(j) - x(PRFN) - k(0x1F00)));
                }
            }
        }
        if groups::on(CG_HEK) {
            for j in 0..16 {
                let c = k(le16(&self.h_ek, j).into());
                b.assert_zero(grow.clone() * (inp(16 + j) - c));
            }
        }
        if groups::on(CG_CTX) {
            let hdr = KIND_STREAM + 256 * u64::from(self.index);
            b.assert_zero(srow.clone() * (inp(1) - k(hdr)));
            for j in 0..16 {
                let c = k(le16(&self.ctx, j).into());
                b.assert_zero(srow.clone() * (inp(18 + j) - c));
            }
        }
        let tag = |base: u32, j: usize| AB::Expr::from_u32(base) + AB::Expr::from_usize(j);
        if groups::on(CG_M) {
            for j in 0..16 {
                let count = -Count::bounded(grow.clone(), 1);
                b.push_interaction(CPL_BUS, [tag(TAG_M, j), inp(j)], count);
            }
        }
        if groups::on(CG_K) {
            for j in 0..16 {
                b.push_interaction(
                    CPL_BUS,
                    [tag(TAG_K, j), out(j)],
                    Count::bounded(grow.clone(), 1),
                );
                let count = -Count::bounded(srow.clone(), 1);
                b.push_interaction(CPL_BUS, [tag(TAG_K, j), inp(2 + j)], count);
            }
        }
        if groups::on(CG_R) {
            for j in 0..16 {
                // One send serves the seven PRF rows.
                let count = Count::bounded(grow.clone() * k(PRF_CALLS as u64), PRF_CALLS as u32);
                b.push_interaction(CPL_BUS, [tag(TAG_R, j), out(R_OUT + j)], count);
                let count = -Count::bounded(prow.clone(), 1);
                b.push_interaction(CPL_BUS, [tag(TAG_R, j), inp(j)], count);
            }
        }
        if groups::on(CG_PRF) {
            for g in 0..PRF_LIMBS {
                let t = tag(TAG_PRF, g) + x(PRFN) * k(64);
                b.push_interaction(CPL_BUS, [t, out(g)], Count::bounded(prow.clone(), 1));
            }
        }
        // eqH = [X[0..32] == h], both ways: eqH = 1 forces every limb equal; eqH = 0 needs one
        // picked limb whose difference has an inverse.
        if groups::on(CG_EQH) {
            let eqh: AB::Expr = local[EQH].into();
            b.assert_bool(eqh.clone());
            let mut picks = AB::Expr::ZERO;
            for j in 0..16 {
                let d = out(j) - k(le16(&self.h, j).into());
                let pick: AB::Expr = local[PICK + j].into();
                b.assert_bool(pick.clone());
                b.assert_zero(srow.clone() * eqh.clone() * d.clone());
                b.assert_zero((AB::Expr::ONE - srow.clone()) * pick.clone());
                b.assert_zero(pick.clone() * (d * local[PINV + j].into() - AB::Expr::ONE));
                picks += pick;
            }
            b.assert_zero(srow.clone() * (picks + eqh.clone() - AB::Expr::ONE));
            b.push_interaction(
                CPL_BUS,
                [AB::Expr::from_u32(TAG_EQH), eqh],
                Count::bounded(srow, 1),
            );
        }
    }
}

/// The private byte strings the rows absorb besides public constants.
pub(crate) struct Absorbed<'a> {
    pub m: &'a [u8; 32],
    pub r: &'a [u8; 32],
    pub k: &'a [u8; 32],
}

/// Value of limb rule `rule` for PRF counter `n`.
fn limb_value(air: &HashAir, a: &Absorbed, rule: Limb, n: usize) -> u64 {
    u64::from(match rule {
        Limb::Const(c) => c,
        Limb::Msg(j) => le16(a.m, j),
        Limb::Hek(j) => le16(&air.h_ek, j),
        Limb::R(j) => le16(a.r, j),
        Limb::PrfN => n as u16 | 0x1F00,
        Limb::Key(j) => le16(a.k, j),
        Limb::Index => KIND_STREAM as u16 | u16::from(air.index) << 8,
        Limb::Ctx(j) => le16(&air.ctx, j),
    })
}

/// The permutation inputs of the nine rows from the limb rules, capacity zero.
pub(crate) fn perm_inputs(air: &HashAir, a: &Absorbed) -> Zeroizing<Vec<[u64; 25]>> {
    let mut out = Zeroizing::new(Vec::with_capacity(PERMS));
    for r in 0..PERMS {
        let mut st = [0u64; 25];
        for j in 0..IN_LIMBS {
            let rule = match r {
                ROW_G => g_rule(j),
                ROW_STREAM => stream_rule(j),
                _ => prf_rule(j),
            };
            st[j / 4] |= limb_value(air, a, rule, r.saturating_sub(1)) << (16 * (j % 4));
        }
        out.push(st);
    }
    out
}

pub(crate) fn state_limb(state: &[u64; 25], j: usize) -> u64 {
    (state[j / 4] >> (16 * (j % 4))) & 0xFFFF
}

/// `x^(p−2)`: the inverse, or 0 for 0, by one exponentiation whatever `x` is.
pub(crate) fn inv_or_zero(x: Val) -> Val {
    x.exp_u64(Val::ORDER_U64 - 2)
}

/// What the T_hash trace is a function of; tests edit it to build cheating traces.
#[derive(Clone)]
pub(crate) struct HashValues {
    pub inputs: Zeroizing<Vec<[u64; 25]>>,
    pub eqh: bool,
    /// The limb whose difference to `h` is inverted when `eqh = 0`.
    pub pick: Option<usize>,
}

impl HashValues {
    /// `eqh` and the first differing limb from the stream row's output.
    pub(crate) fn new(air: &HashAir, inputs: Zeroizing<Vec<[u64; 25]>>) -> Self {
        let mut st = inputs[ROW_STREAM];
        keccak_f1600(&mut st);
        let mut pick = None;
        for j in (0..16).rev() {
            let differs = state_limb(&st, j) != u64::from(le16(&air.h, j));
            pick = if differs { Some(j) } else { pick };
        }
        st.fill(0);
        Self {
            inputs,
            eqh: pick.is_none(),
            pick,
        }
    }
}

/// Full-width T_hash trace (`ring` zero columns appended) from `v`, without checking it.
pub(crate) fn fill_hash(air: &HashAir, v: &HashValues, ring: usize) -> RowMajorMatrix<Val> {
    let width = HASH_WIDTH + ring;
    let mut t = RowMajorMatrix::new(Val::zero_vec(HASH_HEIGHT * width), width);
    for (r, row) in t.values.chunks_exact_mut(width).enumerate() {
        let Some(input) = v.inputs.get(r) else {
            continue;
        };
        let mut output = Zeroizing::new(*input);
        keccak_f1600(&mut output);
        for j in 0..IN_LIMBS {
            row[IN + j] = Val::from_u64(state_limb(input, j));
        }
        for j in 0..OUT_LIMBS {
            row[OUT + j] = Val::from_u64(state_limb(&output, j));
        }
        if r == ROW_STREAM {
            row[EQH] = Val::from_bool(v.eqh);
            for j in 0..16 {
                let d = row[OUT + j] - Val::from_u16(le16(&air.h, j));
                row[PICK + j] = Val::from_bool(v.pick == Some(j));
                row[PINV + j] = inv_or_zero(d);
            }
        }
    }
    t
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::native::{g, prf, shake256};

    fn air() -> HashAir {
        HashAir {
            h_ek: [0x11; 32],
            index: 3,
            ctx: core::array::from_fn(|i| i as u8),
            h: [0x22; 32],
        }
    }

    fn lane_bytes(st: &[u64; 25], n: usize) -> Vec<u8> {
        st.iter().flat_map(|l| l.to_le_bytes()).take(n).collect()
    }

    /// The limb rules rebuild exactly the blocks SHA3-512 and SHAKE256 absorb: each row's
    /// permutation output is what the sha3, shake and wardens crates compute.
    #[test]
    fn rows_compute_g_prf_and_the_wardens_stream() {
        let a = air();
        let (m, k) = ([0x5Au8; 32], [0xC3u8; 32]);
        let (kp, r) = g(&m, &a.h_ek);
        let abs = Absorbed {
            m: &m,
            r: &r,
            k: &k,
        };
        let inputs = perm_inputs(&a, &abs);
        let mut out = inputs.to_vec();
        out.iter_mut().for_each(keccak_f1600);
        assert_eq!(lane_bytes(&out[ROW_G], 64), [kp, r].concat());
        for n in 0..PRF_CALLS {
            assert_eq!(lane_bytes(&out[1 + n], 128), prf(&r, n as u8), "PRF {n}");
        }
        let want = crate::native::stream_h(&k, &a.ctx, a.index);
        assert_eq!(lane_bytes(&out[ROW_STREAM], 32), want);
        let mut x = [0u8; 32];
        shake256(
            &[&wardens_crypto::shake_header(a.index), &k, &a.ctx],
            &mut x,
        );
        assert_eq!(x, want);
    }

    #[test]
    fn eqh_and_pick_follow_the_stream_output() {
        let mut a = air();
        let (m, k) = ([1u8; 32], [2u8; 32]);
        let (_, r) = g(&m, &a.h_ek);
        let abs = Absorbed {
            m: &m,
            r: &r,
            k: &k,
        };
        let v = HashValues::new(&a, perm_inputs(&a, &abs));
        assert!(!v.eqh && v.pick == Some(0));
        a.h = crate::native::stream_h(&k, &a.ctx, a.index);
        a.h[5] ^= 1;
        let v = HashValues::new(&a, perm_inputs(&a, &abs));
        assert_eq!(v.pick, Some(2));
        a.h[5] ^= 1;
        let v = HashValues::new(&a, perm_inputs(&a, &abs));
        assert!(v.eqh && v.pick.is_none());
    }
}
