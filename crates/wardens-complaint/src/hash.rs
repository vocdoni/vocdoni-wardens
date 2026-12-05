//! T_hash (README §T_hash): one row per Keccak-f permutation of the statement, each a fresh
//! single-block sponge. Row 0 is KeyGen's `G(d || 3)`, rows 1..=6 `PRF(σ, 0..5)`, row 7 is
//! Decaps' `G(m' || H(ek))`, rows 8..=14 `PRF(r', 0..6)` and row 15 the wardens stream
//! `SHAKE256(76 02 04 i || K' || ctx)`. Each row receives its permutation from T_keccak under a
//! tag the verifier fixes; private limbs travel on the `cpl` bus to and from T_cpoly.

use ballot::keccak_ref::keccak_f1600;
use circuit::bus::{KECCAK_BUS, TAG_KECCAK};
use circuit::config::MIN_TABLE_HEIGHT;
use p3_air::WindowAccess;
use p3_field::{Field, PrimeCharacteristicRing, PrimeField64};
use p3_lookup::{Count, InteractionBuilder};
use p3_matrix::dense::RowMajorMatrix;
use subtle::{Choice, ConditionallySelectable, ConstantTimeEq};
use zeroize::Zeroizing;

use crate::Val;
use crate::groups;
use crate::native::{KEY_PRFS, PRF_CALLS};

pub const CG_RECV: &str = "CG-RECV";
pub const CG_BLK: &str = "CG-BLK";
pub const CG_PRFN: &str = "CG-PRFN";
pub const CG_RHO: &str = "CG-RHO";
pub const CG_HEK: &str = "CG-HEK";
pub const CG_CTX: &str = "CG-CTX";
pub const CG_M: &str = "CG-M";
pub const CG_K: &str = "CG-K";
pub const CG_SEED: &str = "CG-SEED";
pub const CG_PRF: &str = "CG-PRF";
pub const CG_EQH: &str = "CG-EQH";
pub const CG_HPICK: &str = "CG-HPICK";
pub const CG_EQHSEND: &str = "CG-EQHSEND";

/// The statement's private limb bus, `(tag, value)`, between T_cpoly and T_hash.
pub const CPL_BUS: &str = "cpl";
/// `eqH`, T_hash → T_cpoly.
pub const TAG_EQH: u32 = 1;
/// Limb `j < 16` of `m'`, T_cpoly → Decaps' G.
pub const TAG_M: u32 = 0x10;
/// Limb `j < 16` of `r'`, Decaps' G → each Encrypt PRF row.
pub const TAG_R: u32 = 0x20;
/// Limb `j < 16` of `K'`, Decaps' G → stream.
pub const TAG_K: u32 = 0x30;
/// Limb `j < 16` of `σ`, KeyGen's G → each KeyGen PRF row.
pub const TAG_SIG: u32 = 0x40;
/// Limb `g < 64` of CBD slot `n` (`crate::native::SLOTS`): `TAG_PRF + 64·n + g`, PRF row →
/// T_cpoly. Slots 0..7 are Encrypt's `PRF(r', n)`, slots 7..13 KeyGen's `PRF(σ, n − 7)`.
pub const TAG_PRF: u32 = 0x100;

pub const ROW_KG: usize = 0;
pub const ROW_G: usize = 1 + KEY_PRFS;
pub const ROW_STREAM: usize = ROW_G + 1 + PRF_CALLS;
pub const PERMS: usize = ROW_STREAM + 1;
pub const HASH_HEIGHT: usize = MIN_TABLE_HEIGHT;
const _: () = assert!(PERMS <= HASH_HEIGHT && PERMS == 16);

/// The PRF rows as `(row, absorbed counter N, CBD slot)`.
pub(crate) fn prf_rows() -> impl Iterator<Item = (usize, usize, usize)> {
    let key = (0..KEY_PRFS).map(|n| (ROW_KG + 1 + n, n, PRF_CALLS + n));
    key.chain((0..PRF_CALLS).map(|n| (ROW_G + 1 + n, n, n)))
}

/// 16-bit limbs of the 17 SHAKE256 rate lanes of a permutation input.
pub const IN_LIMBS: usize = 68;
/// 16-bit limbs of all 25 output lanes.
pub const OUT_LIMBS: usize = 100;
const RATE_LANES: usize = 17;
const LANES: usize = 25;
/// The second half of a G output (`σ`, `r'`): bytes 32..64, limbs 16..31.
const SEED_OUT: usize = 16;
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
const KGROW: usize = 1;
const GROW: usize = 2;
const PROW: usize = 3;
const SROW: usize = 4;
const TAG0: usize = 5;
/// The counter byte a PRF row absorbs.
const PRFN: usize = 6;
/// `TAG_PRF + 64·slot` of a PRF row's output.
const PTAG: usize = 7;
/// `TAG_SIG` or `TAG_R`: the seed a PRF row receives.
const RTAG: usize = 8;
pub const HASH_PRE_WIDTH: usize = 9;

/// What fixes input limb `j` of a row kind; one rule per limb and kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Limb {
    Const(u16),
    /// Limb `j` of KeyGen's private `d`, bound by `ρ` and everything it derives.
    D(usize),
    /// Limb `j` of `m'`, received from T_cpoly.
    Msg(usize),
    /// Limb `j` of `H(ek)`.
    Hek(usize),
    /// Limb `j` of the PRF seed (`σ` or `r'`), received from its G row.
    Seed(usize),
    /// `N | 0x1F << 8`: the PRF counter byte then the SHAKE padding.
    PrfN,
    /// Limb `j` of `K'`, received from Decaps' G.
    Key(usize),
    /// `0x04 | i << 8`.
    Index,
    /// Limb `j` of ctx.
    Ctx(usize),
}

/// KeyGen's G absorbs `d || 3` (33 bytes) at SHA3-512's rate of 72 bytes: `0x06` at byte 33,
/// `0x80` at byte 71, lanes 9..16 capacity, zero.
pub(crate) fn kg_rule(j: usize) -> Limb {
    match j {
        0..16 => Limb::D(j),
        16 => Limb::Const(0x0603),
        35 => Limb::Const(0x8000),
        _ => Limb::Const(0),
    }
}

/// Decaps' G absorbs `m' || H(ek)` (64 bytes): `0x06` at byte 64, `0x80` at byte 71.
pub(crate) fn g_rule(j: usize) -> Limb {
    match j {
        0..16 => Limb::Msg(j),
        16..32 => Limb::Hek(j - 16),
        32 => Limb::Const(0x0006),
        35 => Limb::Const(0x8000),
        _ => Limb::Const(0),
    }
}

/// PRF rows absorb `seed || N` (33 bytes) at SHAKE256's rate.
pub(crate) fn prf_rule(j: usize) -> Limb {
    match j {
        0..16 => Limb::Seed(j),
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

fn rule_of_row(r: usize, j: usize) -> Limb {
    match r {
        ROW_KG => kg_rule(j),
        ROW_G => g_rule(j),
        ROW_STREAM => stream_rule(j),
        _ => prf_rule(j),
    }
}

/// Little-endian limb `j` of `b`.
pub(crate) fn le16(b: &[u8; 32], j: usize) -> u16 {
    u16::from_le_bytes([b[2 * j], b[2 * j + 1]])
}

/// The index of the first set flag and whether one is set, scanning all of them with no branch on
/// their values.
pub(crate) fn first_set(flags: impl Iterator<Item = Choice>) -> (Choice, u32) {
    let (mut found, mut idx) = (Choice::from(0), 0u32);
    for (i, f) in (0u32..).zip(flags) {
        idx.conditional_assign(&i, f & !found);
        found |= f;
    }
    (found, idx)
}

/// The hash table of one complaint: `ρ`, `H(ek)`, the warden index, ctx and `h` are AIR constants.
#[derive(Clone, Debug)]
pub struct HashAir {
    pub rho: [u8; 32],
    pub h_ek: [u8; 32],
    pub index: u8,
    pub ctx: [u8; 32],
    pub h: [u8; 32],
}

impl HashAir {
    pub fn preprocessed<F: Field>(&self) -> RowMajorMatrix<F> {
        let mut m = RowMajorMatrix::new(F::zero_vec(HASH_HEIGHT * HASH_PRE_WIDTH), HASH_PRE_WIDTH);
        let rows = m.values.as_chunks_mut::<HASH_PRE_WIDTH>().0;
        for (r, row) in rows.iter_mut().enumerate().take(PERMS) {
            row[USED] = F::ONE;
            row[KGROW] = F::from_bool(r == ROW_KG);
            row[GROW] = F::from_bool(r == ROW_G);
            row[SROW] = F::from_bool(r == ROW_STREAM);
            row[TAG0] = F::from_u64(u64::from(TAG_KECCAK) + 64 * r as u64);
        }
        for (r, n, slot) in prf_rows() {
            let row = &mut rows[r];
            row[PROW] = F::ONE;
            row[PRFN] = F::from_usize(n);
            row[PTAG] = F::from_usize(TAG_PRF as usize + 64 * slot);
            row[RTAG] = F::from_u32(if r < ROW_G { TAG_SIG } else { TAG_R });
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
        let (kgrow, grow, prow, srow) = (x(KGROW), x(GROW), x(PROW), x(SROW));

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
                    (kg_rule(j), &kgrow),
                    (g_rule(j), &grow),
                    (prf_rule(j), &prow),
                    (stream_rule(j), &srow),
                ];
                let mut done = [false; 4];
                for a in 0..rules.len() {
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
            }
        }
        if groups::on(CG_PRFN) {
            for j in (0..IN_LIMBS).filter(|&j| prf_rule(j) == Limb::PrfN) {
                b.assert_zero(prow.clone() * (inp(j) - x(PRFN) - k(0x1F00)));
            }
        }
        // KeyGen's ρ is the one in ek.
        if groups::on(CG_RHO) {
            for j in 0..16 {
                let c = k(le16(&self.rho, j).into());
                b.assert_zero(kgrow.clone() * (out(j) - c));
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
        // One send of each seed serves its PRF rows: σ six times, r' seven times.
        if groups::on(CG_SEED) {
            for j in 0..16 {
                let seed = out(SEED_OUT + j);
                let n = KEY_PRFS as u32;
                let count = Count::bounded(kgrow.clone() * k(n.into()), n);
                b.push_interaction(CPL_BUS, [tag(TAG_SIG, j), seed.clone()], count);
                let n = PRF_CALLS as u32;
                let count = Count::bounded(grow.clone() * k(n.into()), n);
                b.push_interaction(CPL_BUS, [tag(TAG_R, j), seed], count);
                let t = x(RTAG) + AB::Expr::from_usize(j);
                b.push_interaction(CPL_BUS, [t, inp(j)], -Count::bounded(prow.clone(), 1));
            }
        }
        if groups::on(CG_PRF) {
            for g in 0..PRF_LIMBS {
                let t = x(PTAG) + AB::Expr::from_usize(g);
                b.push_interaction(CPL_BUS, [t, out(g)], Count::bounded(prow.clone(), 1));
            }
        }
        // eqH = [X[0..32] == h], both ways: eqH = 1 forces every limb equal (CG-EQH); eqH = 0 needs
        // one picked limb, on the stream row, whose difference has an inverse (CG-HPICK).
        let eqh: AB::Expr = local[EQH].into();
        let d = |j: usize| out(j) - k(le16(&self.h, j).into());
        if groups::on(CG_EQH) {
            b.assert_bool(eqh.clone());
            for j in 0..16 {
                b.assert_zero(srow.clone() * eqh.clone() * d(j));
            }
        }
        if groups::on(CG_HPICK) {
            let mut picks = AB::Expr::ZERO;
            for j in 0..16 {
                let pick: AB::Expr = local[PICK + j].into();
                b.assert_bool(pick.clone());
                b.assert_zero((AB::Expr::ONE - srow.clone()) * pick.clone());
                b.assert_zero(pick.clone() * (d(j) * local[PINV + j].into() - AB::Expr::ONE));
                picks += pick;
            }
            b.assert_zero(srow.clone() * (picks + eqh.clone() - AB::Expr::ONE));
        }
        if groups::on(CG_EQHSEND) {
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
    pub d: &'a [u8; 32],
    pub sigma: &'a [u8; 32],
    pub m: &'a [u8; 32],
    pub r: &'a [u8; 32],
    pub k: &'a [u8; 32],
}

/// Value of limb rule `rule` on row `r` (PRF counter `n`).
fn limb_value(air: &HashAir, a: &Absorbed, rule: Limb, r: usize, n: usize) -> u64 {
    let seed = if r < ROW_G { a.sigma } else { a.r };
    u64::from(match rule {
        Limb::Const(c) => c,
        Limb::D(j) => le16(a.d, j),
        Limb::Msg(j) => le16(a.m, j),
        Limb::Hek(j) => le16(&air.h_ek, j),
        Limb::Seed(j) => le16(seed, j),
        Limb::PrfN => n as u16 | 0x1F00,
        Limb::Key(j) => le16(a.k, j),
        Limb::Index => KIND_STREAM as u16 | u16::from(air.index) << 8,
        Limb::Ctx(j) => le16(&air.ctx, j),
    })
}

/// The permutation inputs of the sixteen rows from the limb rules, capacity zero.
pub(crate) fn perm_inputs(air: &HashAir, a: &Absorbed) -> Zeroizing<Vec<[u64; 25]>> {
    let mut counter = [0usize; PERMS];
    for (r, n, _) in prf_rows() {
        counter[r] = n;
    }
    let mut out = Zeroizing::new(Vec::with_capacity(PERMS));
    for (r, &n) in counter.iter().enumerate() {
        let mut st = [0u64; 25];
        for j in 0..IN_LIMBS {
            st[j / 4] |= limb_value(air, a, rule_of_row(r, j), r, n) << (16 * (j % 4));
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
    pub pick: u32,
}

impl HashValues {
    /// `eqh` and the first differing limb of the stream row's output, by a constant-time scan.
    pub(crate) fn new(air: &HashAir, inputs: Zeroizing<Vec<[u64; 25]>>) -> Self {
        let mut st = Zeroizing::new(inputs[ROW_STREAM]);
        keccak_f1600(&mut st);
        let differs = (0..16).map(|j| !state_limb(&st, j).ct_eq(&u64::from(le16(&air.h, j))));
        let (found, pick) = first_set(differs);
        Self {
            inputs,
            eqh: bool::from(!found),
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
            let eqh = Choice::from(u8::from(v.eqh));
            row[EQH] = Val::from_u8(eqh.unwrap_u8());
            for j in 0..16u32 {
                let d = row[OUT + j as usize] - Val::from_u16(le16(&air.h, j as usize));
                let pick = v.pick.ct_eq(&j) & !eqh;
                row[PICK + j as usize] = Val::from_u8(pick.unwrap_u8());
                row[PINV + j as usize] = inv_or_zero(d);
            }
        }
    }
    t
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::native::{g, g_keygen, prf, shake256};

    fn air() -> HashAir {
        HashAir {
            rho: [0; 32],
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
    fn rows_compute_keygen_g_prf_and_the_wardens_stream() {
        let a = air();
        let (d, m, k) = ([0x9Eu8; 32], [0x5Au8; 32], [0xC3u8; 32]);
        let (rho, sigma) = g_keygen(&d);
        let (kp, r) = g(&m, &a.h_ek);
        let abs = Absorbed {
            d: &d,
            sigma: &sigma,
            m: &m,
            r: &r,
            k: &k,
        };
        let inputs = perm_inputs(&a, &abs);
        let mut out = inputs.to_vec();
        out.iter_mut().for_each(keccak_f1600);
        assert_eq!(lane_bytes(&out[ROW_KG], 64), [rho, sigma].concat());
        assert_eq!(lane_bytes(&out[ROW_G], 64), [kp, r].concat());
        for (row, n, slot) in prf_rows() {
            let seed = if slot < PRF_CALLS { &r } else { &sigma };
            assert_eq!(lane_bytes(&out[row], 128), prf(seed, n as u8), "row {row}");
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
    fn first_set_scans_every_flag() {
        let c = |v: &[u8]| first_set(v.iter().map(|&b| Choice::from(b)));
        let un = |(f, i): (Choice, u32)| (bool::from(f), i);
        assert_eq!(un(c(&[0, 0, 1, 1, 0])), (true, 2));
        assert_eq!(un(c(&[1, 0, 1])), (true, 0));
        assert_eq!(un(c(&[0, 0, 0])), (false, 0));
    }

    #[test]
    fn eqh_and_pick_follow_the_stream_output() {
        let mut a = air();
        let (d, m, k) = ([3u8; 32], [1u8; 32], [2u8; 32]);
        let (_, sigma) = g_keygen(&d);
        let (_, r) = g(&m, &a.h_ek);
        let abs = Absorbed {
            d: &d,
            sigma: &sigma,
            m: &m,
            r: &r,
            k: &k,
        };
        let v = HashValues::new(&a, perm_inputs(&a, &abs));
        assert!(!v.eqh && v.pick == 0);
        a.h = crate::native::stream_h(&k, &a.ctx, a.index);
        a.h[5] ^= 1;
        let v = HashValues::new(&a, perm_inputs(&a, &abs));
        assert!(!v.eqh && v.pick == 2);
        a.h[5] ^= 1;
        let v = HashValues::new(&a, perm_inputs(&a, &abs));
        assert!(v.eqh);
    }
}
