//! T_tally (README §Constraints): row 0 opens `C_k` (or holds the zero start at `k = 0`), row `v`
//! (1..=n) is ballot `v`'s stream and row `n + 1` opens `C_{k+1}` or meets the revealed sum. Each
//! hash row receives its Keccak-f permutation from T_keccak under a tag the verifier fixes.

use std::sync::Arc;

use circuit::bus::{KECCAK_BUS, TAG_KECCAK};
use circuit::config::MIN_TABLE_HEIGHT;
use p3_air::{AirBuilder, WindowAccess};
use p3_field::{Field, PrimeCharacteristicRing, PrimeField64};
use p3_lookup::{Count, InteractionBuilder};
use p3_matrix::dense::RowMajorMatrix;

use crate::Val;
use crate::groups;
use crate::native::{
    BallotPublic, ChunkEnd, ChunkPublic, HDR_FORMAT, HDR0, KIND_STREAM, KIND_TALLY, P,
    RelationError, permute, words,
};

pub const TAL_RECV: &str = "TAL-RECV";
pub const TAL_BLK: &str = "TAL-BLK";
pub const TAL_IDX: &str = "TAL-IDX";
pub const TAL_CTX: &str = "TAL-CTX";
pub const TAL_T: &str = "TAL-T";
pub const TAL_K: &str = "TAL-K";
pub const TAL_ZERO: &str = "TAL-ZERO";
pub const TAL_H: &str = "TAL-H";
pub const TAL_SUM: &str = "TAL-SUM";
pub const TAL_OPEN: &str = "TAL-OPEN";
pub const TAL_CANON: &str = "TAL-CANON";
pub const TAL_CIN: &str = "TAL-CIN";
pub const TAL_COUT: &str = "TAL-COUT";
pub const TAL_REVEAL: &str = "TAL-REVEAL";

/// 16-bit limbs of the 17 rate lanes of a permutation input.
pub const IN_LIMBS: usize = 68;
/// 16-bit limbs of all 25 output lanes.
pub const OUT_LIMBS: usize = 100;
const STATE_LANES: usize = 25;
const RATE_LANES: usize = 17;
const KEY_LIMB: usize = 2;
const CTX_LIMB: usize = 18;
const STREAM_PAD_LIMB: usize = 34;
/// Output limb of mask field 0, squeeze byte 32.
const MASK_LIMB: usize = 16;
const T_LIMB: usize = 2;
const BOUND_LIMB: usize = 18;
const SUM_LIMB: usize = 20;
const HI_MAX: u64 = u32::MAX as u64;
const LIMB0: u16 = u16::from_le_bytes([HDR0, HDR_FORMAT]);

/// Public values: `i`, the words of `T`, `k`, the words of `C_k` unless `k = 0`, then the words of
/// `C_{k+1}` or the `L` revealed lanes.
pub const PV_WARDEN: usize = 0;
pub const PV_T: usize = 1;
pub const PV_K: usize = 9;
pub const PV_CIN: usize = 10;

/// What fixes input limb `j` of a hash row; each limb has one rule per row kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Limb {
    Const(u16),
    /// `kind + 256·i`.
    Index,
    Key,
    /// Limb `t` of ctx word `w`.
    Ctx(usize, usize),
    /// Limb `t` of `T` word `w`.
    T(usize, usize),
    /// Limb `t` of the boundary index.
    Bound(usize),
    /// A limb of a subtotal lane.
    Sum,
    Salt,
}

/// Ballot rows absorb `76 02 04 i || K || ctx`, 68 bytes.
pub(crate) fn stream_rule(j: usize) -> Limb {
    match j {
        0 => Limb::Const(LIMB0),
        1 => Limb::Index,
        KEY_LIMB..CTX_LIMB => Limb::Key,
        CTX_LIMB..STREAM_PAD_LIMB => Limb::Ctx((j - CTX_LIMB) / 2, (j - CTX_LIMB) % 2),
        STREAM_PAD_LIMB => Limb::Const(0x001F),
        _ if j == IN_LIMBS - 1 => Limb::Const(0x8000),
        _ => Limb::Const(0),
    }
}

/// Commitment rows absorb `76 02 05 i || T || boundary || S as u64 LE || r`, `72 + 8L` bytes.
pub(crate) fn tally_rule(j: usize, lanes: usize) -> Limb {
    let salt = SUM_LIMB + 4 * lanes;
    let pad = salt + 16;
    match j {
        0 => Limb::Const(LIMB0),
        1 => Limb::Index,
        T_LIMB..BOUND_LIMB => Limb::T((j - T_LIMB) / 2, (j - T_LIMB) % 2),
        BOUND_LIMB..SUM_LIMB => Limb::Bound(j - BOUND_LIMB),
        _ if j < salt => Limb::Sum,
        _ if j < pad => Limb::Salt,
        _ if j == pad => Limb::Const(0x001F),
        _ if j == IN_LIMBS - 1 => Limb::Const(0x8000),
        _ => Limb::Const(0),
    }
}

/// Main column offsets: `zc`, `cinv` are the canonicity witnesses of the subtotal lanes.
#[derive(Clone, Debug)]
pub struct TallyLayout {
    pub inp: usize,
    pub out: usize,
    pub acc: usize,
    pub zc: usize,
    pub cinv: usize,
    pub width: usize,
}

/// Preprocessed column offsets; `ctx`, `h` hold LE u32 words, `e` the ballot's lanes.
#[derive(Clone, Debug)]
pub struct TallyPreLayout {
    pub brow: usize,
    pub cin: usize,
    pub cout: usize,
    pub fin: usize,
    pub tag0: usize,
    pub ctx: usize,
    pub h: usize,
    pub e: usize,
    pub width: usize,
}

/// The tally table of one chunk. Its preprocessed trace carries the chunk's public ballots, so
/// the verifier rebuilds it, and its commitment, from the log for every chunk.
#[derive(Clone, Debug)]
pub struct TallyAir {
    lanes: usize,
    zero: bool,
    fin: bool,
    ballots: Arc<[BallotPublic]>,
}

impl TallyAir {
    pub fn new(p: &ChunkPublic) -> Result<Self, RelationError> {
        p.check()?;
        Ok(Self {
            lanes: p.lanes,
            zero: p.c_in.is_none(),
            fin: p.is_final(),
            ballots: p.ballots.clone().into(),
        })
    }

    pub fn n(&self) -> usize {
        self.ballots.len()
    }

    pub fn lanes(&self) -> usize {
        self.lanes
    }

    /// `C_k` unless `k = 0`, one per ballot, and `C_{k+1}` unless final.
    pub fn perms(&self) -> usize {
        self.n() + usize::from(!self.zero) + usize::from(!self.fin)
    }

    /// The permutation hash row `r` receives; `None` on rows that hash nothing.
    pub fn perm_of_row(&self, r: usize) -> Option<usize> {
        let hashes = match r {
            0 => !self.zero,
            _ if r <= self.n() => true,
            _ => r == self.n() + 1 && !self.fin,
        };
        hashes.then(|| r - usize::from(self.zero))
    }

    pub fn height(&self) -> usize {
        (self.n() + 2).next_power_of_two().max(MIN_TABLE_HEIGHT)
    }

    /// Offset of the end's public values.
    pub fn pv_end(&self) -> usize {
        PV_CIN + if self.zero { 0 } else { 8 }
    }

    pub fn num_public_values(&self) -> usize {
        self.pv_end() + if self.fin { self.lanes } else { 8 }
    }

    pub fn layout(&self) -> TallyLayout {
        let l = self.lanes;
        TallyLayout {
            inp: 0,
            out: IN_LIMBS,
            acc: IN_LIMBS + OUT_LIMBS,
            zc: IN_LIMBS + OUT_LIMBS + l,
            cinv: IN_LIMBS + OUT_LIMBS + 2 * l,
            width: IN_LIMBS + OUT_LIMBS + 3 * l,
        }
    }

    pub fn pre_layout(&self) -> TallyPreLayout {
        TallyPreLayout {
            brow: 0,
            cin: 1,
            cout: 2,
            fin: 3,
            tag0: 4,
            ctx: 5,
            h: 13,
            e: 21,
            width: 21 + self.lanes,
        }
    }

    pub fn preprocessed<F: Field>(&self) -> RowMajorMatrix<F> {
        let q = self.pre_layout();
        let n = self.n();
        let mut m = RowMajorMatrix::new(F::zero_vec(self.height() * q.width), q.width);
        for (r, row) in m.values.chunks_exact_mut(q.width).enumerate() {
            if let Some(p) = self.perm_of_row(r) {
                row[q.tag0] = F::from_u64(u64::from(TAG_KECCAK) + 64 * p as u64);
            }
            row[q.cin] = F::from_bool(r == 0 && !self.zero);
            row[q.cout] = F::from_bool(r == n + 1 && !self.fin);
            row[q.fin] = F::from_bool(r == n + 1 && self.fin);
            let Some(b) = r.checked_sub(1).and_then(|v| self.ballots.get(v)) else {
                continue;
            };
            row[q.brow] = F::ONE;
            for (w, (c, h)) in words(&b.ctx).into_iter().zip(words(&b.h)).enumerate() {
                row[q.ctx + w] = F::from_u32(c);
                row[q.h + w] = F::from_u32(h);
            }
            for (l, &e) in b.e.iter().enumerate() {
                row[q.e + l] = F::from_u64(e);
            }
        }
        m
    }

    pub fn eval<AB: InteractionBuilder>(&self, b: &mut AB) {
        let l = self.layout();
        let q = self.pre_layout();
        let main = b.main();
        let local: Vec<AB::Var> = main.current_slice().to_vec();
        let next: Vec<AB::Var> = main.next_slice().to_vec();
        let pre: Vec<AB::Var> = b.preprocessed().current_slice().to_vec();
        let pv: Vec<AB::PublicVar> = b.public_values().to_vec();
        if local.len() < l.width
            || next.len() < l.width
            || pre.len() < q.width
            || pv.len() < self.num_public_values()
        {
            // Unreachable: every builder sizes the windows from the AIR. Fail closed anyway.
            b.assert_zero(AB::Expr::ONE);
            return;
        }
        let lanes = self.lanes;
        let k = |x: u64| AB::Expr::from_u64(x);
        // Σ_t row[at + t]·2^(16t) over at most 4 limbs, so every constant is below p.
        let limbs = |row: &[AB::Var], at: usize, n: usize| -> AB::Expr {
            (0..n).map(|t| row[at + t].into() * k(1 << (16 * t))).sum()
        };
        let brow: AB::Expr = pre[q.brow].into();
        let crow: AB::Expr = pre[q.cin].into() + pre[q.cout].into();
        let hash = brow.clone() + crow.clone();
        let inp = |j: usize| -> AB::Expr { local[l.inp + j].into() };

        // All 50 lane tuples of the row's permutation; the capacity input is the constant 0.
        if groups::on(TAL_RECV) {
            for lane in 0..STATE_LANES {
                let tag = |io: usize| pre[q.tag0].into() + AB::Expr::from_usize(2 * lane + io);
                let input = (0..4).map(|t| {
                    if lane < RATE_LANES {
                        inp(4 * lane + t)
                    } else {
                        AB::Expr::ZERO
                    }
                });
                let output = (0..4).map(|t| local[l.out + 4 * lane + t].into());
                for fields in [
                    core::iter::once(tag(0)).chain(input).collect::<Vec<_>>(),
                    core::iter::once(tag(1)).chain(output).collect(),
                ] {
                    b.push_interaction(KECCAK_BUS, fields, -Count::bounded(hash.clone(), 1));
                }
            }
        }
        if groups::on(TAL_BLK) {
            for j in 0..IN_LIMBS {
                match (stream_rule(j), tally_rule(j, lanes)) {
                    (Limb::Const(a), Limb::Const(c)) if a == c => {
                        b.when(hash.clone()).assert_eq(inp(j), k(a.into()));
                    }
                    (s, t) => {
                        if let Limb::Const(a) = s {
                            b.when(brow.clone()).assert_eq(inp(j), k(a.into()));
                        }
                        if let Limb::Const(c) = t {
                            b.when(crow.clone()).assert_eq(inp(j), k(c.into()));
                        }
                    }
                }
            }
        }
        if groups::on(TAL_IDX) {
            let i: AB::Expr = pv[PV_WARDEN].into() * k(256);
            b.when(brow.clone())
                .assert_eq(inp(1), i.clone() + k(KIND_STREAM.into()));
            b.when(crow.clone())
                .assert_eq(inp(1), i + k(KIND_TALLY.into()));
        }
        if groups::on(TAL_T) {
            for w in 0..8 {
                let word = limbs(&local, l.inp + T_LIMB + 2 * w, 2);
                b.when(crow.clone()).assert_eq(word, pv[PV_T + w]);
            }
        }
        // Row 0 opens boundary k, row n + 1 boundary k + 1.
        if groups::on(TAL_K) {
            let bound = limbs(&local, l.inp + BOUND_LIMB, 2);
            b.when(pre[q.cin]).assert_eq(bound.clone(), pv[PV_K]);
            b.when(pre[q.cout])
                .assert_eq(bound, pv[PV_K].into() + AB::Expr::ONE);
        }
        if self.zero && groups::on(TAL_ZERO) {
            for lane in 0..lanes {
                b.when_first_row().assert_zero(local[l.acc + lane]);
            }
        }
        if groups::on(TAL_CTX) {
            for w in 0..8 {
                let word = limbs(&local, l.inp + CTX_LIMB + 2 * w, 2);
                b.when(brow.clone()).assert_eq(word, pre[q.ctx + w]);
            }
        }
        // h is squeeze bytes 0..32, output limbs 0..16.
        if groups::on(TAL_H) {
            for w in 0..8 {
                let word = limbs(&local, l.out + 2 * w, 2);
                b.when(brow.clone()).assert_eq(word, pre[q.h + w]);
            }
        }
        // `acc` before row r; ballot rows add `e − mask`, the mask being eight 16-bit limbs of a
        // u128 weighted by `2^(16k) mod p`, i.e. the u128 reduced mod p.
        if groups::on(TAL_SUM) {
            for lane in 0..lanes {
                let at = l.out + MASK_LIMB + 8 * lane;
                let mask: AB::Expr = (0..8).map(|t| local[at + t].into() * k(pow2(16 * t))).sum();
                let s = brow.clone() * (pre[q.e + lane].into() - mask);
                b.when_transition()
                    .assert_eq(next[l.acc + lane], local[l.acc + lane].into() + s);
            }
        }
        // Row 0 sets `acc = S_k` (unless k = 0); row n + 1 checks `acc = S_{k+1}`.
        if groups::on(TAL_OPEN) {
            for lane in 0..lanes {
                let sum = limbs(&local, l.inp + SUM_LIMB + 4 * lane, 4);
                b.when(crow.clone()).assert_eq(local[l.acc + lane], sum);
            }
        }
        // The u64 is below p: `hi < 2^32 − 1` (then `zc = 0`) or `lo = 0`.
        if groups::on(TAL_CANON) {
            for lane in 0..lanes {
                let at = l.inp + SUM_LIMB + 4 * lane;
                let (lo, hi) = (limbs(&local, at, 2), limbs(&local, at + 2, 2));
                let d = hi - k(HI_MAX);
                let zc: AB::Expr = local[l.zc + lane].into();
                let mut g = b.when(crow.clone());
                g.assert_zero(zc.clone() + d.clone() * local[l.cinv + lane].into() - AB::Expr::ONE);
                g.assert_zero(d * zc.clone());
                g.assert_zero(zc * lo);
            }
        }
        if !self.zero && groups::on(TAL_CIN) {
            for w in 0..8 {
                let word = limbs(&local, l.out + 2 * w, 2);
                b.when(pre[q.cin]).assert_eq(word, pv[PV_CIN + w]);
            }
        }
        if !self.fin && groups::on(TAL_COUT) {
            for w in 0..8 {
                let word = limbs(&local, l.out + 2 * w, 2);
                b.when(pre[q.cout]).assert_eq(word, pv[self.pv_end() + w]);
            }
        }
        if self.fin && groups::on(TAL_REVEAL) {
            for lane in 0..lanes {
                b.when(pre[q.fin])
                    .assert_eq(local[l.acc + lane], pv[self.pv_end() + lane]);
            }
        }
    }
}

/// `2^k mod p` for `k < 128`.
fn pow2(k: usize) -> u64 {
    ((1u128 << k) % u128::from(P)) as u64
}

fn state_limb(state: &[u64; 25], j: usize) -> u64 {
    (state[j / 4] >> (16 * (j % 4))) & 0xFFFF
}

/// The public values of a chunk, in the order of `PV_*`.
pub fn public_values(p: &ChunkPublic) -> Vec<Val> {
    let mut pv = vec![Val::from_u8(p.warden)];
    pv.extend(words(&p.t).map(Val::from_u32));
    pv.push(Val::from_u32(p.k));
    if let Some(c) = &p.c_in {
        pv.extend(words(c).map(Val::from_u32));
    }
    match &p.end {
        ChunkEnd::Commit(c) => pv.extend(words(c).map(Val::from_u32)),
        ChunkEnd::Reveal(s) => pv.extend(s.iter().map(|&x| Val::from_u64(x))),
    }
    pv
}

/// Full-width T_tally trace (ring columns zero) for the permutation inputs `inputs`, in
/// permutation order. `acc` follows the AIR from row 0 (0 at `k = 0`); no other check.
pub fn fill_tally(air: &TallyAir, inputs: &[[u64; 25]], ring: usize) -> RowMajorMatrix<Val> {
    let l = air.layout();
    let width = l.width + ring;
    let height = air.height();
    let mut t = RowMajorMatrix::new(Val::zero_vec(height * width), width);
    let mut acc = vec![Val::ZERO; air.lanes];
    for (r, row) in t.values.chunks_exact_mut(width).enumerate() {
        if let Some(input) = air.perm_of_row(r).and_then(|p| inputs.get(p)) {
            let output = permute(input);
            for j in 0..IN_LIMBS {
                row[l.inp + j] = Val::from_u64(state_limb(input, j));
            }
            for j in 0..OUT_LIMBS {
                row[l.out + j] = Val::from_u64(state_limb(&output, j));
            }
        }
        let limb = |row: &[Val], j: usize| row[l.inp + j].as_canonical_u64();
        for lane in 0..air.lanes {
            let at = SUM_LIMB + 4 * lane;
            if r == 0 && !air.zero {
                acc[lane] =
                    Val::from_u64((0..4).map(|t| limb(row, at + t) << (16 * t)).sum::<u64>());
            }
            row[l.acc + lane] = acc[lane];
            let d =
                Val::from_u64(limb(row, at + 2) | limb(row, at + 3) << 16) - Val::from_u64(HI_MAX);
            let (zc, cinv) = d
                .try_inverse()
                .map_or((Val::ONE, Val::ZERO), |i| (Val::ZERO, i));
            row[l.zc + lane] = zc;
            row[l.cinv + lane] = cinv;
            if let Some(b) = r.checked_sub(1).and_then(|v| air.ballots.get(v)) {
                let at = l.out + MASK_LIMB + 8 * lane;
                let mask: Val = (0..8)
                    .map(|t| row[at + t] * Val::from_u64(pow2(16 * t)))
                    .sum();
                acc[lane] += Val::from_u64(b.e[lane]) - mask;
            }
        }
    }
    t
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Each limb's rule rebuilds the padded block `native` absorbs, for both row kinds.
    #[test]
    fn limb_rules_match_the_native_blocks() {
        use crate::native::{padded_state, stream_input, tally_input};
        let (key, ctx, r, tc) = ([0xA5u8; 32], [0x3Cu8; 32], [0x77u8; 32], [0x19u8; 32]);
        let half = |b: &[u8; 32], q: usize| u64::from(b[2 * q]) | u64::from(b[2 * q + 1]) << 8;
        let st = padded_state(&stream_input(9, &key, &ctx));
        for j in 0..IN_LIMBS {
            let got = state_limb(&st, j);
            let want = match stream_rule(j) {
                Limb::Const(c) => u64::from(c),
                Limb::Index => u64::from(KIND_STREAM) + 256 * 9,
                Limb::Key => half(&key, j - KEY_LIMB),
                Limb::Ctx(w, t) => half(&ctx, 2 * w + t),
                Limb::Sum | Limb::Salt | Limb::T(..) | Limb::Bound(_) => unreachable!(),
            };
            assert_eq!(got, want, "stream limb {j}");
        }
        for lanes in 1..=6 {
            let s: Vec<u64> = (0..lanes as u64)
                .map(|x| 0x0102_0304_0506_0708 + x)
                .collect();
            let st = padded_state(&tally_input(9, &tc, 0x0102_0304, &s, &r));
            for j in 0..IN_LIMBS {
                let got = state_limb(&st, j);
                let want = match tally_rule(j, lanes) {
                    Limb::Const(c) => u64::from(c),
                    Limb::Index => u64::from(KIND_TALLY) + 256 * 9,
                    Limb::Sum => (s[(j - SUM_LIMB) / 4] >> (16 * ((j - SUM_LIMB) % 4))) & 0xFFFF,
                    Limb::Salt => half(&r, j - SUM_LIMB - 4 * lanes),
                    Limb::T(w, t) => half(&tc, 2 * w + t),
                    Limb::Bound(t) => (0x0102_0304 >> (16 * t)) & 0xFFFF,
                    Limb::Key | Limb::Ctx(..) => unreachable!(),
                };
                assert_eq!(got, want, "lanes {lanes} tally limb {j}");
            }
        }
    }
}
