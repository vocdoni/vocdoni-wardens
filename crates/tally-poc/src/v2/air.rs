//! T_tally v2 (README §Relation v2): boundary rows open `C_k` or `C_{k+1}`, the tag row hashes `Kf`
//! into `hf`, a pad row hashes block `j` into eight pads, an item row adds `f·(e − mask)`. Each hash
//! row receives its Keccak-f permutation from T_keccak under a verifier-fixed tag.

use std::sync::Arc;

use circuit::bus::{KECCAK_BUS, TAG_KECCAK};
use circuit::config::MIN_TABLE_HEIGHT;
use p3_air::{AirBuilder, WindowAccess};
use p3_field::{Field, PrimeCharacteristicRing, PrimeField64};
use p3_lookup::{Count, InteractionBuilder};
use p3_matrix::dense::RowMajorMatrix;

use super::native::{
    ChunkPublic, Item, KIND_FLAG_TAG, KIND_PAD, PADS_PER_BLOCK, RelationError, Row,
};
use crate::Val;
use crate::groups;
use crate::native::{ChunkEnd, HDR_FORMAT, HDR0, KIND_STREAM, KIND_TALLY, P, permute, words};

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
pub const TAL_KF: &str = "TAL-KF";
pub const TAL_KFC: &str = "TAL-KFC";
pub const TAL_HF: &str = "TAL-HF";
pub const TAL_BIDX: &str = "TAL-BIDX";
pub const TAL_PAD: &str = "TAL-PAD";
pub const TAL_PKEEP: &str = "TAL-PKEEP";
pub const TAL_FLAG: &str = "TAL-FLAG";
pub const TAL_ZW: &str = "TAL-ZW";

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
/// Input limbs of the block index on a pad row (bytes 36..40; 40..44 are its zero high word).
const BLK_LIMB: usize = 18;
const PAD_PAD_LIMB: usize = 22;
const TAG_PAD_LIMB: usize = 18;
const HI_MAX: u64 = u32::MAX as u64;
const LIMB0: u16 = u16::from_le_bytes([HDR0, HDR_FORMAT]);
const PADS: usize = PADS_PER_BLOCK as usize;

/// Public values: `i`, the words of `T`, `k`, the words of `hf`, the words of `C_k` unless
/// `k = 0`, then the words of `C_{k+1}` or the `L` revealed lanes.
pub const PV_WARDEN: usize = 0;
pub const PV_T: usize = 1;
pub const PV_K: usize = 9;
pub const PV_HF: usize = 10;
pub const PV_CIN: usize = 18;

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
    Sum,
    Salt,
    /// A limb of `Kf`, the carried `kf` column.
    Kf(usize),
    /// Limb `t` of the pad block index.
    Blk(usize),
}

/// Item rows absorb `76 02 04 i || K || ctx`, 68 bytes.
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

/// Boundary rows absorb `76 02 05 i || T || boundary || S as u64 LE || r`, `72 + 8L` bytes.
pub(crate) fn bound_rule(j: usize, lanes: usize) -> Limb {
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

/// Pad rows absorb `76 02 0A i || Kf || j as u64 LE`, 44 bytes.
pub(crate) fn pad_rule(j: usize) -> Limb {
    match j {
        0 => Limb::Const(LIMB0),
        1 => Limb::Index,
        KEY_LIMB..BLK_LIMB => Limb::Kf(j - KEY_LIMB),
        BLK_LIMB..20 => Limb::Blk(j - BLK_LIMB),
        PAD_PAD_LIMB => Limb::Const(0x001F),
        _ if j == IN_LIMBS - 1 => Limb::Const(0x8000),
        _ => Limb::Const(0),
    }
}

/// The tag row absorbs `76 02 0B i || Kf`, 36 bytes.
pub(crate) fn tag_rule(j: usize) -> Limb {
    match j {
        0 => Limb::Const(LIMB0),
        1 => Limb::Index,
        KEY_LIMB..TAG_PAD_LIMB => Limb::Kf(j - KEY_LIMB),
        TAG_PAD_LIMB => Limb::Const(0x001F),
        _ if j == IN_LIMBS - 1 => Limb::Const(0x8000),
        _ => Limb::Const(0),
    }
}

/// Main column offsets. `f` is an item's weight, `pads` the carried pads of the last pad row,
/// `kf` the carried limbs of `Kf`, `zc`, `cinv` the canonicity witnesses of the subtotal lanes.
#[derive(Clone, Debug)]
pub struct TallyLayout {
    pub inp: usize,
    pub out: usize,
    pub acc: usize,
    pub zc: usize,
    pub cinv: usize,
    pub f: usize,
    pub pads: usize,
    pub kf: usize,
    pub width: usize,
}

/// Preprocessed column offsets. Row selectors `lrow` (log item), `zrow` (zero item), `cin`,
/// `cout`, `fin`, `prow` (pad), `trow` (tag); `pkeep` is 1 unless the next row is a pad row;
/// `flag` is `f~`, `csel` the one-hot of `k mod 8`, `blk` the pad block index.
#[derive(Clone, Debug)]
pub struct TallyPreLayout {
    pub lrow: usize,
    pub zrow: usize,
    pub cin: usize,
    pub cout: usize,
    pub fin: usize,
    pub prow: usize,
    pub trow: usize,
    pub pkeep: usize,
    pub tag0: usize,
    pub flag: usize,
    pub blk: usize,
    pub csel: usize,
    pub ctx: usize,
    pub h: usize,
    pub e: usize,
    pub width: usize,
}

/// The v2 tally table of one chunk. Its preprocessed trace carries the chunk's public items and
/// row layout, so the verifier rebuilds it, and its commitment, from the log for every chunk.
#[derive(Clone, Debug)]
pub struct TallyAir {
    lanes: usize,
    zero: bool,
    fin: bool,
    items: Arc<[Item]>,
    rows: Arc<[Row]>,
    perm: Arc<[Option<usize>]>,
}

impl TallyAir {
    pub fn new(p: &ChunkPublic) -> Result<Self, RelationError> {
        p.check()?;
        let rows = p.rows();
        let mut next = 0;
        let perm = (rows.iter())
            .map(|r| {
                r.hashes().then(|| {
                    next += 1;
                    next - 1
                })
            })
            .collect();
        Ok(Self {
            lanes: p.lanes,
            zero: p.c_in.is_none(),
            fin: p.is_final(),
            items: p.items.clone().into(),
            rows: rows.into(),
            perm,
        })
    }

    pub fn lanes(&self) -> usize {
        self.lanes
    }

    pub fn rows(&self) -> &[Row] {
        &self.rows
    }

    pub fn perms(&self) -> usize {
        self.perm.iter().flatten().count()
    }

    /// The permutation hash row `r` receives; `None` on rows that hash nothing.
    pub fn perm_of_row(&self, r: usize) -> Option<usize> {
        self.perm.get(r).copied().flatten()
    }

    pub fn height(&self) -> usize {
        self.rows.len().next_power_of_two().max(MIN_TABLE_HEIGHT)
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
        let acc = IN_LIMBS + OUT_LIMBS;
        TallyLayout {
            inp: 0,
            out: IN_LIMBS,
            acc,
            zc: acc + l,
            cinv: acc + 2 * l,
            f: acc + 3 * l,
            pads: acc + 3 * l + 1,
            kf: acc + 3 * l + 1 + PADS,
            width: acc + 3 * l + 1 + PADS + 16,
        }
    }

    pub fn pre_layout(&self) -> TallyPreLayout {
        TallyPreLayout {
            lrow: 0,
            zrow: 1,
            cin: 2,
            cout: 3,
            fin: 4,
            prow: 5,
            trow: 6,
            pkeep: 7,
            tag0: 8,
            flag: 9,
            blk: 10,
            csel: 11,
            ctx: 11 + PADS,
            h: 19 + PADS,
            e: 27 + PADS,
            width: 27 + PADS + self.lanes,
        }
    }

    pub fn preprocessed<F: Field>(&self) -> RowMajorMatrix<F> {
        let q = self.pre_layout();
        let mut m = RowMajorMatrix::new(F::zero_vec(self.height() * q.width), q.width);
        for (r, row) in m.values.chunks_exact_mut(q.width).enumerate() {
            if let Some(p) = self.perm_of_row(r) {
                row[q.tag0] = F::from_u64(u64::from(TAG_KECCAK) + 64 * p as u64);
            }
            let next_pad = matches!(self.rows.get(r + 1), Some(Row::Pad(_)));
            row[q.pkeep] = F::from_bool(!next_pad);
            let Some(&kind) = self.rows.get(r) else {
                continue;
            };
            match kind {
                Row::Start | Row::Fin => row[q.fin] = F::from_bool(kind == Row::Fin),
                Row::CIn => row[q.cin] = F::ONE,
                Row::COut => row[q.cout] = F::ONE,
                Row::Tag => row[q.trow] = F::ONE,
                Row::Pad(j) => {
                    row[q.prow] = F::ONE;
                    row[q.blk] = F::from_u32(j);
                }
                Row::Item(v) => {
                    let it = &self.items[v];
                    let b = it.ballot();
                    match it {
                        Item::Log { pos, flag, .. } => {
                            row[q.lrow] = F::ONE;
                            row[q.flag] = F::from_u64(*flag);
                            row[q.csel + (pos % PADS_PER_BLOCK) as usize] = F::ONE;
                        }
                        Item::Zero(_) => row[q.zrow] = F::ONE,
                    }
                    for (w, (c, h)) in words(&b.ctx).into_iter().zip(words(&b.h)).enumerate() {
                        row[q.ctx + w] = F::from_u32(c);
                        row[q.h + w] = F::from_u32(h);
                    }
                    for (l, &e) in b.e.iter().enumerate() {
                        row[q.e + l] = F::from_u64(e);
                    }
                }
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
        let sel = |c: usize| -> AB::Expr { pre[c].into() };
        let brow = sel(q.lrow) + sel(q.zrow);
        let crow = sel(q.cin) + sel(q.cout);
        let hash = brow.clone() + crow.clone() + sel(q.prow) + sel(q.trow);
        let inp = |j: usize| -> AB::Expr { local[l.inp + j].into() };
        // The four hash-row kinds and their header kinds, in the order of the limb rules.
        let kinds: [(AB::Expr, u8); 4] = [
            (brow.clone(), KIND_STREAM),
            (crow.clone(), KIND_TALLY),
            (sel(q.prow), KIND_PAD),
            (sel(q.trow), KIND_FLAG_TAG),
        ];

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
        // One constraint per distinct constant of limb j, gated by the kinds that fix it.
        if groups::on(TAL_BLK) {
            for j in 0..IN_LIMBS {
                let rules = [
                    stream_rule(j),
                    bound_rule(j, lanes),
                    pad_rule(j),
                    tag_rule(j),
                ];
                let mut done: Vec<u16> = Vec::new();
                for rule in rules {
                    let Limb::Const(c) = rule else { continue };
                    if done.contains(&c) {
                        continue;
                    }
                    done.push(c);
                    let gate: AB::Expr = (kinds.iter().zip(rules))
                        .filter(|(_, r)| *r == Limb::Const(c))
                        .map(|((s, _), _)| s.clone())
                        .sum();
                    b.when(gate).assert_eq(inp(j), k(c.into()));
                }
            }
        }
        if groups::on(TAL_IDX) {
            let i: AB::Expr = pv[PV_WARDEN].into() * k(256);
            for (s, kind) in &kinds {
                b.when(s.clone())
                    .assert_eq(inp(1), i.clone() + k((*kind).into()));
            }
        }
        if groups::on(TAL_T) {
            for w in 0..8 {
                let word = limbs(&local, l.inp + T_LIMB + 2 * w, 2);
                b.when(crow.clone()).assert_eq(word, pv[PV_T + w]);
            }
        }
        // Row 0 opens boundary k, the last row boundary k + 1.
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
        // Pad and tag rows absorb the carried `kf`, which is one value on every row.
        if groups::on(TAL_KF) {
            let g = sel(q.prow) + sel(q.trow);
            for t in 0..16 {
                b.when(g.clone())
                    .assert_eq(inp(KEY_LIMB + t), local[l.kf + t]);
            }
        }
        if groups::on(TAL_KFC) {
            for t in 0..16 {
                b.when_transition()
                    .assert_eq(next[l.kf + t], local[l.kf + t]);
            }
        }
        if groups::on(TAL_HF) {
            for w in 0..8 {
                let word = limbs(&local, l.out + 2 * w, 2);
                b.when(pre[q.trow]).assert_eq(word, pv[PV_HF + w]);
            }
        }
        if groups::on(TAL_BIDX) {
            let blk = limbs(&local, l.inp + BLK_LIMB, 2);
            b.when(pre[q.prow]).assert_eq(blk, pre[q.blk]);
        }
        // Pad `c` of a block is squeeze bytes `[16c, 16c + 16)`: eight limbs of a u128 weighted
        // by `2^(16t) mod p`, i.e. the u128 reduced mod p.
        if groups::on(TAL_PAD) {
            for c in 0..PADS {
                let at = l.out + 8 * c;
                let v: AB::Expr = (0..8).map(|t| local[at + t].into() * k(pow2(16 * t))).sum();
                b.when(pre[q.prow]).assert_eq(local[l.pads + c], v);
            }
        }
        // Pads carry down to the next pad row, so an item reads its own block's.
        if groups::on(TAL_PKEEP) {
            for c in 0..PADS {
                b.when_transition()
                    .when(pre[q.pkeep])
                    .assert_eq(next[l.pads + c], local[l.pads + c]);
            }
        }
        if groups::on(TAL_FLAG) {
            let pad: AB::Expr = (0..PADS)
                .map(|c| pre[q.csel + c].into() * local[l.pads + c].into())
                .sum();
            b.when(pre[q.lrow])
                .assert_eq(local[l.f], pre[q.flag].into() - pad);
        }
        if groups::on(TAL_ZW) {
            b.when(pre[q.zrow]).assert_eq(local[l.f], AB::Expr::ONE);
        }
        // `acc` before row r; item rows add `f·(e − mask)`, the mask being eight 16-bit limbs of
        // a u128 weighted by `2^(16t) mod p`.
        if groups::on(TAL_SUM) {
            for lane in 0..lanes {
                let at = l.out + MASK_LIMB + 8 * lane;
                let mask: AB::Expr = (0..8).map(|t| local[at + t].into() * k(pow2(16 * t))).sum();
                let s = brow.clone() * local[l.f].into() * (pre[q.e + lane].into() - mask);
                b.when_transition()
                    .assert_eq(next[l.acc + lane], local[l.acc + lane].into() + s);
            }
        }
        // Row 0 sets `acc = S_k` (unless k = 0); the boundary-out row checks `acc = S_{k+1}`.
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
    pv.extend(words(&p.hf).map(Val::from_u32));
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
/// permutation order. Follows the AIR: `kf` from the tag row's input, pads from each pad row,
/// `f` from them, then `acc` (`fill_acc`); no other check.
pub fn fill_tally(air: &TallyAir, inputs: &[[u64; 25]], ring: usize) -> RowMajorMatrix<Val> {
    let l = air.layout();
    let q = air.pre_layout();
    let pre = air.preprocessed::<Val>();
    let width = l.width + ring;
    let height = air.height();
    let mut t = RowMajorMatrix::new(Val::zero_vec(height * width), width);
    let tag = (0..air.rows.len())
        .find(|&r| air.rows[r] == Row::Tag)
        .and_then(|r| air.perm_of_row(r))
        .and_then(|p| inputs.get(p));
    let kf: [Val; 16] =
        core::array::from_fn(|j| Val::from_u64(tag.map_or(0, |s| state_limb(s, KEY_LIMB + j))));
    let mut pads = [Val::ZERO; PADS];
    for (r, row) in t.values.chunks_exact_mut(width).enumerate() {
        let pr = &pre.values[r * q.width..(r + 1) * q.width];
        if let Some(input) = air.perm_of_row(r).and_then(|p| inputs.get(p)) {
            let output = permute(input);
            for j in 0..IN_LIMBS {
                row[l.inp + j] = Val::from_u64(state_limb(input, j));
            }
            for j in 0..OUT_LIMBS {
                row[l.out + j] = Val::from_u64(state_limb(&output, j));
            }
        }
        row[l.kf..l.kf + 16].copy_from_slice(&kf);
        if pr[q.prow] == Val::ONE {
            for (c, pad) in pads.iter_mut().enumerate() {
                *pad = (0..8)
                    .map(|t| row[l.out + 8 * c + t] * Val::from_u64(pow2(16 * t)))
                    .sum();
            }
        }
        row[l.pads..l.pads + PADS].copy_from_slice(&pads);
        if pr[q.lrow] == Val::ONE {
            let pad: Val = (0..PADS).map(|c| pr[q.csel + c] * pads[c]).sum();
            row[l.f] = pr[q.flag] - pad;
        }
        if pr[q.zrow] == Val::ONE {
            row[l.f] = Val::ONE;
        }
        let limb = |row: &[Val], j: usize| row[l.inp + j].as_canonical_u64();
        for lane in 0..air.lanes {
            let at = SUM_LIMB + 4 * lane;
            let d =
                Val::from_u64(limb(row, at + 2) | limb(row, at + 3) << 16) - Val::from_u64(HI_MAX);
            let (zc, cinv) = d
                .try_inverse()
                .map_or((Val::ONE, Val::ZERO), |i| (Val::ZERO, i));
            row[l.zc + lane] = zc;
            row[l.cinv + lane] = cinv;
        }
    }
    fill_acc(air, &mut t);
    t
}

/// Rewrites `acc` from the trace's own `f`, masks and row-0 opening, as `TAL-SUM` reads them;
/// tests call it after editing a trace.
pub(crate) fn fill_acc(air: &TallyAir, t: &mut RowMajorMatrix<Val>) {
    let l = air.layout();
    let q = air.pre_layout();
    let pre = air.preprocessed::<Val>();
    let width = t.width;
    let mut acc = vec![Val::ZERO; air.lanes];
    for (r, row) in t.values.chunks_exact_mut(width).enumerate() {
        let pr = &pre.values[r * q.width..(r + 1) * q.width];
        for lane in 0..air.lanes {
            let at = l.inp + SUM_LIMB + 4 * lane;
            if r == 0 && !air.zero {
                acc[lane] = Val::from_u64(
                    (0..4)
                        .map(|t| row[at + t].as_canonical_u64() << (16 * t))
                        .sum::<u64>(),
                );
            }
            row[l.acc + lane] = acc[lane];
            if pr[q.lrow] + pr[q.zrow] == Val::ONE {
                let at = l.out + MASK_LIMB + 8 * lane;
                let mask: Val = (0..8)
                    .map(|t| row[at + t] * Val::from_u64(pow2(16 * t)))
                    .sum();
                acc[lane] += row[l.f] * (pr[q.e + lane] - mask);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::native::{padded_state, stream_input, tally_input};
    use crate::v2::native::{pad_input, tag_input};

    /// Each limb's rule rebuilds the padded block `native` absorbs, for all four row kinds.
    #[test]
    fn limb_rules_match_the_native_blocks() {
        let (key, ctx, r, tc) = ([0xA5u8; 32], [0x3Cu8; 32], [0x77u8; 32], [0x19u8; 32]);
        let kf: [u8; 32] = core::array::from_fn(|x| x as u8 ^ 0xC3);
        let half = |b: &[u8; 32], q: usize| u64::from(b[2 * q]) | u64::from(b[2 * q + 1]) << 8;
        let index = |kind: u8| u64::from(kind) + 256 * 9;
        let check = |st: [u64; 25], rule: &dyn Fn(usize) -> Limb, kind: u8, what: &str| {
            for j in 0..IN_LIMBS {
                let got = state_limb(&st, j);
                let want = match rule(j) {
                    Limb::Const(c) => u64::from(c),
                    Limb::Index => index(kind),
                    Limb::Key => half(&key, j - KEY_LIMB),
                    Limb::Ctx(w, t) => half(&ctx, 2 * w + t),
                    Limb::Kf(t) => half(&kf, t),
                    Limb::Blk(t) => (0x0012_3456u64 >> (16 * t)) & 0xFFFF,
                    Limb::T(w, t) => half(&tc, 2 * w + t),
                    Limb::Bound(t) => (0x0102_0304 >> (16 * t)) & 0xFFFF,
                    Limb::Sum | Limb::Salt => continue,
                };
                assert_eq!(got, want, "{what} limb {j}");
            }
        };
        check(
            padded_state(&stream_input(9, &key, &ctx)),
            &stream_rule,
            KIND_STREAM,
            "stream",
        );
        check(
            padded_state(&pad_input(9, &kf, 0x0012_3456)),
            &pad_rule,
            KIND_PAD,
            "pad",
        );
        check(
            padded_state(&tag_input(9, &kf)),
            &tag_rule,
            KIND_FLAG_TAG,
            "tag",
        );
        for lanes in 1..=6 {
            let s: Vec<u64> = (0..lanes as u64)
                .map(|x| 0x0102_0304_0506_0708 + x)
                .collect();
            let st = padded_state(&tally_input(9, &tc, 0x0102_0304, &s, &r));
            for j in 0..IN_LIMBS {
                let got = state_limb(&st, j);
                match bound_rule(j, lanes) {
                    Limb::Sum => assert_eq!(
                        got,
                        (s[(j - SUM_LIMB) / 4] >> (16 * ((j - SUM_LIMB) % 4))) & 0xFFFF
                    ),
                    Limb::Salt => assert_eq!(got, half(&r, j - SUM_LIMB - 4 * lanes)),
                    _ => {}
                }
            }
            check(st, &|j| bound_rule(j, lanes), KIND_TALLY, "boundary");
        }
    }
}
