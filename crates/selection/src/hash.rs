//! T_hash (README §T_hash): one row per Keccak-f permutation of a chunk, each a fresh one-block
//! SHAKE256. Rows: the incoming boundary `C_x`, one handle per entry (which also carries the
//! entry's selection logic and flags), each warden's tag then pad blocks, the round-1 commit
//! blocks, and on the last row the outgoing boundary `C_{x+1}`. Which input limbs are constants
//! is preprocessed per row (`cm`, `cv`), so the verifier fixes every block layout.

use std::sync::Arc;

use circuit::bus::{KECCAK_BUS, TAG_KECCAK};
use circuit::config::{Challenge, MIN_TABLE_HEIGHT};
use p3_air::{AirBuilder, WindowAccess};
use p3_field::{BasedVectorSpace, Field, PrimeCharacteristicRing, PrimeField64};
use p3_lookup::{Count, InteractionBuilder};
use p3_matrix::dense::RowMajorMatrix;
use zeroize::Zeroize;

use crate::Val;
use crate::groups;
use crate::logup::{
    self, CENSUS_FIELDS, Challenges, NUM_PVS, PERM_FIELDS, census_fields, coords, perm_fields,
};
use crate::native::{
    HDR, KIND_CHAIN, KIND_COMMIT, KIND_HANDLE, KIND_PAD, KIND_TAG, P, PADS_PER_BLOCK, permute,
    words,
};
use crate::plan::{BLOCK_LIMBS, ChunkPublic, ENTRY_LIMBS, blocks, data_len, has_tags};

pub const H_RECV: &str = "H-RECV";
pub const H_CONST: &str = "H-CONST";
pub const H_OUT: &str = "H-OUT";
pub const H_KEY: &str = "H-KEY";
pub const H_CHAIN: &str = "H-CHAIN";
pub const H_PADS: &str = "H-PADS";
pub const H_FLAG: &str = "H-FLAG";
pub const H_BOOL: &str = "H-BOOL";
pub const H_DATA: &str = "H-DATA";
pub const H_COMMIT: &str = "H-COMMIT";
pub const H_PERM: &str = "H-PERM";
pub const H_CEN: &str = "H-CEN";
/// The inverse checks of `H-PERM` and `H-CEN` alone; off, the inverses still count in `s`.
pub const H_PERM_INV: &str = "H-PERM-INV";
pub const H_CEN_INV: &str = "H-CEN-INV";
pub const H_SUM: &str = "H-SUM";
pub const H_CNT: &str = "H-CNT";
pub const H_TOT: &str = "H-TOT";
pub const H_COUT: &str = "H-COUT";
pub const H_FIN: &str = "H-FIN";
pub const H_BND: &str = "H-BND";

/// Chunk-local buses: pads `(256·k + i, pad)`, round-1 data `(position, limb)`, table totals
/// `(tag, s_0, s_1)`, sorted boundary rows `(tag, w_0..w_7, seq)`, bytes `(v)`.
pub const PAD_BUS: &str = "sel_pad";
pub const DATA_BUS: &str = "sel_data";
pub const TOT_BUS: &str = "sel_tot";
pub const BND_BUS: &str = "sel_bnd";
pub const BYTE_BUS: &str = "sel_byte";
pub const TOT_SORT: u64 = 1;
pub const TOT_CENSUS: u64 = 2;
pub const BND_FIRST: u64 = 1;
pub const BND_LOOK: u64 = 2;

pub const IN_LIMBS: usize = 68;
pub const OUT_LIMBS: usize = 100;
const RATE_LANES: usize = 17;
const LANES: usize = 25;
const LIMB0: u16 = u16::from_le_bytes(HDR);
const PAD_LIMB: u16 = 0x001F;
const LAST_LIMB: u16 = 0x8000;
/// Handle block: `eid` limbs 2..18, voter id 18..34, `rho` 34..50.
pub const VID: usize = 18;
/// Boundary block: `T` 2..18, index 18..20, `acc` 20..28, `cnt` 28..32, first sorted row's voter
/// id 32..48 and `seq` 48..50, salt 50..66.
pub const ACC: usize = 20;
pub const CNT_LIMB: usize = 28;
pub const BW: usize = 32;
pub const BSEQ: usize = 48;
/// Commit block: previous digest (or salt) 2..18, data 18..66.
pub const DATA: usize = 18;

// Main columns.
pub const IN: usize = 0;
pub const OUT: usize = IN + IN_LIMBS;
pub const DUMMY: usize = OUT + OUT_LIMBS;
pub const BIT: usize = DUMMY + 1;
/// The entry's `seq` as two 16-bit limbs, committed in round 1.
pub const SEQ: usize = BIT + 1;
pub const IPERM: usize = SEQ + 2;
pub const ICEN: usize = IPERM + 2;
pub const SUM: usize = ICEN + 2;
pub const CNT: usize = SUM + 2;
pub const TSORT: usize = CNT + 1;
pub const TCEN: usize = TSORT + 2;
/// `F_k`'s coefficients `1..θ`.
pub const COEF: usize = TCEN + 2;

// Preprocessed columns.
const HROW: usize = 0;
const TAG0: usize = 1;
const CM: usize = 2;
const CV: usize = CM + IN_LIMBS;
const OM: usize = CV + IN_LIMBS;
const OV: usize = OM + 1;
const SAME: usize = OV + 8;
const CHN: usize = SAME + 1;
const ENT: usize = CHN + 1;
/// `1 − excluded_k` on entry rows.
const CNTW: usize = ENT + 1;
const K256: usize = CNTW + 1;
const KBASE: usize = K256 + 1;
const VALID: usize = KBASE + 1;
const DPOS: usize = VALID + PADS_PER_BLOCK;
const DV: usize = DPOS + 1;
const DBASE: usize = DV + BLOCK_LIMBS;
const CIN: usize = DBASE + 1;
const LROW: usize = CIN + 1;
const COUT: usize = LROW + 1;
const FIN: usize = COUT + 1;
const FL: usize = FIN + 1;
const LK: usize = FL + 1;
/// `ent` and `cntw` of the next row, stored shifted (F1: no preprocessed next-row reads).
const ENTN: usize = LK + 1;
const CNTWN: usize = ENTN + 1;
const FT: usize = CNTWN + 1;

/// Public values: the LogUp challenges, then `n_selected` (zero unless the chunk is last).
pub const PV_NSEL: usize = NUM_PVS;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Row {
    ChainIn,
    /// Entry `e0 + v`.
    Handle(usize),
    Tag(u8),
    /// Warden `i`, global pad block `j`.
    Pad(u8, u64),
    Commit(usize),
    ChainOut,
}

#[derive(Clone, Debug)]
pub struct HashAir {
    pub c: Arc<ChunkPublic>,
    rows: Arc<[Option<Row>]>,
}

/// LE 16-bit limb `j` of 32 bytes.
pub fn le16(b: &[u8; 32], j: usize) -> u16 {
    u16::from_le_bytes([b[2 * j], b[2 * j + 1]])
}

fn state_limb(state: &[u64; 25], j: usize) -> u64 {
    (state[j / 4] >> (16 * (j % 4))) & 0xFFFF
}

/// `2^k mod p` for `k < 128`.
pub fn pow2(k: usize) -> u64 {
    ((1u128 << k) % u128::from(P)) as u64
}

impl HashAir {
    pub fn new(c: Arc<ChunkPublic>) -> Self {
        let mut rows = Vec::with_capacity(c.perms());
        if c.has_in() {
            rows.push(Some(Row::ChainIn));
        }
        rows.extend((0..c.n()).map(|v| Some(Row::Handle(v))));
        if has_tags(c.n(), c.has_in()) {
            let j0 = (c.e0 / PADS_PER_BLOCK) as u64;
            for i in 1..=c.nu as u8 {
                rows.push(Some(Row::Tag(i)));
                rows.extend((0..c.pad_blocks() as u64).map(|j| Some(Row::Pad(i, j0 + j))));
            }
        }
        rows.extend((0..blocks(c.n(), c.nc())).map(|b| Some(Row::Commit(b))));
        let used = rows.len() + usize::from(c.has_out());
        let h = used.next_power_of_two().max(MIN_TABLE_HEIGHT);
        rows.resize(h - usize::from(c.has_out()), None);
        if c.has_out() {
            rows.push(Some(Row::ChainOut));
        }
        Self {
            c,
            rows: rows.into(),
        }
    }

    pub fn height(&self) -> usize {
        self.rows.len()
    }

    pub fn rows(&self) -> &[Option<Row>] {
        &self.rows
    }

    pub fn width(&self) -> usize {
        COEF + self.c.theta - 1
    }

    pub fn pre_width(&self) -> usize {
        FT + self.c.nu
    }

    pub fn num_public_values(&self) -> usize {
        PV_NSEL + 1
    }

    pub fn public_values(&self) -> Vec<Val> {
        let mut pv = self.c.ch.pvs();
        pv.push(Val::from_u64(self.c.n_selected.unwrap_or(0)));
        pv
    }

    /// The constant input limbs of `row`; `None` marks a limb the prover fills.
    pub fn const_limbs(&self, row: Row) -> [Option<u16>; IN_LIMBS] {
        let c = &self.c;
        let mut l = [Some(0u16); IN_LIMBS];
        l[0] = Some(LIMB0);
        l[IN_LIMBS - 1] = Some(LAST_LIMB);
        let kind = |k: u8, i: u8| Some(u16::from_le_bytes([k, i]));
        let free = |l: &mut [Option<u16>; IN_LIMBS], r: core::ops::Range<usize>| {
            l[r].fill(None);
        };
        match row {
            Row::Handle(_) => {
                l[1] = kind(KIND_HANDLE, 0);
                for j in 0..16 {
                    l[2 + j] = Some(le16(&c.eid, j));
                }
                free(&mut l, VID..VID + 32);
                l[50] = Some(PAD_LIMB);
            }
            Row::Tag(i) => {
                l[1] = kind(KIND_TAG, i);
                free(&mut l, 2..18);
                l[18] = Some(PAD_LIMB);
            }
            Row::Pad(i, j) => {
                l[1] = kind(KIND_PAD, i);
                free(&mut l, 2..18);
                for t in 0..4 {
                    l[18 + t] = Some((j >> (16 * t)) as u16);
                }
                l[22] = Some(PAD_LIMB);
            }
            Row::Commit(b) => {
                l[1] = kind(KIND_COMMIT, 0);
                free(&mut l, 2..18);
                let len = data_len(c.n(), c.nc());
                for s in 0..BLOCK_LIMBS {
                    if BLOCK_LIMBS * b + s < len {
                        l[DATA + s] = None;
                    }
                }
                l[66] = Some(PAD_LIMB);
            }
            Row::ChainIn | Row::ChainOut => {
                l[1] = kind(KIND_CHAIN, 0);
                for j in 0..16 {
                    l[2 + j] = Some(le16(&c.t, j));
                }
                let y = (c.x + usize::from(row == Row::ChainOut)) as u32;
                l[18] = Some(y as u16);
                l[19] = Some((y >> 16) as u16);
                free(&mut l, ACC..66);
                l[66] = Some(PAD_LIMB);
            }
        }
        l
    }

    /// The 32-byte output `row` must produce, if public.
    fn out_digest(&self, row: Row) -> Option<[u8; 32]> {
        let c = &self.c;
        match row {
            Row::Handle(v) => Some(c.handles[v]),
            Row::Tag(i) => Some(c.tags[usize::from(i) - 1]),
            Row::Commit(b) if b + 1 == blocks(c.n(), c.nc()) => Some(c.d),
            Row::ChainIn => c.c_in,
            Row::ChainOut => c.c_out,
            _ => None,
        }
    }

    pub fn preprocessed<F: Field>(&self) -> RowMajorMatrix<F> {
        let c = &self.c;
        let w = self.pre_width();
        let h = self.height();
        let mut m = RowMajorMatrix::new(F::zero_vec(h * w), w);
        let len = data_len(c.n(), c.nc());
        let mut perm = 0u64;
        for (r, (row, kind)) in m
            .values
            .chunks_exact_mut(w)
            .zip(self.rows.iter())
            .enumerate()
        {
            row[LROW] = F::from_bool(r + 1 == h);
            row[FIN] = F::from_bool(r + 1 == h && c.is_final());
            row[CIN] = F::from_bool(r == 0 && c.has_in());
            row[FL] = F::from_bool(r == 0 && c.has_in() && c.n() > 0);
            let Some(kind) = *kind else { continue };
            row[HROW] = F::ONE;
            row[TAG0] = F::from_u64(u64::from(TAG_KECCAK) + 64 * perm);
            perm += 1;
            for (j, l) in self.const_limbs(kind).into_iter().enumerate() {
                if let Some(v) = l {
                    row[CM + j] = F::ONE;
                    row[CV + j] = F::from_u16(v);
                }
            }
            if let Some(d) = self.out_digest(kind) {
                row[OM] = F::ONE;
                for (k, x) in words(&d).into_iter().enumerate() {
                    row[OV + k] = F::from_u32(x);
                }
            }
            let next = self.rows.get(r + 1).copied().flatten();
            if let Some(Row::Handle(v)) = next {
                row[ENTN] = F::ONE;
                row[CNTWN] = F::from_bool(!c.excl[v]);
            }
            match kind {
                Row::Handle(v) => {
                    let k = (c.e0 + v) as u64;
                    row[ENT] = F::ONE;
                    row[CNTW] = F::from_bool(!c.excl[v]);
                    row[K256] = F::from_u64(256 * k);
                    row[DPOS] = F::from_usize(ENTRY_LIMBS * v);
                    for i in 0..c.nu {
                        row[FT + i] = F::from_u64(c.flags[v * c.nu + i]);
                    }
                }
                Row::Tag(i) | Row::Pad(i, _) => {
                    row[SAME] = F::from_bool(matches!(next, Some(Row::Pad(n, _)) if n == i));
                    if let Row::Pad(_, j) = kind {
                        let base = PADS_PER_BLOCK as u64 * j;
                        row[KBASE] = F::from_u64(256 * base + u64::from(i));
                        for t in 0..PADS_PER_BLOCK {
                            let k = base + t as u64;
                            row[VALID + t] = F::from_bool(k < (c.e0 + c.n()) as u64);
                        }
                    }
                }
                Row::Commit(b) => {
                    row[CHN] = F::from_bool(matches!(next, Some(Row::Commit(_))));
                    row[DBASE] = F::from_usize(BLOCK_LIMBS * b);
                    for s in 0..BLOCK_LIMBS {
                        row[DV + s] = F::from_bool(BLOCK_LIMBS * b + s < len);
                    }
                }
                Row::ChainOut => {
                    row[COUT] = F::ONE;
                    row[LK] = F::from_bool(c.succ());
                }
                Row::ChainIn => {}
            }
        }
        m
    }

    pub fn eval<AB: InteractionBuilder>(&self, b: &mut AB) {
        let main = b.main();
        let local: Vec<AB::Var> = main.current_slice().to_vec();
        let next: Vec<AB::Var> = main.next_slice().to_vec();
        let pre: Vec<AB::Var> = b.preprocessed().current_slice().to_vec();
        let pv: Vec<AB::PublicVar> = b.public_values().to_vec();
        if local.len() < self.width()
            || next.len() < self.width()
            || pre.len() < self.pre_width()
            || pv.len() < self.num_public_values()
        {
            // Unreachable: every builder sizes the windows from the AIR. Fail closed anyway.
            b.assert_zero(AB::Expr::ONE);
            return;
        }
        let c = &self.c;
        let k = |x: u64| AB::Expr::from_u64(x);
        let e = |v: AB::Var| -> AB::Expr { v.into() };
        let limbs = |row: &[AB::Var], at: usize, n: usize| -> AB::Expr {
            (0..n).map(|t| e(row[at + t]) * k(1 << (16 * t))).sum()
        };
        let p = |j: usize| e(pre[j]);
        let inp = |j: usize| e(local[IN + j]);
        let ent = p(ENT);

        if groups::on(H_RECV) {
            for lane in 0..LANES {
                let tag = |io: usize| p(TAG0) + AB::Expr::from_usize(2 * lane + io);
                let input = (0..4).map(|t| {
                    if lane < RATE_LANES {
                        inp(4 * lane + t)
                    } else {
                        AB::Expr::ZERO
                    }
                });
                let output = (0..4).map(|t| e(local[OUT + 4 * lane + t]));
                for fields in [
                    core::iter::once(tag(0)).chain(input).collect::<Vec<_>>(),
                    core::iter::once(tag(1)).chain(output).collect(),
                ] {
                    b.push_interaction(KECCAK_BUS, fields, -Count::bounded(p(HROW), 1));
                }
            }
        }
        if groups::on(H_CONST) {
            for j in 0..IN_LIMBS {
                b.when(p(CM + j)).assert_eq(inp(j), p(CV + j));
            }
        }
        if groups::on(H_OUT) {
            for w in 0..8 {
                b.when(p(OM))
                    .assert_eq(limbs(&local, OUT + 2 * w, 2), p(OV + w));
            }
        }
        if groups::on(H_KEY) {
            for t in 0..16 {
                b.when_transition()
                    .when(p(SAME))
                    .assert_eq(e(next[IN + 2 + t]), inp(2 + t));
            }
        }
        if groups::on(H_CHAIN) {
            for t in 0..16 {
                b.when_transition()
                    .when(p(CHN))
                    .assert_eq(e(next[IN + 2 + t]), e(local[OUT + t]));
            }
        }
        // Pad `c` of a block is output bytes 16c..16c+16: eight limbs as a u128 reduced mod p.
        if groups::on(H_PADS) {
            for t in 0..PADS_PER_BLOCK {
                let val: AB::Expr = (0..8)
                    .map(|q| e(local[OUT + 8 * t + q]) * k(pow2(16 * q)))
                    .sum();
                let key = p(KBASE) + k(256 * t as u64);
                b.push_interaction(PAD_BUS, [key, val], Count::bounded(p(VALID + t), 1));
            }
        }
        // f~_{k,i} − F_k(i) must be the pad T_hash's pad row sends for `(k, i)`.
        if groups::on(H_FLAG) {
            for i in 1..=c.nu {
                let mut f = e(local[BIT]);
                for q in 1..c.theta {
                    let ipow = Val::from_usize(i).exp_u64(q as u64).as_canonical_u64();
                    f += e(local[COEF + q - 1]) * k(ipow);
                }
                let key = p(K256) + k(i as u64);
                let val = p(FT + i - 1) - f;
                b.push_interaction(PAD_BUS, [key, val], -Count::bounded(ent.clone(), 1));
            }
        }
        if groups::on(H_BOOL) {
            for col in [DUMMY, BIT] {
                b.when(ent.clone()).assert_bool(e(local[col]));
            }
        }
        if groups::on(H_DATA) {
            let limb = e(local[DUMMY]) + e(local[BIT]) * k(2);
            for (t, limb) in [limb, e(local[SEQ]), e(local[SEQ + 1])]
                .into_iter()
                .enumerate()
            {
                let fields = [p(DPOS) + k(t as u64), limb];
                b.push_interaction(DATA_BUS, fields, Count::bounded(ent.clone(), 1));
            }
        }
        if groups::on(H_COMMIT) {
            for s in 0..BLOCK_LIMBS {
                let fields = [p(DBASE) + k(s as u64), inp(DATA + s)];
                b.push_interaction(DATA_BUS, fields, -Count::bounded(p(DV + s), 1));
            }
        }
        let vid: Vec<AB::Expr> = (0..8).map(|w| limbs(&local, IN + VID + 2 * w, 2)).collect();
        if groups::on(H_PERM) && groups::on(H_PERM_INV) {
            let seq = limbs(&local, SEQ, 2);
            let fields = perm_exprs::<AB>(&vid, seq, e(local[DUMMY]), e(local[BIT]));
            let inv = [e(local[IPERM]), e(local[IPERM + 1])];
            logup::assert_inverse(b, ent.clone(), inv, &pv, &fields);
        }
        if groups::on(H_CEN) && groups::on(H_CEN_INV) {
            let fields = census_exprs::<AB>(&vid, e(local[DUMMY]));
            let inv = [e(local[ICEN]), e(local[ICEN + 1])];
            logup::assert_inverse(b, ent.clone(), inv, &pv, &fields);
        }
        // An entry row adds its two sends; the boundary row 0 opens `acc`, `cnt` of `C_x`.
        let contrib = |row: &[AB::Var], q: usize| -> AB::Expr {
            let mut x = AB::Expr::ZERO;
            if groups::on(H_PERM) {
                x += e(row[IPERM + q]);
            }
            if groups::on(H_CEN) {
                x += e(row[ICEN + q]);
            }
            x
        };
        if groups::on(H_SUM) {
            for q in 0..2 {
                let opened = p(CIN) * limbs(&local, IN + ACC + 4 * q, 4);
                b.when_first_row()
                    .assert_eq(e(local[SUM + q]), opened + ent.clone() * contrib(&local, q));
                b.when_transition().assert_eq(
                    e(next[SUM + q]),
                    e(local[SUM + q]) + p(ENTN) * contrib(&next, q),
                );
            }
        }
        if groups::on(H_CNT) {
            let opened = p(CIN) * limbs(&local, IN + CNT_LIMB, 4);
            b.when_first_row()
                .assert_eq(e(local[CNT]), opened + p(CNTW) * e(local[BIT]));
            b.when_transition()
                .assert_eq(e(next[CNT]), e(local[CNT]) + p(CNTWN) * e(next[BIT]));
        }
        if groups::on(H_TOT) {
            for (tag, col) in [(TOT_SORT, TSORT), (TOT_CENSUS, TCEN)] {
                let fields = [k(tag), e(local[col]), e(local[col + 1])];
                b.push_interaction(TOT_BUS, fields, -Count::bounded(p(LROW), 1));
            }
        }
        let total = |q: usize| e(local[SUM + q]) + e(local[TSORT + q]) + e(local[TCEN + q]);
        if groups::on(H_COUT) {
            for q in 0..2 {
                b.when(p(COUT))
                    .assert_eq(limbs(&local, IN + ACC + 4 * q, 4), total(q));
            }
            b.when(p(COUT))
                .assert_eq(limbs(&local, IN + CNT_LIMB, 4), e(local[CNT]));
        }
        if groups::on(H_FIN) {
            for q in 0..2 {
                b.when(p(FIN)).assert_zero(total(q));
            }
            b.when(p(FIN)).assert_eq(e(local[CNT]), pv[PV_NSEL]);
        }
        if groups::on(H_BND) {
            let fields = |tag: u64| -> Vec<AB::Expr> {
                let mut f = vec![k(tag)];
                f.extend((0..8).map(|w| limbs(&local, IN + BW + 2 * w, 2)));
                f.push(limbs(&local, IN + BSEQ, 2));
                f
            };
            b.push_interaction(BND_BUS, fields(BND_FIRST), Count::bounded(p(FL), 1));
            b.push_interaction(BND_BUS, fields(BND_LOOK), Count::bounded(p(LK), 1));
        }
    }
}

pub fn perm_exprs<AB: AirBuilder>(
    vid: &[AB::Expr],
    seq: AB::Expr,
    dummy: AB::Expr,
    bit: AB::Expr,
) -> Vec<AB::Expr> {
    let mut f = vec![AB::Expr::from_u64(logup::BUS_PERM)];
    f.extend(vid.iter().cloned());
    f.extend([seq, dummy, bit]);
    debug_assert_eq!(f.len(), PERM_FIELDS);
    f
}

pub fn census_exprs<AB: AirBuilder>(vid: &[AB::Expr], dummy: AB::Expr) -> Vec<AB::Expr> {
    let mut f = vec![AB::Expr::from_u64(logup::BUS_CENSUS)];
    f.extend(vid.iter().cloned());
    f.push(dummy);
    debug_assert_eq!(f.len(), CENSUS_FIELDS);
    f
}

/// The two sends of an entry, `1/(γ − fp_perm) + 1/(γ − fp_census)`, as the enabled groups count
/// them. `None` if a denominator is zero.
pub fn entry_contrib(
    ch: &Challenges,
    vid: &[u32; 8],
    seq: u32,
    dummy: bool,
    bit: bool,
) -> Option<(Challenge, Challenge, Challenge)> {
    let (d, b) = (Val::from_bool(dummy), Val::from_bool(bit));
    let ip = ch.inverse(&perm_fields(vid, seq, d, b))?;
    let ic = ch.inverse(&census_fields(vid, d))?;
    let mut x = Challenge::ZERO;
    if groups::on(H_PERM) {
        x += ip;
    }
    if groups::on(H_CEN) {
        x += ic;
    }
    Some((x, ip, ic))
}

/// The prover's side of T_hash: every hashing row's permutation input and each entry's columns.
pub struct HashValues {
    /// One per row of `HashAir::rows`, `None` on padding rows.
    pub inputs: Vec<Option<[u64; 25]>>,
    pub dummy: Vec<bool>,
    pub bit: Vec<bool>,
    pub seqs: Vec<u32>,
    /// Coefficients `1..θ` per entry.
    pub coefs: Vec<Vec<u64>>,
    pub tsort: Challenge,
    pub tcen: Challenge,
}

impl Drop for HashValues {
    fn drop(&mut self) {
        self.inputs.zeroize();
        self.dummy.zeroize();
        self.bit.zeroize();
        self.seqs.zeroize();
        self.coefs.zeroize();
    }
}

/// Full-width T_hash trace (`ring` zero columns after its own). The running sums follow the
/// enabled groups from row 0; no other check.
pub fn fill_hash(air: &HashAir, v: &HashValues, ring: usize) -> RowMajorMatrix<Val> {
    let c = &air.c;
    let width = air.width() + ring;
    let h = air.height();
    let mut t = RowMajorMatrix::new(Val::zero_vec(h * width), width);
    let (mut s, mut cnt) = (Challenge::ZERO, Val::ZERO);
    for (r, row) in t.values.chunks_exact_mut(width).enumerate() {
        if let Some(input) = v.inputs.get(r).copied().flatten() {
            let output = permute(&input);
            for j in 0..IN_LIMBS {
                row[IN + j] = Val::from_u64(state_limb(&input, j));
            }
            for j in 0..OUT_LIMBS {
                row[OUT + j] = Val::from_u64(state_limb(&output, j));
            }
        }
        let limbs = |row: &[Val], at: usize, n: usize| -> Val {
            (0..n)
                .map(|q| row[IN + at + q] * Val::from_u64(1 << (16 * q)))
                .sum()
        };
        if r == 0 && c.has_in() {
            s = Challenge::from_basis_coefficients_fn(|q| limbs(row, ACC + 4 * q, 4));
            cnt = limbs(row, CNT_LIMB, 4);
        }
        if let Some(Row::Handle(vi)) = air.rows.get(r).copied().flatten() {
            let (d, bit) = (v.dummy[vi], v.bit[vi]);
            row[DUMMY] = Val::from_bool(d);
            row[BIT] = Val::from_bool(bit);
            for (q, &a) in v.coefs[vi].iter().enumerate() {
                row[COEF + q] = Val::from_u64(a);
            }
            let vid: [u32; 8] = core::array::from_fn(|w| {
                let lo = row[IN + VID + 2 * w].as_canonical_u64();
                let hi = row[IN + VID + 2 * w + 1].as_canonical_u64();
                (lo | hi << 16) as u32
            });
            let seq = v.seqs[vi];
            row[SEQ] = Val::from_u32(seq & 0xFFFF);
            row[SEQ + 1] = Val::from_u32(seq >> 16);
            if let Some((x, ip, ic)) = entry_contrib(&c.ch, &vid, seq, d, bit) {
                row[IPERM..IPERM + 2].copy_from_slice(&coords(ip));
                row[ICEN..ICEN + 2].copy_from_slice(&coords(ic));
                s += x;
            }
            if !c.excl[vi] && bit {
                cnt += Val::ONE;
            }
        }
        row[SUM..SUM + 2].copy_from_slice(&coords(s));
        row[CNT] = cnt;
        if r + 1 == h {
            row[TSORT..TSORT + 2].copy_from_slice(&coords(v.tsort));
            row[TCEN..TCEN + 2].copy_from_slice(&coords(v.tcen));
        }
    }
    t
}
