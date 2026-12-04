//! T_tmss (STATEMENT.md §R-SHA, §R-MASK, §R-COM, §R-DIG): one row per BLAKE3 compression of
//! `ballot::blake3_ref::schedule`, in its order. A preprocessed schedule fixes each row's hash,
//! counter, length, flags and chaining rule (F11); the compressions come from T_blake3 over the
//! `blake3` bus, and row 0 takes the lanes and weight from T_ballot over `ballot_out`.

use core::ops::Range;

use ballot::blake3_ref::{
    CREDENTIAL_CONTEXT, HashKind, SHARE_COMMIT_CONTEXT, Scheduled, context_key, schedule,
};
use ballot::public::{PV_E, PV_EID, PV_NONCE, PV_VOTER_ID, pv_h, pv_weight};
use p3_air::{AirBuilder, WindowAccess};
use p3_field::{Field, PrimeCharacteristicRing};
use p3_lookup::{Count, InteractionBuilder};
use p3_matrix::dense::RowMajorMatrix;
use wardens_crypto::hash::MASK_LABEL;
use wardens_crypto::{Fp, P, eval_poly};
use wardens_protocol::package::PackageWitness;
use wardens_protocol::params::MAX_NU;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::blind::RING_MAIN;
use crate::bus::{BALLOT_OUT_BUS, BLAKE3_BUS, DIGEST_BUS, TAG_BALLOT, TAG_DIGEST};
use crate::config::{MIN_TABLE_HEIGHT, Val};
use crate::groups;

pub const TMSS_CARRY: &str = "TMSS-CARRY";
pub const TMSS_BITS: &str = "TMSS-BITS";
pub const TMSS_BALLOT: &str = "TMSS-BALLOT";
pub const TMSS_WPV: &str = "TMSS-WPV";
pub const SHA_EVAL: &str = "SHA-EVAL";
pub const COM_CANON: &str = "COM-CANON";
pub const B3_RECV: &str = "B3-RECV";
pub const B3_CV: &str = "B3-CV";
pub const B3_MSG: &str = "B3-MSG";
pub const MASK_E: &str = "MASK-E";
pub const COM_H: &str = "COM-H";
pub const DIG_SEND: &str = "DIG-SEND";

pub const TMSS_HEIGHT: usize = MIN_TABLE_HEIGHT;
/// The ballot policy has at most 8 fields, hence at most 8 lanes.
pub const MAX_LANES: u8 = 8;
/// Kind columns: MB0, MO0, MO1, CB0..CB3, DB0, DB1.
pub const KINDS: usize = 9;
const SHARE_BITS: usize = 64;
const KEY_BITS: usize = 256;
/// `2^32 − 1`, the high half of the only non-canonical 64-bit encodings (`s + p`).
const HI_MAX: u64 = u32::MAX as u64;

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum TmssError {
    #[error("unsupported warden, threshold or lane count")]
    Policy,
    #[error("witness dimensions do not match the statement")]
    Shape,
    #[error("compression schedule does not match the statement")]
    Schedule,
}

/// Column of kind `k`, `None` for kinds outside the F11 schedule.
fn kind_col(k: HashKind) -> Option<usize> {
    match k {
        HashKind::MaskB0 => Some(0),
        HashKind::MaskOut(t @ 0..2) => Some(1 + usize::from(t)),
        HashKind::Com(b @ 0..4) => Some(3 + usize::from(b)),
        HashKind::Dig(b @ 0..2) => Some(7 + usize::from(b)),
        _ => None,
    }
}

/// The public part of a scheduled compression: what the preprocessed trace fixes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct RowShape {
    warden: Option<u8>,
    kind: HashKind,
    counter: u64,
    block_len: u32,
    flags: u32,
}

impl RowShape {
    fn of(s: &Scheduled) -> Self {
        Self {
            warden: s.warden,
            kind: s.kind,
            counter: s.c.counter,
            block_len: s.c.block_len,
            flags: s.c.flags,
        }
    }

    /// Whether `next`'s cv is this row's `out[0..8]`.
    fn chains_to(&self, next: &Self) -> bool {
        use HashKind::*;
        self.warden == next.warden
            && match (self.kind, next.kind) {
                (MaskB0, MaskOut(0)) | (Dig(0), Dig(1)) => true,
                (Com(a), Com(b)) => b == a + 1,
                _ => false,
            }
    }

    /// Whether `next` reruns this row's compression with another counter (XOF block).
    fn same_cv_as(&self, next: &Self) -> bool {
        matches!((self.kind, next.kind), (HashKind::MaskOut(a), HashKind::MaskOut(b)) if b == a + 1)
            && self.warden == next.warden
    }
}

/// Main column offsets of T_tmss; `a`, `sb` are row-major (`[l][k]`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TmssLayout {
    pub cv: usize,
    pub blk: usize,
    pub out: usize,
    pub weight: usize,
    pub a: usize,
    pub kb: usize,
    pub sb: usize,
    pub cinv: usize,
    pub width: usize,
    theta: usize,
}

impl TmssLayout {
    pub fn a(&self, l: usize, k: usize) -> usize {
        self.a + l * self.theta + k
    }

    pub fn sb(&self, l: usize, k: usize) -> usize {
        self.sb + l * SHARE_BITS + k
    }
}

/// Preprocessed column offsets of T_tmss.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TmssPreLayout {
    pub hash_row: usize,
    pub kind: usize,
    pub com_last: usize,
    pub wsel: usize,
    pub index: usize,
    pub ipow: usize,
    pub ctr_lo: usize,
    pub ctr_hi: usize,
    pub len: usize,
    pub flags: usize,
    pub cv_key: usize,
    pub cv_const: usize,
    pub cvc: usize,
    pub chain_next: usize,
    pub same_cv_next: usize,
    pub same_warden_next: usize,
    pub ballot_row: usize,
    pub dig_send: usize,
    pub width: usize,
}

fn allocator() -> impl FnMut(usize) -> usize {
    let mut at = 0;
    move |len| {
        let start = at;
        at += len;
        start
    }
}

/// The TMSS table of one statement. `digest_rows` adds the credential digest (L0/L1),
/// `weight_pv` binds the weight to the last public value (L2).
#[derive(Clone, Debug)]
pub struct TmssAir {
    nu: u8,
    theta: u8,
    lanes: u8,
    digest_rows: bool,
    weight_pv: bool,
    /// Derive-key context keys of `share_commit` and of the credential digest.
    ctx_keys: [[u32; 8]; 2],
    rows: Vec<RowShape>,
}

impl TmssAir {
    pub fn new(
        nu: u8,
        theta: u8,
        lanes: u8,
        digest_rows: bool,
        weight_pv: bool,
    ) -> Result<Self, TmssError> {
        if !(1..=MAX_NU).contains(&nu)
            || !(1..=nu).contains(&theta)
            || !(1..=MAX_LANES).contains(&lanes)
        {
            return Err(TmssError::Policy);
        }
        // The shape of the schedule does not depend on the data it hashes.
        let n = usize::from(nu);
        let zero = vec![vec![0u64; usize::from(lanes)]; n];
        let sched = schedule(
            &[0; 32],
            &[0; 32],
            &[0; 32],
            &vec![[0; 32]; n],
            &zero,
            digest_rows.then_some(0),
        );
        let air = Self {
            nu,
            theta,
            lanes,
            digest_rows,
            weight_pv,
            ctx_keys: [
                context_key(SHARE_COMMIT_CONTEXT),
                context_key(CREDENTIAL_CONTEXT),
            ],
            rows: sched.iter().map(RowShape::of).collect(),
        };
        if air.rows.len() > TMSS_HEIGHT || air.rows.iter().any(|r| kind_col(r.kind).is_none()) {
            return Err(TmssError::Policy);
        }
        // Every hash row has exactly one cv rule.
        for r in 0..air.rows.len() {
            let [cv_key, cv_const, ..] = air.cv_rules(r);
            let prev = r.checked_sub(1).map_or([false; 4], |q| air.cv_rules(q));
            if [cv_key, cv_const, prev[2], prev[3]]
                .iter()
                .filter(|&&x| x)
                .count()
                != 1
            {
                return Err(TmssError::Schedule);
            }
        }
        Ok(air)
    }

    pub fn nu(&self) -> u8 {
        self.nu
    }

    pub fn theta(&self) -> u8 {
        self.theta
    }

    pub fn lanes(&self) -> u8 {
        self.lanes
    }

    pub fn digest_rows(&self) -> bool {
        self.digest_rows
    }

    pub fn weight_pv(&self) -> bool {
        self.weight_pv
    }

    /// Number of scheduled compressions: the `used` rows of T_blake3.
    pub fn hash_rows(&self) -> usize {
        self.rows.len()
    }

    /// `8 + 96 + ν·L + 8ν`, plus the weight when `weight_pv`.
    pub fn num_public_values(&self) -> usize {
        let (nu, l) = (usize::from(self.nu), usize::from(self.lanes));
        pv_weight(nu, l) + usize::from(self.weight_pv)
    }

    pub fn layout(&self) -> TmssLayout {
        let (l, theta) = (usize::from(self.lanes), usize::from(self.theta));
        let mut take = allocator();
        TmssLayout {
            cv: take(8),
            blk: take(16),
            out: take(16),
            weight: take(1),
            a: take(l * theta),
            kb: take(KEY_BITS),
            sb: take(l * SHARE_BITS),
            cinv: take(l),
            width: take(0),
            theta,
        }
    }

    pub fn pre_layout(&self) -> TmssPreLayout {
        let mut take = allocator();
        TmssPreLayout {
            hash_row: take(1),
            kind: take(KINDS),
            com_last: take(1),
            wsel: take(usize::from(self.nu)),
            index: take(1),
            ipow: take(usize::from(self.theta)),
            ctr_lo: take(1),
            ctr_hi: take(1),
            len: take(1),
            flags: take(1),
            cv_key: take(1),
            cv_const: take(1),
            cvc: take(8),
            chain_next: take(1),
            same_cv_next: take(1),
            same_warden_next: take(1),
            ballot_row: take(1),
            dig_send: take(1),
            width: take(0),
        }
    }

    /// `[cv_key, cv_const, chain_next, same_cv_next]` of row `r`.
    fn cv_rules(&self, r: usize) -> [bool; 4] {
        let Some(row) = self.rows.get(r) else {
            return [false; 4];
        };
        let next = self.rows.get(r + 1);
        [
            row.kind == HashKind::MaskB0,
            matches!(row.kind, HashKind::Com(0) | HashKind::Dig(0)),
            next.is_some_and(|n| row.chains_to(n)),
            next.is_some_and(|n| row.same_cv_as(n)),
        ]
    }

    fn com_last(&self) -> HashKind {
        let blocks = ballot::blake3_ref::ncom_blocks(usize::from(self.lanes));
        HashKind::Com(u8::try_from(blocks.saturating_sub(1)).unwrap_or(u8::MAX))
    }

    pub(crate) fn preprocessed<F: Field>(&self) -> RowMajorMatrix<F> {
        let p = self.pre_layout();
        let mut m = RowMajorMatrix::new(F::zero_vec(TMSS_HEIGHT * p.width), p.width);
        let com_last = self.com_last();
        for (r, row) in m.values.chunks_exact_mut(p.width).enumerate() {
            row[p.ballot_row] = F::from_bool(r == 0);
            let Some(s) = self.rows.get(r) else {
                continue;
            };
            let [cv_key, cv_const, chain_next, same_cv_next] = self.cv_rules(r);
            row[p.hash_row] = F::ONE;
            if let Some(k) = kind_col(s.kind) {
                row[p.kind + k] = F::ONE;
            }
            row[p.com_last] = F::from_bool(s.kind == com_last);
            if let Some(i) = s.warden {
                row[p.wsel + usize::from(i) - 1] = F::ONE;
                row[p.index] = F::from_u8(i);
                let x = Fp::from(i);
                for k in 0..usize::from(self.theta) {
                    row[p.ipow + k] = F::from_u64(x.pow(k as u64).value());
                }
            }
            row[p.ctr_lo] = F::from_u32(s.counter as u32);
            row[p.ctr_hi] = F::from_u32((s.counter >> 32) as u32);
            row[p.len] = F::from_u32(s.block_len);
            row[p.flags] = F::from_u32(s.flags);
            row[p.cv_key] = F::from_bool(cv_key);
            row[p.cv_const] = F::from_bool(cv_const);
            let key = match s.kind {
                HashKind::Com(0) => Some(self.ctx_keys[0]),
                HashKind::Dig(0) => Some(self.ctx_keys[1]),
                _ => None,
            };
            for (cell, w) in row[p.cvc..p.cvc + 8]
                .iter_mut()
                .zip(key.unwrap_or_default())
            {
                *cell = F::from_u32(w);
            }
            row[p.chain_next] = F::from_bool(chain_next);
            row[p.same_cv_next] = F::from_bool(same_cv_next);
            let same_warden = self
                .rows
                .get(r + 1)
                .is_some_and(|n| s.warden.is_some() && n.warden == s.warden);
            row[p.same_warden_next] = F::from_bool(same_warden);
            row[p.dig_send] = F::from_bool(s.kind == HashKind::Dig(1));
        }
        m
    }

    pub(crate) fn eval<AB: InteractionBuilder>(&self, b: &mut AB) {
        let l = self.layout();
        let p = self.pre_layout();
        let main = b.main();
        let local: Vec<AB::Var> = main.current_slice().to_vec();
        let next: Vec<AB::Var> = main.next_slice().to_vec();
        let pre: Vec<AB::Var> = b.preprocessed().current_slice().to_vec();
        let pv: Vec<AB::PublicVar> = b.public_values().to_vec();
        if local.len() < l.width
            || next.len() < l.width
            || pre.len() < p.width
            || pv.len() < self.num_public_values()
        {
            // Unreachable: every builder sizes the windows from the AIR. Fail closed anyway.
            b.assert_zero(AB::Expr::ONE);
            return;
        }
        let (nu, lanes, theta) = (
            usize::from(self.nu),
            usize::from(self.lanes),
            usize::from(self.theta),
        );
        let k = |x: u64| AB::Expr::from_u64(x);
        // Σ_i bits[i]·2^i over at most 64 bits, each `2^i < p`.
        let bits = |cols: Range<usize>| -> AB::Expr {
            cols.enumerate()
                .map(|(i, c)| local[c].into() * k(1u64 << i))
                .sum()
        };
        let share = |lane: usize| bits(l.sb(lane, 0)..l.sb(lane, SHARE_BITS));
        let weight: AB::Expr = local[l.weight].into();

        if groups::on(TMSS_CARRY) {
            let mut t = b.when_transition();
            for c in (l.a..l.a + lanes * theta).chain([l.weight]) {
                t.assert_eq(next[c], local[c]);
            }
            let mut s = b.when(pre[p.same_warden_next]);
            for c in l.kb..l.cinv {
                s.assert_eq(next[c], local[c]);
            }
        }
        if groups::on(TMSS_BITS) {
            for &x in &local[l.kb..l.cinv] {
                b.assert_bool(x);
            }
        }
        if groups::on(TMSS_BALLOT) {
            let fields: Vec<AB::Expr> = [k(TAG_BALLOT.into()), weight.clone()]
                .into_iter()
                .chain((0..lanes).map(|lane| local[l.a(lane, 0)].into()))
                .collect();
            b.push_interaction(
                BALLOT_OUT_BUS,
                fields,
                -Count::bounded(pre[p.ballot_row].into(), 1),
            );
        }
        if self.weight_pv && groups::on(TMSS_WPV) {
            let w = pv[pv_weight(nu, lanes)];
            b.when(pre[p.ballot_row])
                .assert_eq(weight.clone(), w.into());
        }
        if groups::on(SHA_EVAL) {
            let mut g = b.when(pre[p.kind]);
            for lane in 0..lanes {
                let eval: AB::Expr = (0..theta)
                    .map(|j| local[l.a(lane, j)].into() * pre[p.ipow + j].into())
                    .sum();
                g.assert_eq(share(lane), eval);
            }
        }
        // Ungated (F11): degree 3 already, so it holds on every row, padding included.
        if groups::on(COM_CANON) {
            for lane in 0..lanes {
                let hi = bits(l.sb(lane, 32)..l.sb(lane, SHARE_BITS));
                let lo = bits(l.sb(lane, 0)..l.sb(lane, 32));
                let d = hi - k(HI_MAX);
                let z = AB::Expr::ONE - d.clone() * local[l.cinv + lane].into();
                b.assert_zero(d * z.clone());
                b.assert_zero(z * lo);
            }
        }
        if groups::on(B3_RECV) {
            let fields: Vec<AB::Expr> = (l.cv..l.out)
                .map(|c| local[c].into())
                .chain([p.ctr_lo, p.ctr_hi, p.len, p.flags].map(|c| pre[c].into()))
                .chain((l.out..l.out + 16).map(|c| local[c].into()))
                .collect();
            b.push_interaction(
                BLAKE3_BUS,
                fields,
                -Count::bounded(pre[p.hash_row].into(), 1),
            );
        }
        if groups::on(B3_CV) {
            let mut g = b.when(pre[p.cv_key]);
            for w in 0..8 {
                g.assert_eq(local[l.cv + w], bits(l.kb + 32 * w..l.kb + 32 * (w + 1)));
            }
            let mut g = b.when(pre[p.cv_const]);
            for w in 0..8 {
                g.assert_eq(local[l.cv + w], pre[p.cvc + w]);
            }
            let mut g = b.when(pre[p.chain_next]);
            for w in 0..8 {
                g.assert_eq(next[l.cv + w], local[l.out + w]);
            }
            let mut g = b.when(pre[p.same_cv_next]);
            for w in 0..8 {
                g.assert_eq(next[l.cv + w], local[l.cv + w]);
            }
        }
        if groups::on(B3_MSG) {
            let byte = |src: Src| -> AB::Expr {
                match src {
                    Src::Const(c) => k(c.into()),
                    Src::Pub(i) => pv[i].into(),
                    Src::Index => pre[p.index].into(),
                    Src::Key(q) => bits(l.kb + 8 * q..l.kb + 8 * q + 8),
                    Src::Share(lane, q) => bits(l.sb(lane, 8 * q)..l.sb(lane, 8 * q + 8)),
                }
            };
            for kind in self.kinds() {
                let Some(col) = kind_col(kind) else { continue };
                let mut g = b.when(pre[p.kind + col]);
                for w in 0..16 {
                    let want = match message_word(kind, w, lanes) {
                        Word::Weight => weight.clone(),
                        Word::Bytes(srcs) => (srcs.into_iter().enumerate())
                            .map(|(t, s)| byte(s) * k(1 << (8 * t)))
                            .sum(),
                    };
                    g.assert_eq(local[l.blk + w], want);
                }
            }
        }
        if groups::on(MASK_E) {
            for t in 0..lanes.div_ceil(4) {
                let mut g = b.when(pre[p.kind + 1 + t]);
                for q in 0..4 {
                    let lane = 4 * t + q;
                    if lane >= lanes {
                        break;
                    }
                    let public: AB::Expr = (0..nu)
                        .map(|i| pre[p.wsel + i].into() * pv[PV_E + i * lanes + lane].into())
                        .sum();
                    let mask: AB::Expr = (0..4)
                        .map(|r| local[l.out + 4 * q + r].into() * k(pow2(32 * r)))
                        .sum();
                    g.assert_eq(public, share(lane) + mask);
                }
            }
        }
        if groups::on(COM_H) {
            let h0 = pv_h(nu, lanes);
            let mut g = b.when(pre[p.com_last]);
            for w in 0..8 {
                let public: AB::Expr = (0..nu)
                    .map(|i| pre[p.wsel + i].into() * pv[h0 + 8 * i + w].into())
                    .sum();
                g.assert_eq(local[l.out + w], public);
            }
        }
        if self.digest_rows && groups::on(DIG_SEND) {
            for w in 0..8u32 {
                let fields = [k((TAG_DIGEST + w).into()), local[l.out + w as usize].into()];
                b.push_interaction(
                    DIGEST_BUS,
                    fields,
                    Count::bounded(pre[p.dig_send].into(), 1),
                );
            }
        }
    }

    /// Kinds present in this statement's schedule, in column order.
    fn kinds(&self) -> Vec<HashKind> {
        let mut ks: Vec<HashKind> = Vec::new();
        for r in &self.rows {
            if !ks.contains(&r.kind) {
                ks.push(r.kind);
            }
        }
        ks
    }
}

/// `2^k mod p` for `k < 128`.
fn pow2(k: usize) -> u64 {
    ((1u128 << k) % u128::from(P)) as u64
}

/// Where a message byte comes from (§Shared design message layouts).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Src {
    Const(u8),
    /// Public value index (eid, voter_id or nonce byte).
    Pub(usize),
    /// The warden index `i`, preprocessed.
    Index,
    /// Byte `q` of `K_i`.
    Key(usize),
    /// Byte `q` of `s_{i,l}` (LE).
    Share(usize, usize),
}

enum Word {
    Bytes([Src; 4]),
    /// DB1 word 0: the weight itself, which word 1 = 0 then bounds below `2^32`.
    Weight,
}

/// `MASK_LABEL (23) || eid || voter_id || nonce || i`, zero-padded.
fn mask_byte(p: usize) -> Src {
    match p {
        0..23 => Src::Const(MASK_LABEL.get(p).copied().unwrap_or(0)),
        23..55 => Src::Pub(PV_EID + p - 23),
        55..87 => Src::Pub(PV_VOTER_ID + p - 55),
        87..119 => Src::Pub(PV_NONCE + p - 87),
        119 => Src::Index,
        _ => Src::Const(0),
    }
}

/// `eid || voter_id || nonce || i || s_1..s_L (LE) || K_i`, zero-padded.
fn com_byte(p: usize, lanes: usize) -> Src {
    let s_end = 97 + 8 * lanes;
    match p {
        0..32 => Src::Pub(PV_EID + p),
        32..64 => Src::Pub(PV_VOTER_ID + p - 32),
        64..96 => Src::Pub(PV_NONCE + p - 64),
        96 => Src::Index,
        _ if p < s_end => Src::Share((p - 97) / 8, (p - 97) % 8),
        _ if p < s_end + 32 => Src::Key(p - s_end),
        _ => Src::Const(0),
    }
}

/// `eid || voter_id` of the digest message; its weight word is handled by [`message_word`].
fn dig_byte(p: usize) -> Src {
    match p {
        0..32 => Src::Pub(PV_EID + p),
        32..64 => Src::Pub(PV_VOTER_ID + p - 32),
        _ => Src::Const(0),
    }
}

/// Source of block word `w` of a compression of kind `kind`.
fn message_word(kind: HashKind, w: usize, lanes: usize) -> Word {
    let bytes = |base: usize, f: &dyn Fn(usize) -> Src| {
        Word::Bytes(core::array::from_fn(|t| f(base + 4 * w + t)))
    };
    match kind {
        HashKind::MaskB0 => bytes(0, &mask_byte),
        HashKind::MaskOut(_) => bytes(64, &mask_byte),
        HashKind::Com(b) => bytes(64 * usize::from(b), &|p| com_byte(p, lanes)),
        HashKind::Dig(0) => bytes(0, &dig_byte),
        HashKind::Dig(_) if w == 0 => Word::Weight,
        HashKind::Dig(_) => Word::Bytes([Src::Const(0); 4]),
    }
}

/// The secret inputs of T_tmss. `shares[i−1][l]` is the u64 whose LE bytes are hashed (the
/// canonical `s_{i,l}` in an honest witness).
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct TmssWitness {
    /// `[l][k]`, canonical; `coeffs[l][0]` is lane `l`.
    pub coeffs: Vec<Vec<u64>>,
    pub keys: Vec<[u8; 32]>,
    pub shares: Vec<Vec<u64>>,
    pub weight: u64,
}

impl TmssWitness {
    /// From the wardens package witness; shares are `s_{i,l} = f_l(i)` for `i = 1..=nu`.
    pub fn from_package(w: &PackageWitness, nu: u8, weight: u64) -> Self {
        Self {
            coeffs: (w.coeffs.iter())
                .map(|c| c.iter().map(|x| x.value()).collect())
                .collect(),
            keys: w.keys.iter().map(|k| *k.as_bytes()).collect(),
            shares: (1..=nu)
                .map(|i| {
                    (w.coeffs.iter())
                        .map(|c| eval_poly(c, Fp::from(i)).value())
                        .collect()
                })
                .collect(),
            weight,
        }
    }

    /// R-T8-1: `schedule` truncates silently, so dimensions are checked first.
    fn check(&self, air: &TmssAir) -> Result<(), TmssError> {
        let (nu, l, theta) = (
            usize::from(air.nu),
            usize::from(air.lanes),
            usize::from(air.theta),
        );
        let ok = self.keys.len() == nu
            && self.shares.len() == nu
            && self.shares.iter().all(|s| s.len() == l)
            && self.coeffs.len() == l
            && self.coeffs.iter().all(|c| c.len() == theta);
        ok.then_some(()).ok_or(TmssError::Shape)
    }
}

/// The compressions of the statement in T_tmss row order, after checking the witness shape.
pub fn tmss_schedule(
    air: &TmssAir,
    eid: &[u8; 32],
    voter_id: &[u8; 32],
    nonce: &[u8; 32],
    w: &TmssWitness,
) -> Result<Vec<Scheduled>, TmssError> {
    w.check(air)?;
    let sched = schedule(
        eid,
        voter_id,
        nonce,
        &w.keys,
        &w.shares,
        air.digest_rows.then_some(w.weight),
    );
    check_schedule(air, &sched)?;
    Ok(sched)
}

fn check_schedule(air: &TmssAir, sched: &[Scheduled]) -> Result<(), TmssError> {
    let same = sched.len() == air.rows.len()
        && sched
            .iter()
            .zip(&air.rows)
            .all(|(s, r)| RowShape::of(s) == *r);
    same.then_some(()).ok_or(TmssError::Schedule)
}

/// Full-width trace of `Table::Tmss` (zero ring columns). Refuses a witness or schedule of
/// another shape; does not check that the witness opens the package (the prover does).
pub fn tmss_trace(
    air: &TmssAir,
    sched: &[Scheduled],
    w: &TmssWitness,
) -> Result<RowMajorMatrix<Val>, TmssError> {
    w.check(air)?;
    check_schedule(air, sched)?;
    Ok(fill(air, sched, w))
}

/// Trace of the given values without checks. Row `r` takes the key and shares of the warden
/// the AIR schedules there, so a test can splice compressions of other inputs into a row.
pub(crate) fn fill(air: &TmssAir, sched: &[Scheduled], w: &TmssWitness) -> RowMajorMatrix<Val> {
    let l = air.layout();
    let width = l.width + RING_MAIN;
    let mut trace = RowMajorMatrix::new(Val::zero_vec(TMSS_HEIGHT * width), width);
    let lanes = usize::from(air.lanes);
    for (r, row) in trace.values.chunks_exact_mut(width).enumerate() {
        row[l.weight] = Val::from_u64(w.weight);
        for (lane, c) in w.coeffs.iter().enumerate().take(lanes) {
            for (j, &x) in c.iter().enumerate().take(l.theta) {
                row[l.a(lane, j)] = Val::from_u64(x);
            }
        }
        let warden = air.rows.get(r).and_then(|s| s.warden);
        let at = warden.map(|i| usize::from(i) - 1);
        if let Some(key) = at.and_then(|i| w.keys.get(i)) {
            for (q, byte) in key.iter().enumerate() {
                write_bits(&mut row[l.kb + 8 * q..l.kb + 8 * q + 8], u64::from(*byte));
            }
        }
        if let Some(shares) = at.and_then(|i| w.shares.get(i)) {
            for (lane, &s) in shares.iter().enumerate().take(lanes) {
                write_bits(&mut row[l.sb(lane, 0)..l.sb(lane, SHARE_BITS)], s);
            }
        }
        for lane in 0..lanes {
            let hi = (32..SHARE_BITS)
                .map(|k| row[l.sb(lane, k)] * Val::from_u64(1 << (k - 32)))
                .sum::<Val>();
            row[l.cinv + lane] = (hi - Val::from_u64(HI_MAX))
                .try_inverse()
                .unwrap_or(Val::ZERO);
        }
        if let Some(s) = sched.get(r) {
            let mut out = s.c.compress();
            for (cell, &x) in row[l.cv..l.out]
                .iter_mut()
                .zip(s.c.cv.iter().chain(&s.c.block))
            {
                *cell = Val::from_u32(x);
            }
            for (cell, &x) in row[l.out..l.out + 16].iter_mut().zip(&out) {
                *cell = Val::from_u32(x);
            }
            out.zeroize();
        }
    }
    trace
}

fn write_bits(cells: &mut [Val], x: u64) {
    for (i, cell) in cells.iter_mut().enumerate() {
        *cell = Val::from_bool((x >> i) & 1 == 1);
    }
}

/// Test-only `digest` receiver: preprocessed `sel` (row 0) and the 8 expected digest words,
/// i.e. the test plays T_sponge. Gated by `DIG-SEND` too, so the kill switch removes both ends.
#[cfg(test)]
#[derive(Clone, Debug)]
pub struct DigestSink {
    pub words: [u32; 8],
}

#[cfg(test)]
impl DigestSink {
    pub const PRE_WIDTH: usize = 9;

    pub fn preprocessed<F: Field>(&self) -> RowMajorMatrix<F> {
        let mut values = F::zero_vec(TMSS_HEIGHT * Self::PRE_WIDTH);
        values[0] = F::ONE;
        for (cell, &w) in values[1..Self::PRE_WIDTH].iter_mut().zip(&self.words) {
            *cell = F::from_u32(w);
        }
        RowMajorMatrix::new(values, Self::PRE_WIDTH)
    }

    pub fn eval<AB: InteractionBuilder>(&self, b: &mut AB) {
        let pre: Vec<AB::Var> = b.preprocessed().current_slice().to_vec();
        if groups::on(DIG_SEND) {
            for w in 0..8u32 {
                let fields = [
                    AB::Expr::from_u32(TAG_DIGEST + w),
                    pre[1 + w as usize].into(),
                ];
                b.push_interaction(DIGEST_BUS, fields, -Count::bounded(pre[0].into(), 1));
            }
        }
    }
}

/// Batch harness of the T_tmss and T_blake3 tests: Ballot + Tmss + Blake3 (+ DigestSink), with
/// a real package from the `ballot::testing` fixture.
#[cfg(test)]
pub(crate) mod testkit {
    use core::borrow::BorrowMut;
    use std::panic::{AssertUnwindSafe, catch_unwind};

    use ballot::blake3_ref::Compression;
    use ballot::mode::BallotMode;
    use ballot::params::Level;
    use ballot::public::public_values;
    use ballot::testing::fixture;
    use p3_air::utils::u32_to_bits_le;
    use p3_blake3_air::{Blake3Cols, NUM_BLAKE3_COLS};
    use p3_field::PrimeField64;
    use p3_matrix::Matrix;
    use rand::SeedableRng;
    use rand::rngs::StdRng;

    use super::*;
    use crate::blind::RingValues;
    use crate::config::{ProverConfig, PublicConfig};
    use crate::groups::with_disabled;
    use crate::stark::{StarkError, prove, setup, verify};
    use crate::tables::ballot::{BallotAir, ballot_trace};
    use crate::tables::blake3::{Blake3Table, blake3_trace, fill_blake3};
    use crate::tables::{Table, fill_ring};

    pub(crate) struct Case {
        pub ballot: BallotAir,
        pub ballot_trace: RowMajorMatrix<Val>,
        pub air: TmssAir,
        pub b3: Blake3Table,
        pub eid: [u8; 32],
        pub vid: [u8; 32],
        pub nonce: [u8; 32],
        pub wit: TmssWitness,
        pub sched: Vec<Scheduled>,
        pub tmss: RowMajorMatrix<Val>,
        pub blake3: RowMajorMatrix<Val>,
        pub pv: Vec<u64>,
        pub digest: Option<[u32; 8]>,
    }

    /// `(n, weighted, max_weight)` giving `lanes` lanes at census 4 (B = 6, 26, 36, 36).
    fn mode_for(lanes: u8) -> (BallotMode, u64) {
        let (n, weighted, max_weight) = match lanes {
            1 => (2, false, 100),
            2 => (4, true, 1 << 20),
            5 => (5, true, 1 << 30),
            8 => (8, true, 1 << 30),
            _ => panic!("no test mode for {lanes} lanes"),
        };
        let mode = BallotMode {
            num_fields: n,
            min_value: 0,
            max_value: 15,
            unique_values: false,
            cost_exponent: 1,
            max_value_sum: 15 * u64::from(n),
            min_value_sum: 0,
            cost_from_weight: false,
            weighted,
        };
        (mode, max_weight)
    }

    pub(crate) const WEIGHT: u64 = 5;

    pub(crate) fn honest_case(
        nu: u8,
        theta: u8,
        lanes: u8,
        digest_rows: bool,
        weight_pv: bool,
    ) -> Case {
        let (mode, max_weight) = mode_for(lanes);
        let level = if weight_pv { Level::L2 } else { Level::L0 };
        let f = fixture(nu, theta, mode, max_weight, 4, level, 1);
        assert_eq!(f.policy.packing().lanes, lanes);
        let votes = &[3, 0, 15, 7, 1, 2, 9, 4][..usize::from(mode.num_fields)];
        let seed = u64::from(nu) << 16 | u64::from(theta) << 8 | u64::from(lanes);
        let (_, pkg, witness) = f.ballot(0, votes, WEIGHT, &mut StdRng::seed_from_u64(seed));
        let wit = TmssWitness::from_package(&witness, nu, WEIGHT);
        let air = TmssAir::new(nu, theta, lanes, digest_rows, weight_pv).unwrap();
        let sched = tmss_schedule(&air, &pkg.election_id, &pkg.voter_id, &pkg.nonce, &wit).unwrap();
        let b3 = Blake3Table::new(air.hash_rows()).unwrap();
        let ballot = BallotAir::new(&f.policy).unwrap();
        let mut c = Case {
            ballot_trace: ballot_trace(&ballot, votes, WEIGHT).unwrap(),
            ballot,
            tmss: tmss_trace(&air, &sched, &wit).unwrap(),
            blake3: blake3_trace(&b3, &sched).unwrap(),
            air,
            b3,
            eid: pkg.election_id,
            vid: pkg.voter_id,
            nonce: pkg.nonce,
            wit,
            sched,
            pv: public_values(&f.policy, &pkg, weight_pv.then_some(WEIGHT)).unwrap(),
            digest: digest_rows.then(|| {
                let d = csp::credential::credential_digest(&pkg.election_id, &pkg.voter_id, WEIGHT);
                core::array::from_fn(|w| {
                    u32::from_le_bytes(d[4 * w..4 * w + 4].try_into().unwrap())
                })
            }),
        };
        // The package's e and h are what the trace's constraints recompute.
        let public = c.pv.clone();
        c.recompute_pv();
        assert_eq!(c.pv, public);
        c
    }

    impl Case {
        pub fn lanes(&self) -> usize {
            usize::from(self.air.lanes)
        }

        pub fn row_of(&self, warden: u8, kind: HashKind) -> usize {
            (self.air.rows.iter())
                .position(|r| r.warden == Some(warden) && r.kind == kind)
                .expect("row in schedule")
        }

        pub fn rows_of(&self, warden: Option<u8>) -> Vec<usize> {
            (0..self.air.rows.len())
                .filter(|&r| self.air.rows[r].warden == warden)
                .collect()
        }

        /// The schedule of other inputs (same shape), for splicing rows into `sched`.
        pub fn schedule_of(
            &self,
            nonce: &[u8; 32],
            keys: &[[u8; 32]],
            shares: &[Vec<u64>],
            weight: u64,
        ) -> Vec<Scheduled> {
            schedule(
                &self.eid,
                &self.vid,
                nonce,
                keys,
                shares,
                self.air.digest_rows.then_some(weight),
            )
        }

        /// Shares `f_l(i)` of the witness coefficients.
        pub fn shares_of(&self, coeffs: &[Vec<u64>]) -> Vec<Vec<u64>> {
            (1..=self.air.nu)
                .map(|i| {
                    (coeffs.iter())
                        .map(|c| {
                            let c: Vec<Fp> = c.iter().map(|&x| Fp::from_u64_reduced(x)).collect();
                            eval_poly(&c, Fp::from(i)).value()
                        })
                        .collect()
                })
                .collect()
        }

        pub fn row_of_digest(&self, block: u8) -> usize {
            (self.air.rows.iter())
                .position(|r| r.kind == HashKind::Dig(block))
                .expect("digest row")
        }

        /// The attacker's statement for the current `nonce` and `wit`: schedule, traces, e, h.
        pub fn reprove_inputs(&mut self) {
            self.sched = self.schedule_of(&self.nonce, &self.wit.keys, &self.wit.shares, WEIGHT);
            self.rebuild();
            self.recompute_pv();
        }

        /// Recomputes both traces from `sched` and `wit` (no shape checks).
        pub fn rebuild(&mut self) {
            self.tmss = fill(&self.air, &self.sched, &self.wit);
            self.blake3 = fill_blake3(self.sched.iter().map(|s| &s.c));
        }

        pub fn tmss_row(&mut self, r: usize) -> &mut [Val] {
            let w = self.tmss.width;
            &mut self.tmss.values[r * w..(r + 1) * w]
        }

        pub fn get(&self, r: usize, c: usize) -> u64 {
            self.tmss.values[r * self.tmss.width + c].as_canonical_u64()
        }

        /// Writes `c` into row `r` of T_blake3 and its cv, block and output into T_tmss.
        pub fn set_compression(&mut self, r: usize, c: &Compression) {
            let w = self.blake3.width;
            crate::blake3_trace::fill_row(&mut self.blake3.values[r * w..(r + 1) * w], c);
            let l = self.air.layout();
            let out = c.compress();
            let row = self.tmss_row(r);
            for (cell, &x) in row[l.cv..l.out].iter_mut().zip(c.cv.iter().chain(&c.block)) {
                *cell = Val::from_u32(x);
            }
            for (cell, &x) in row[l.out..l.out + 16].iter_mut().zip(&out) {
                *cell = Val::from_u32(x);
            }
        }

        /// Replaces output word `w` of row `r` in both tables, leaving the rest of the row.
        pub fn patch_out(&mut self, r: usize, w: usize, f: impl Fn(u32) -> u32) {
            let out = self.air.layout().out + w;
            let x = f(self.get(r, out) as u32);
            self.tmss_row(r)[out] = Val::from_u32(x);
            let width = self.blake3.width;
            let row: &mut Blake3Cols<Val> =
                self.blake3.values[r * width..r * width + NUM_BLAKE3_COLS].borrow_mut();
            row.outputs[w / 4][w % 4] = u32_to_bits_le(x);
        }

        /// e and h as the trace's constraints compute them (the attacker's package).
        pub fn recompute_pv(&mut self) {
            let l = self.air.layout();
            let (nu, lanes) = (usize::from(self.air.nu), self.lanes());
            let h0 = pv_h(nu, lanes);
            let com_last = self.air.com_last();
            for (r, s) in self.air.rows.clone().iter().enumerate() {
                let Some(i) = s.warden.map(|i| usize::from(i) - 1) else {
                    continue;
                };
                if let HashKind::MaskOut(t) = s.kind {
                    for q in 0..4 {
                        let lane = 4 * usize::from(t) + q;
                        if lane >= lanes {
                            break;
                        }
                        let share: Val = (0..SHARE_BITS)
                            .map(|k| Val::from_u64(self.get(r, l.sb(lane, k)) * pow2(k)))
                            .sum();
                        let mask: Val = (0..4)
                            .map(|j| {
                                Val::from_u64(self.get(r, l.out + 4 * q + j))
                                    * Val::from_u64(pow2(32 * j))
                            })
                            .sum();
                        self.pv[PV_E + i * lanes + lane] = (share + mask).as_canonical_u64();
                    }
                }
                if s.kind == com_last {
                    for w in 0..8 {
                        self.pv[h0 + 8 * i + w] = self.get(r, l.out + w);
                    }
                }
            }
        }

        pub fn batch(&self) -> (Vec<Table>, Vec<RowMajorMatrix<Val>>, Vec<Vec<Val>>) {
            let mut airs = vec![
                Table::Ballot(self.ballot.clone()),
                Table::Tmss(self.air.clone()),
                Table::Blake3(self.b3.clone()),
            ];
            let mut traces = vec![
                self.ballot_trace.clone(),
                self.tmss.clone(),
                self.blake3.clone(),
            ];
            if let Some(words) = self.digest {
                airs.push(Table::DigestSink(DigestSink { words }));
                traces.push(RowMajorMatrix::new(
                    Val::zero_vec(TMSS_HEIGHT * RING_MAIN),
                    RING_MAIN,
                ));
            }
            let mut pvs = vec![vec![]; airs.len()];
            pvs[1] = self.pv.iter().map(|&x| Val::from_u64(x)).collect();
            (airs, traces, pvs)
        }
    }

    pub(crate) struct Proved {
        pub proof: p3_batch_stark::BatchProof<crate::config::Config>,
        pub airs: Vec<Table>,
        pub heights: Vec<usize>,
        pub pvs: Vec<Vec<Val>>,
    }

    pub(crate) fn prove_case(c: &Case) -> Result<Proved, StarkError> {
        let (airs, mut traces, pvs) = c.batch();
        fill_ring(&airs, &mut traces, &RingValues::from_os(airs.len())?);
        let heights: Vec<usize> = traces.iter().map(Matrix::height).collect();
        let pd = setup(&PublicConfig::new(), &airs, &heights)?;
        let proof = prove(&ProverConfig::from_os()?, &pd, &airs, &traces, &pvs)?;
        for t in &mut traces {
            t.values.fill(Val::ZERO);
        }
        Ok(Proved {
            proof,
            airs,
            heights,
            pvs,
        })
    }

    /// Verifies with a setup rebuilt from public data, as a verifier does.
    pub(crate) fn verify_proved(p: &Proved, pvs: &[Vec<Val>]) -> Result<(), StarkError> {
        let vd = setup(&PublicConfig::new(), &p.airs, &p.heights)?;
        verify(
            &PublicConfig::new(),
            &vd.common,
            &p.airs,
            &p.heights,
            &p.proof,
            pvs,
        )
    }

    pub(crate) fn run(c: &Case) -> Result<(), StarkError> {
        let p = prove_case(c)?;
        verify_proved(&p, &p.pvs)
    }

    /// Release: the verifier rejects with `want` in its error. Debug: the prover's constraint
    /// check may panic first.
    pub(crate) fn assert_rejected(c: &Case, want: &str) {
        match catch_unwind(AssertUnwindSafe(|| run(c))) {
            Err(_) if cfg!(debug_assertions) => {}
            Err(_) => panic!("prover panicked in a release build"),
            Ok(Err(StarkError::Verify(e))) => assert!(e.contains(want), "rejected for {e}"),
            Ok(other) => panic!("cheat not rejected: {other:?}"),
        }
    }

    /// The cheat breaks a constraint, and verifies once `groups` are off: they are what
    /// rejects it.
    pub(crate) fn assert_caught_by_all(groups: &[&'static str], c: &Case) {
        assert_rejected(c, "OodEvaluationMismatch");
        with_disabled(groups, || run(c)).unwrap();
    }

    pub(crate) fn assert_caught_by(group: &'static str, c: &Case) {
        assert_caught_by_all(&[group], c);
    }

    /// The cheat unbalances a bus, and verifies once `groups` (both ends) are off.
    pub(crate) fn assert_bus_caught(groups: &[&'static str], c: &Case) {
        assert_rejected(c, "Lookup");
        with_disabled(groups, || run(c)).unwrap();
    }
}

#[cfg(test)]
mod tests {
    use ballot::blake3_ref::{CHUNK_END, Compression, ROOT, ncom_blocks};
    use p3_air::symbolic::AirLayout;
    use p3_field::PrimeField64;
    use p3_lookup::InteractionSymbolicBuilder;

    use super::testkit::*;
    use super::*;
    use crate::config::Challenge;
    use crate::groups::with_disabled;
    use crate::tables::Table;
    use crate::tables::ballot::BUS_BALLOT;
    use crate::tables::blake3::B3_SEND;

    fn le_words(bytes: &[u8; 32]) -> [u32; 8] {
        core::array::from_fn(|w| u32::from_le_bytes(bytes[4 * w..4 * w + 4].try_into().unwrap()))
    }

    // --- honest statements ---

    #[test]
    fn honest_nu3_theta2_l1() {
        run(&honest_case(3, 2, 1, false, false)).unwrap();
    }

    #[test]
    fn honest_nu5_theta3_l2() {
        run(&honest_case(5, 3, 2, false, false)).unwrap();
    }

    #[test]
    fn honest_nu3_theta3_l5_digest() {
        run(&honest_case(3, 3, 5, true, false)).unwrap();
    }

    #[test]
    fn honest_nu5_theta2_l8_digest() {
        run(&honest_case(5, 2, 8, true, false)).unwrap();
    }

    #[test]
    fn honest_nu5_theta3_l2_weight_pv() {
        run(&honest_case(5, 3, 2, false, true)).unwrap();
    }

    #[test]
    fn honest_nu3_theta2_l8_weight_pv() {
        run(&honest_case(3, 2, 8, false, true)).unwrap();
    }

    // --- shape and schedule ---

    #[test]
    fn constraint_degree_at_most_3() {
        for (nu, theta, lanes) in [(16, 16, 8), (1, 1, 1), (5, 3, 5)] {
            let t = Table::Tmss(TmssAir::new(nu, theta, lanes, true, true).unwrap());
            let sym = InteractionSymbolicBuilder::<Val, Challenge>::from_air(
                &t,
                AirLayout::from_air::<Val>(&t),
            );
            let max = (sym.base_constraints().iter())
                .map(|c| c.degree_multiple())
                .max();
            assert_eq!(max, Some(3), "nu {nu} theta {theta} lanes {lanes}");
        }
    }

    #[test]
    fn air_refuses_unsupported_shapes() {
        for (nu, theta, lanes) in [
            (0, 1, 1),
            (17, 1, 1),
            (3, 0, 1),
            (3, 4, 1),
            (3, 2, 0),
            (3, 2, 9),
        ] {
            assert_eq!(
                TmssAir::new(nu, theta, lanes, true, false).err(),
                Some(TmssError::Policy),
                "{nu} {theta} {lanes}"
            );
        }
        let a = TmssAir::new(16, 16, 8, true, true).unwrap();
        assert_eq!(a.hash_rows(), 16 * 7 + 2);
    }

    /// F11 values per row, read back from the preprocessed trace.
    #[test]
    fn preprocessed_schedule_fixes_flags_counters_and_lengths() {
        for (lanes, digest) in [(8u8, true), (3, false)] {
            let a = TmssAir::new(2, 2, lanes, digest, false).unwrap();
            let p = a.pre_layout();
            let m = a.preprocessed::<Val>();
            let cell = |r: usize, c: usize| m.values[r * p.width + c].as_canonical_u64();
            let l = usize::from(lanes);
            let ncb = ncom_blocks(l);
            let last_len = (129 + 8 * l - 64 * (ncb - 1)) as u64;
            let mut want: Vec<(u64, u64, u64)> = Vec::new();
            for _ in 0..2 {
                want.push((0, 64, 17));
                for t in 0..l.div_ceil(4) as u64 {
                    want.push((t, 56, 26));
                }
                for b in 0..ncb {
                    let flags = 64 | if b == 0 { 1 } else { 0 } | if b + 1 == ncb { 10 } else { 0 };
                    let len = if b + 1 == ncb { last_len } else { 64 };
                    want.push((0, len, flags));
                }
            }
            if digest {
                want.extend([(0, 64, 65), (0, 8, 74)]);
            }
            for r in 0..TMSS_HEIGHT {
                let got = (cell(r, p.ctr_lo), cell(r, p.len), cell(r, p.flags));
                assert_eq!(got, want.get(r).copied().unwrap_or((0, 0, 0)), "row {r}");
                assert_eq!(cell(r, p.hash_row), u64::from(r < want.len()));
                assert_eq!(cell(r, p.ctr_hi), 0);
                let kinds: u64 = (0..KINDS).map(|k| cell(r, p.kind + k)).sum();
                assert_eq!(kinds, u64::from(r < want.len()), "row {r}");
            }
            assert_eq!(
                (0..TMSS_HEIGHT).map(|r| cell(r, p.ballot_row)).sum::<u64>(),
                1
            );
            let dig: u64 = (0..TMSS_HEIGHT).map(|r| cell(r, p.dig_send)).sum();
            assert_eq!(dig, u64::from(digest));
        }
    }

    #[test]
    fn schedule_and_trace_refuse_other_shapes() {
        let c = honest_case(3, 2, 2, false, false);
        let ok = |w: &TmssWitness| tmss_schedule(&c.air, &c.eid, &c.vid, &c.nonce, w);
        let edits: [fn(&mut TmssWitness); 5] = [
            |w| w.keys.truncate(2),
            |w| w.shares.truncate(2),
            |w| w.shares[1].truncate(1),
            |w| w.coeffs[0].truncate(1),
            |w| w.coeffs.push(vec![0, 0]),
        ];
        for edit in edits {
            let mut w = TmssWitness {
                coeffs: c.wit.coeffs.clone(),
                keys: c.wit.keys.clone(),
                shares: c.wit.shares.clone(),
                weight: WEIGHT,
            };
            edit(&mut w);
            assert_eq!(ok(&w).err(), Some(TmssError::Shape));
            assert_eq!(
                tmss_trace(&c.air, &c.sched, &w).err(),
                Some(TmssError::Shape)
            );
        }
        let other = TmssAir::new(3, 2, 2, true, false).unwrap();
        assert_eq!(
            tmss_trace(&other, &c.sched, &c.wit).err(),
            Some(TmssError::Schedule)
        );
        let mut sched = c.sched.clone();
        sched[0].c.flags ^= ROOT;
        assert_eq!(
            tmss_trace(&c.air, &sched, &c.wit).err(),
            Some(TmssError::Schedule)
        );
    }

    #[test]
    fn every_public_value_is_bound() {
        let c = honest_case(3, 2, 1, false, false);
        let p = prove_case(&c).unwrap();
        verify_proved(&p, &p.pvs).unwrap();
        for i in 0..p.pvs[1].len() {
            let mut pvs = p.pvs.clone();
            pvs[1][i] += Val::ONE;
            assert!(verify_proved(&p, &pvs).is_err(), "public value {i}");
        }
    }

    // --- R-SHA ---

    /// The paper's attack: shares shifted by `δ_i = g(i)` with `deg g = θ − 1`, while the
    /// coefficients stay; `g(0) = 1` would move the vote. e and h are recomputed honestly.
    fn delta_attack(g0: u64) -> Case {
        let mut c = honest_case(5, 3, 2, false, false);
        let g: Vec<u64> = [g0, 7, 11].to_vec();
        let delta = c.shares_of(&[g]);
        for (s, d) in c.wit.shares.iter_mut().zip(&delta) {
            s[0] = (Fp::from_canonical(s[0]).unwrap() + Fp::from_canonical(d[0]).unwrap()).value();
        }
        c.reprove_inputs();
        c
    }

    #[test]
    fn neg_sha_eval_delta_attack() {
        for g0 in [0u64, 1] {
            assert_rejected(&delta_attack(g0), "OodEvaluationMismatch");
        }
    }

    /// Audit F14: with `SHA-EVAL` off the delta attack verifies, so `SHA-EVAL` is what stops it.
    #[test]
    fn kill_sha_eval_delta_attack_verifies() {
        for g0 in [0u64, 1] {
            with_disabled(&[SHA_EVAL], || run(&delta_attack(g0))).unwrap();
        }
    }

    #[test]
    fn neg_sha_eval_degree_theta() {
        let mut c = honest_case(3, 2, 2, false, false);
        // f_1 + 9·x^2: degree θ, one more than the trace's coefficients allow.
        for (i, s) in (1u8..).zip(c.wit.shares.iter_mut()) {
            let x = Fp::from(i);
            s[1] = (Fp::from_canonical(s[1]).unwrap() + Fp::from(9u8) * x * x).value();
        }
        c.reprove_inputs();
        assert_caught_by(SHA_EVAL, &c);
    }

    #[test]
    fn neg_sha_eval_share_plus_one() {
        let mut c = honest_case(3, 2, 1, false, false);
        c.wit.shares[2][0] =
            (Fp::from_canonical(c.wit.shares[2][0]).unwrap() + Fp::from(1u8)).value();
        c.reprove_inputs();
        assert_caught_by(SHA_EVAL, &c);
    }

    /// A consistent sharing of `lane_0 + 1`.
    fn ballot_lane_differs() -> Case {
        let mut c = honest_case(3, 2, 2, false, false);
        c.wit.coeffs[0][0] =
            (Fp::from_canonical(c.wit.coeffs[0][0]).unwrap() + Fp::from(1u8)).value();
        c.wit.shares = c.shares_of(&c.wit.coeffs.clone());
        c.reprove_inputs();
        c
    }

    #[test]
    fn neg_tmss_ballot_lane_differs() {
        assert_rejected(&ballot_lane_differs(), "Lookup");
    }

    #[test]
    fn kill_tmss_ballot_lane_differs_verifies() {
        with_disabled(&[TMSS_BALLOT, BUS_BALLOT], || run(&ballot_lane_differs())).unwrap();
    }

    /// Warden 2 gets a share of another polynomial with the same constant term.
    fn coefficients_per_warden() -> Case {
        let mut c = honest_case(3, 2, 1, false, false);
        let mut coeffs = c.wit.coeffs.clone();
        coeffs[0][1] = (Fp::from_canonical(coeffs[0][1]).unwrap() + Fp::from(1u8)).value();
        c.wit.shares[1] = c.shares_of(&coeffs)[1].clone();
        c.sched = c.schedule_of(&c.nonce, &c.wit.keys, &c.wit.shares, WEIGHT);
        c.rebuild();
        let col = c.air.layout().a(0, 1);
        for r in c.rows_of(Some(2)) {
            c.tmss_row(r)[col] = Val::from_u64(coeffs[0][1]);
        }
        c.recompute_pv();
        c
    }

    #[test]
    fn neg_tmss_carry_coefficients_per_warden() {
        assert_rejected(&coefficients_per_warden(), "OodEvaluationMismatch");
    }

    #[test]
    fn kill_tmss_carry_coefficients_per_warden_verifies() {
        with_disabled(&[TMSS_CARRY], || run(&coefficients_per_warden())).unwrap();
    }

    #[test]
    fn neg_tmss_carry_key_changes_mid_warden() {
        let mut c = honest_case(3, 2, 2, false, false);
        let mut keys = c.wit.keys.clone();
        keys[0][5] ^= 0x40;
        let other = c.schedule_of(&c.nonce, &keys, &c.wit.shares, WEIGHT);
        let com: Vec<usize> = (0..ncom_blocks(2) as u8)
            .map(|b| c.row_of(1, HashKind::Com(b)))
            .collect();
        for &r in &com {
            c.sched[r] = other[r].clone();
        }
        c.rebuild();
        let kb = c.air.layout().kb;
        for &r in &com {
            write_bits(&mut c.tmss_row(r)[kb + 40..kb + 48], u64::from(keys[0][5]));
        }
        c.recompute_pv();
        assert_caught_by(TMSS_CARRY, &c);
    }

    #[test]
    fn neg_tmss_carry_weight_on_digest_row() {
        let mut c = honest_case(3, 2, 1, true, false);
        let other = c.schedule_of(&c.nonce, &c.wit.keys, &c.wit.shares, WEIGHT + 1);
        let r = c.row_of_digest(1);
        c.sched[r] = other[r].clone();
        c.rebuild();
        let col = c.air.layout().weight;
        c.tmss_row(r)[col] = Val::from_u64(WEIGHT + 1);
        c.digest = Some(le_words(&csp::credential::credential_digest(
            &c.eid,
            &c.vid,
            WEIGHT + 1,
        )));
        assert_caught_by(TMSS_CARRY, &c);
    }

    fn key_bit_two() -> Case {
        let mut c = honest_case(3, 2, 1, false, false);
        let kb = c.air.layout().kb;
        let r0 = c.row_of(1, HashKind::MaskB0);
        // bit u = 0, bit u+1 = 1 becomes "bit u = 2": same byte, same word.
        let u = (0..255)
            .find(|&u| c.get(r0, kb + u) == 0 && c.get(r0, kb + u + 1) == 1 && (u + 1) % 8 != 0)
            .expect("bit pattern in a random key");
        for r in c.rows_of(Some(1)) {
            c.tmss_row(r)[kb + u] = Val::TWO;
            c.tmss_row(r)[kb + u + 1] = Val::ZERO;
        }
        c
    }

    #[test]
    fn neg_tmss_bits_key_bit_two() {
        assert_rejected(&key_bit_two(), "OodEvaluationMismatch");
    }

    #[test]
    fn kill_tmss_bits_key_bit_two_verifies() {
        with_disabled(&[TMSS_BITS], || run(&key_bit_two())).unwrap();
    }

    #[test]
    fn neg_tmss_wpv_weight_differs() {
        let mut c = honest_case(3, 2, 1, false, true);
        let last = c.pv.len() - 1;
        assert_eq!(c.pv[last], WEIGHT);
        c.pv[last] = WEIGHT + 1;
        assert_caught_by(TMSS_WPV, &c);
    }

    // --- R-COM canonicity ---

    /// `s + p` has the same field value as `s` but other bytes: hashed into h, accepted by
    /// SHA-EVAL and MASK-E, refused only by COM-CANON.
    #[test]
    fn neg_com_canon_share_plus_p() {
        let mut c = honest_case(3, 2, 1, false, false);
        // f(1) = a_0 + a_1 = 5.
        let a0 = Fp::from_canonical(c.wit.coeffs[0][0]).unwrap();
        c.wit.coeffs[0][1] = (Fp::from(5u8) - a0).value();
        c.wit.shares = c.shares_of(&c.wit.coeffs.clone());
        assert_eq!(c.wit.shares[0][0], 5);
        c.reprove_inputs();
        run(&c).unwrap();
        c.wit.shares[0][0] = 5 + P;
        c.reprove_inputs();
        assert_caught_by(COM_CANON, &c);
    }

    // --- BLAKE3 inputs: cv, message, schedule ---

    fn key_of_other(c: &Case, warden: usize) -> Vec<[u8; 32]> {
        let mut keys = c.wit.keys.clone();
        keys[warden][0] ^= 1;
        keys
    }

    #[test]
    fn neg_b3_cv_wrong_key_mask_only() {
        let mut c = honest_case(3, 2, 5, false, false);
        let other = c.schedule_of(&c.nonce, &key_of_other(&c, 0), &c.wit.shares, WEIGHT);
        let mut rows = vec![c.row_of(1, HashKind::MaskB0)];
        rows.extend((0..2).map(|t| c.row_of(1, HashKind::MaskOut(t))));
        for r in rows {
            c.sched[r] = other[r].clone();
        }
        c.rebuild();
        c.recompute_pv();
        assert_caught_by(B3_CV, &c);
    }

    #[test]
    fn neg_b3_cv_other_context() {
        let mut c = honest_case(3, 2, 1, false, false);
        let mut cv = context_key("vocdoni-wardens v1 other");
        for b in 0..ncom_blocks(1) as u8 {
            let r = c.row_of(2, HashKind::Com(b));
            c.sched[r].c.cv = cv;
            let out = c.sched[r].c.compress();
            cv = core::array::from_fn(|i| out[i]);
        }
        c.rebuild();
        c.recompute_pv();
        assert_caught_by(B3_CV, &c);
    }

    #[test]
    fn neg_b3_cv_broken_chain() {
        let mut c = honest_case(3, 2, 5, false, false);
        let key = le_words(&c.wit.keys[0]);
        for t in 0..2 {
            let r = c.row_of(1, HashKind::MaskOut(t));
            c.sched[r].c.cv = key;
        }
        c.rebuild();
        c.recompute_pv();
        assert_caught_by(B3_CV, &c);
    }

    #[test]
    fn neg_b3_msg_wrong_key_commitment_only() {
        let mut c = honest_case(3, 2, 2, false, false);
        let other = c.schedule_of(&c.nonce, &key_of_other(&c, 1), &c.wit.shares, WEIGHT);
        for b in 0..ncom_blocks(2) as u8 {
            let r = c.row_of(2, HashKind::Com(b));
            c.sched[r] = other[r].clone();
        }
        c.rebuild();
        c.recompute_pv();
        assert_caught_by(B3_MSG, &c);
    }

    /// Warden 2's mask and commitment hashed with index 3.
    #[test]
    fn neg_b3_msg_wrong_index_byte() {
        let mut c = honest_case(3, 2, 2, false, false);
        let keys = vec![c.wit.keys[1]; 3];
        let shares = vec![c.wit.shares[1].clone(); 3];
        let other = c.schedule_of(&c.nonce, &keys, &shares, WEIGHT);
        let (two, three) = (c.rows_of(Some(2)), c.rows_of(Some(3)));
        for (r2, r3) in two.into_iter().zip(three) {
            c.sched[r2] = other[r3].clone();
        }
        c.rebuild();
        c.recompute_pv();
        assert_caught_by(B3_MSG, &c);
    }

    #[test]
    fn neg_b3_msg_wrong_nonce_byte() {
        let mut c = honest_case(3, 2, 1, false, false);
        let mut nonce = c.nonce;
        nonce[0] ^= 0x80;
        c.sched = c.schedule_of(&nonce, &c.wit.keys, &c.wit.shares, WEIGHT);
        c.rebuild();
        c.recompute_pv();
        assert_caught_by(B3_MSG, &c);
    }

    /// The digest is over another weight than the one T_ballot range-checks.
    #[test]
    fn neg_b3_msg_digest_weight_differs() {
        let mut c = honest_case(3, 2, 1, true, false);
        let other = c.schedule_of(&c.nonce, &c.wit.keys, &c.wit.shares, WEIGHT + 1);
        let r = c.row_of_digest(1);
        c.sched[r] = other[r].clone();
        c.rebuild();
        c.digest = Some(le_words(&csp::credential::credential_digest(
            &c.eid,
            &c.vid,
            WEIGHT + 1,
        )));
        assert_caught_by(B3_MSG, &c);
    }

    /// Row `r` of T_blake3 computes `edit(c)` and T_tmss uses its output with e/h recomputed;
    /// only the scheduled counter/len/flags on the bus differ.
    fn flipped(edit: fn(&mut Compression)) {
        let mut c = honest_case(3, 2, 1, false, false);
        let r = c.row_of(1, c.air.com_last());
        let mut comp = c.sched[r].c.clone();
        edit(&mut comp);
        c.set_compression(r, &comp);
        c.recompute_pv();
        assert_bus_caught(&[B3_RECV, B3_SEND], &c);
    }

    #[test]
    fn neg_b3_recv_flipped_flag() {
        flipped(|c| c.flags &= !(ROOT | CHUNK_END));
    }

    #[test]
    fn neg_b3_recv_flipped_counter() {
        flipped(|c| c.counter ^= 1);
    }

    #[test]
    fn neg_b3_recv_flipped_len() {
        flipped(|c| c.block_len ^= 1);
    }

    /// T_blake3 proves a different valid compression than the one T_tmss receives.
    #[test]
    fn neg_b3_send_row_of_another_compression() {
        let mut c = honest_case(3, 2, 1, false, false);
        let r = c.row_of(3, HashKind::MaskB0);
        let mut comp = c.sched[r].c.clone();
        comp.block[3] ^= 1;
        let w = c.blake3.width;
        crate::blake3_trace::fill_row(&mut c.blake3.values[r * w..(r + 1) * w], &comp);
        assert_bus_caught(&[B3_RECV, B3_SEND], &c);
    }

    // --- public e, h and digest ---

    #[test]
    fn neg_mask_e_public_e_plus_one() {
        let mut c = honest_case(5, 3, 2, false, false);
        let at = PV_E + 2 * 4 + 1;
        c.pv[at] = (Fp::from_canonical(c.pv[at]).unwrap() + Fp::from(1u8)).value();
        assert_caught_by(MASK_E, &c);
    }

    #[test]
    fn neg_com_h_public_h_plus_one() {
        let mut c = honest_case(5, 3, 2, false, false);
        let at = pv_h(5, 2) + 8 * 3 + 6;
        c.pv[at] = (c.pv[at] + 1) % (1 << 32);
        assert_caught_by(COM_H, &c);
    }

    /// Warden 2's mask and commitment use `K_1` against the honest package: e_2 and h_2 differ.
    #[test]
    fn neg_mask_e_key_of_another_warden() {
        let mut c = honest_case(3, 2, 2, false, false);
        c.wit.keys[1] = c.wit.keys[0];
        c.sched = c.schedule_of(&c.nonce, &c.wit.keys, &c.wit.shares, WEIGHT);
        c.rebuild();
        assert_caught_by_all(&[MASK_E, COM_H], &c);
    }

    #[test]
    fn neg_dig_send_digest_word_changed() {
        let mut c = honest_case(3, 2, 1, true, false);
        if let Some(d) = c.digest.as_mut() {
            d[3] ^= 1;
        }
        assert_bus_caught(&[DIG_SEND], &c);
    }
}
