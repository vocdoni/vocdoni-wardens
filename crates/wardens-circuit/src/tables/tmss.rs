//! T_tmss (STATEMENT.md §R-SHA, §R-MASK, §R-COM, §R-CRED, §R-HANDLE): row `i − 1` holds warden
//! `i`'s stream permutation, received from T_keccak under a verifier-fixed tag; its output gives
//! `h_i` and the masks. Row ν derives voter_id from `sk_v` and sends it with the weight to
//! T_sponge (`cred`); row ν + 1 hashes it into the public handle. Row 0 takes the lanes and weight
//! from T_ballot.

use ballot::handle::{SHAKE_KIND_HANDLE, SHAKE_KIND_VOTER_ID, handle_perm, voter_id_perm};
use ballot::keccak_ref::RATE_SHAKE256;
use ballot::public::{PV_CTX, PV_E, PV_HANDLE, num_public_values, pv_h};
use ballot::shake_ref::{MAX_SHAKE_LANES, RATE_LANES, ShakePerm, commitment, shake_schedule};
use ballot::witness::VoterWitness;
use p3_air::{AirBuilder, WindowAccess};
use p3_field::{Field, PrimeCharacteristicRing};
use p3_lookup::{Count, InteractionBuilder};
use p3_matrix::dense::RowMajorMatrix;
use wardens_crypto::{Fp, P, SHAKE_KIND_STREAM, shake_header};
use wardens_protocol::package::Package;
use wardens_protocol::params::MAX_NU;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::blind::RING_MAIN;
use crate::bus::{BALLOT_OUT_BUS, CRED_BUS, KECCAK_BUS, TAG_BALLOT, TAG_CRED, TAG_KECCAK};
use crate::config::{MIN_TABLE_HEIGHT, Val};
use crate::groups;
use crate::tables::sponge::SPONGE_PERMS;

pub const TMSS_CARRY: &str = "TMSS-CARRY";
pub const TMSS_BALLOT: &str = "TMSS-BALLOT";
pub const KEC_RECV: &str = "KEC-RECV";
pub const TMSS_BLK: &str = "TMSS-BLK";
pub const MASK_E: &str = "MASK-E";
pub const COM_H: &str = "COM-H";
pub const TMSS_CRED: &str = "TMSS-CRED";
pub const VID_BLK: &str = "VID-BLK";
pub const HDL_BLK: &str = "HDL-BLK";
pub const HDL_VID: &str = "HDL-VID";
pub const HDL_T: &str = "HDL-T";

pub const TMSS_HEIGHT: usize = MIN_TABLE_HEIGHT;
/// Mask fields of one squeeze block; more need a squeeze row (not built).
pub const MAX_LANES: u8 = 6;
/// 16-bit limbs of the 17 rate lanes of a permutation input.
pub const IN_LIMBS: usize = 4 * RATE_LANES;
/// 16-bit limbs of all 25 output lanes.
pub const OUT_LIMBS: usize = 100;
/// Keccak lanes of a permutation.
const LANES: usize = 25;
/// First input limb after `H(i) || K_i || ctx` (byte 68).
const PAD_LIMB: usize = 34;
/// First input limb after `76 02 08 00 || sk_v` (byte 36) and after the handle input (byte 100).
const VID_PAD_LIMB: usize = 18;
const HDL_PAD_LIMB: usize = 50;
/// First output limb of mask field 0 (byte 32); limbs `0..16` are `h_i`.
const MASK_LIMB: usize = 16;
/// `in[0]`: header bytes `0x76`, format `0x02`.
const HDR0: u16 = u16::from_le_bytes([shake_header(0)[0], shake_header(0)[1]]);
/// `in[1]` of the voter_id and handle rows: bytes `kind 00`.
const VID_HDR1: u16 = SHAKE_KIND_VOTER_ID as u16;
const HDL_HDR1: u16 = SHAKE_KIND_HANDLE as u16;

const _: () = assert!(IN_LIMBS == 68 && 2 * RATE_SHAKE256 == 4 * IN_LIMBS);
const _: () = assert!(MAX_LANES as usize == MAX_SHAKE_LANES);
// The last mask limb is a rate limb, so every field is squeeze output of block 0.
const _: () = assert!(MASK_LIMB + 8 * MAX_SHAKE_LANES <= IN_LIMBS);

/// Keccak permutation index of warden `i >= 1`'s stream (§Keccak permutation map).
#[cfg(test)]
pub(crate) const fn tmss_perm(warden: u8) -> usize {
    assert!(warden >= 1, "wardens are numbered from 1");
    SPONGE_PERMS + warden as usize - 1
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum TmssError {
    #[error("unsupported warden, threshold or lane count (at most 6 lanes)")]
    Policy,
    #[error("witness dimensions do not match the statement")]
    Shape,
    #[error("permutation schedule does not match the statement")]
    Schedule,
}

/// What row `r` of T_tmss proves.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Row {
    /// Warden `i`'s stream, rows `0..ν`.
    Stream(u8),
    /// `voter_id = SHAKE256(76 02 08 00 || sk_v)`, row ν.
    VoterId,
    /// `t = SHAKE256(76 02 07 00 || eid || voter_id || rho)`, row ν + 1.
    Handle,
}

/// What fixes input limb `j` of a row (STATEMENT.md §R-SHA and §R-HANDLE limb maps); each limb
/// has one rule.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Limb {
    /// A constant (`TMSS-BLK`, `VID-BLK`, `HDL-BLK`).
    Const(u16),
    /// `0x04 + 256·i`, the preprocessed `hdr1` (`TMSS-BLK`).
    Hdr,
    /// Limb `t` (0 low, 1 high) of ctx word `w`, against `pv[PV_CTX + w]` (`TMSS-BLK`).
    Ctx(usize, usize),
    /// Limb `q` of `K_i`: free, bound only through `e` and `h` (`MASK-E`, `COM-H`).
    Key(usize),
    /// Limb `q` of `sk_v`: free, bound only through voter_id.
    Secret(usize),
    /// Limb `q` of the policy's eid, an AIR constant (`HDL-BLK`).
    Eid(usize),
    /// Limb `q` of voter_id, the voter_id row's output limb `q` (`HDL-VID`).
    Vid(usize),
    /// Limb `q` of `rho`: free, bound only through the handle.
    Rho(usize),
}

/// The rule of input limb `j` of a `row` row: its message, `0x1F` after it, `0x80` in byte 135.
pub(crate) fn limb_rule(row: Row, j: usize) -> Limb {
    let pad = match row {
        Row::Stream(_) => PAD_LIMB,
        Row::VoterId => VID_PAD_LIMB,
        Row::Handle => HDL_PAD_LIMB,
    };
    match (row, j) {
        (_, 0) => Limb::Const(HDR0),
        (Row::Stream(_), 1) => Limb::Hdr,
        (Row::VoterId, 1) => Limb::Const(VID_HDR1),
        (Row::Handle, 1) => Limb::Const(HDL_HDR1),
        (Row::Stream(_), 2..18) => Limb::Key(j - 2),
        (Row::Stream(_), 18..PAD_LIMB) => Limb::Ctx((j - 18) / 2, (j - 18) % 2),
        (Row::VoterId, 2..VID_PAD_LIMB) => Limb::Secret(j - 2),
        (Row::Handle, 2..18) => Limb::Eid(j - 2),
        (Row::Handle, 18..34) => Limb::Vid(j - 18),
        (Row::Handle, 34..HDL_PAD_LIMB) => Limb::Rho(j - 34),
        _ if j == pad => Limb::Const(0x001F),
        _ if j == IN_LIMBS - 1 => Limb::Const(0x8000),
        _ => Limb::Const(0),
    }
}

/// Main column offsets of T_tmss; `a` is row-major (`[l][k]`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TmssLayout {
    pub inp: usize,
    pub out: usize,
    pub weight: usize,
    pub a: usize,
    pub width: usize,
    theta: usize,
}

impl TmssLayout {
    pub fn a(&self, l: usize, k: usize) -> usize {
        self.a + l * self.theta + k
    }

    /// Output limb `q < 8` of mask field `l`.
    pub fn mask(&self, l: usize, q: usize) -> usize {
        self.out + MASK_LIMB + 8 * l + q
    }
}

/// Preprocessed column offsets of T_tmss.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TmssPreLayout {
    pub hash_row: usize,
    pub stream_row: usize,
    pub vid_row: usize,
    pub hdl_row: usize,
    pub wsel: usize,
    pub hdr1: usize,
    pub tag0: usize,
    pub ipow: usize,
    pub ballot_row: usize,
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

/// The TMSS table of one statement; `eid` is the policy's.
#[derive(Clone, Debug)]
pub struct TmssAir {
    nu: u8,
    theta: u8,
    lanes: u8,
    eid: [u8; 32],
}

impl TmssAir {
    pub fn new(nu: u8, theta: u8, lanes: u8, eid: [u8; 32]) -> Result<Self, TmssError> {
        if !(1..=MAX_NU).contains(&nu)
            || !(1..=nu).contains(&theta)
            || !(1..=MAX_LANES).contains(&lanes)
            || usize::from(nu) + 2 > TMSS_HEIGHT
        {
            return Err(TmssError::Policy);
        }
        Ok(Self {
            nu,
            theta,
            lanes,
            eid,
        })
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

    /// Keccak permutations T_tmss receives: `ν + 2`, from index `SPONGE_PERMS` on; row `r`
    /// holds permutation `SPONGE_PERMS + r`.
    pub fn perms(&self) -> usize {
        usize::from(self.nu) + 2
    }

    pub fn vid_row(&self) -> usize {
        usize::from(self.nu)
    }

    pub fn hdl_row(&self) -> usize {
        usize::from(self.nu) + 1
    }

    /// Limb `q < 16` of the eid, little-endian.
    fn eid_limb(&self, q: usize) -> u64 {
        u64::from(self.eid[2 * q]) | u64::from(self.eid[2 * q + 1]) << 8
    }

    /// `120 + ν·L + 8ν`.
    pub fn num_public_values(&self) -> usize {
        num_public_values(usize::from(self.nu), usize::from(self.lanes))
    }

    /// What row `r` proves, `None` on unused rows.
    pub fn row(&self, r: usize) -> Option<Row> {
        match r {
            _ if r < self.vid_row() => u8::try_from(r + 1).ok().map(Row::Stream),
            _ if r == self.vid_row() => Some(Row::VoterId),
            _ if r == self.hdl_row() => Some(Row::Handle),
            _ => None,
        }
    }

    pub fn layout(&self) -> TmssLayout {
        let (l, theta) = (usize::from(self.lanes), usize::from(self.theta));
        let mut take = allocator();
        TmssLayout {
            inp: take(IN_LIMBS),
            out: take(OUT_LIMBS),
            weight: take(1),
            a: take(l * theta),
            width: take(0),
            theta,
        }
    }

    pub fn pre_layout(&self) -> TmssPreLayout {
        let mut take = allocator();
        TmssPreLayout {
            hash_row: take(1),
            stream_row: take(1),
            vid_row: take(1),
            hdl_row: take(1),
            wsel: take(usize::from(self.nu)),
            hdr1: take(1),
            tag0: take(1),
            ipow: take(usize::from(self.theta)),
            ballot_row: take(1),
            width: take(0),
        }
    }

    pub(crate) fn preprocessed<F: Field>(&self) -> RowMajorMatrix<F> {
        let p = self.pre_layout();
        let mut m = RowMajorMatrix::new(F::zero_vec(TMSS_HEIGHT * p.width), p.width);
        for (r, row) in m.values.chunks_exact_mut(p.width).enumerate() {
            row[p.ballot_row] = F::from_bool(r == 0);
            let Some(kind) = self.row(r) else {
                continue;
            };
            row[p.hash_row] = F::ONE;
            row[p.tag0] = F::from_usize(TAG_KECCAK as usize + 64 * (SPONGE_PERMS + r));
            let i = match kind {
                Row::Stream(i) => i,
                Row::VoterId => {
                    row[p.vid_row] = F::ONE;
                    continue;
                }
                Row::Handle => {
                    row[p.hdl_row] = F::ONE;
                    continue;
                }
            };
            row[p.stream_row] = F::ONE;
            row[p.wsel + usize::from(i) - 1] = F::ONE;
            row[p.hdr1] = F::from_u32(u32::from(SHAKE_KIND_STREAM) + 256 * u32::from(i));
            let x = Fp::from(i);
            for k in 0..usize::from(self.theta) {
                row[p.ipow + k] = F::from_u64(x.pow(k as u64).value());
            }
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
        // Σ_t row[at + t]·2^(16t) over at most 4 limbs, so every constant is below p.
        let limbs = |row: &[AB::Var], at: usize, n: usize| -> AB::Expr {
            (0..n).map(|t| row[at + t].into() * k(1 << (16 * t))).sum()
        };
        let weight: AB::Expr = local[l.weight].into();

        if groups::on(TMSS_CARRY) {
            let mut t = b.when_transition();
            for c in (l.a..l.a + lanes * theta).chain([l.weight]) {
                t.assert_eq(next[c], local[c]);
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
        // All 50 lane tuples of the row's permutation; the capacity input is the constant 0.
        if groups::on(KEC_RECV) {
            for lane in 0..LANES {
                let tag = |io: usize| -> AB::Expr {
                    pre[p.tag0].into() + AB::Expr::from_usize(2 * lane + io)
                };
                let input: Vec<AB::Expr> = (0..4)
                    .map(|t| {
                        if lane < RATE_LANES {
                            local[l.inp + 4 * lane + t].into()
                        } else {
                            AB::Expr::ZERO
                        }
                    })
                    .collect();
                let output = (0..4).map(|t| local[l.out + 4 * lane + t].into());
                for fields in [
                    core::iter::once(tag(0)).chain(input).collect::<Vec<_>>(),
                    core::iter::once(tag(1)).chain(output).collect(),
                ] {
                    let count = -Count::bounded(pre[p.hash_row].into(), 1);
                    b.push_interaction(KECCAK_BUS, fields, count);
                }
            }
        }
        // Each row kind's limb map under its own selector; free limbs (keys, sk_v, rho) and
        // voter_id (`HDL-VID`) have no rule here.
        for (on, sel, row) in [
            (groups::on(TMSS_BLK), p.stream_row, Row::Stream(1)),
            (groups::on(VID_BLK), p.vid_row, Row::VoterId),
            (groups::on(HDL_BLK), p.hdl_row, Row::Handle),
        ] {
            if !on {
                continue;
            }
            let mut g = b.when(pre[sel]);
            for j in 0..IN_LIMBS {
                let x: AB::Expr = local[l.inp + j].into();
                match limb_rule(row, j) {
                    Limb::Const(c) => g.assert_zero(x - k(c.into())),
                    Limb::Hdr => g.assert_zero(x - pre[p.hdr1].into()),
                    Limb::Ctx(w, 0) => {
                        g.assert_zero(limbs(&local, l.inp + j, 2) - pv[PV_CTX + w].into());
                    }
                    Limb::Eid(q) => g.assert_zero(x - k(self.eid_limb(q))),
                    Limb::Ctx(..)
                    | Limb::Key(_)
                    | Limb::Secret(_)
                    | Limb::Vid(_)
                    | Limb::Rho(_) => {}
                }
            }
        }
        // The handle row (next) absorbs the voter_id row's output limbs.
        if groups::on(HDL_VID) {
            let mut g = b.when_transition();
            let mut g = g.when(pre[p.vid_row]);
            for j in 0..IN_LIMBS {
                if let Limb::Vid(q) = limb_rule(Row::Handle, j) {
                    g.assert_eq(next[l.inp + j], local[l.out + q]);
                }
            }
        }
        // `t` limb `q` is public bytes `2q`, `2q + 1`.
        if groups::on(HDL_T) {
            let mut g = b.when(pre[p.hdl_row]);
            for q in 0..16 {
                let t: AB::Expr =
                    pv[PV_HANDLE + 2 * q].into() + pv[PV_HANDLE + 2 * q + 1].into() * k(256);
                g.assert_eq(local[l.out + q], t);
            }
        }
        // `e = f_l(i) + mask`: the eight 16-bit limbs of the field's u128 are reduced mod p by
        // the constants `2^(16q) mod p`.
        if groups::on(MASK_E) {
            let mut g = b.when(pre[p.stream_row]);
            for lane in 0..lanes {
                let public: AB::Expr = (0..nu)
                    .map(|i| pre[p.wsel + i].into() * pv[PV_E + i * lanes + lane].into())
                    .sum();
                let share: AB::Expr = (0..theta)
                    .map(|j| local[l.a(lane, j)].into() * pre[p.ipow + j].into())
                    .sum();
                let mask: AB::Expr = (0..8)
                    .map(|q| local[l.mask(lane, q)].into() * k(pow2(16 * q)))
                    .sum();
                g.assert_eq(public, share + mask);
            }
        }
        if groups::on(COM_H) {
            let h0 = pv_h(nu, lanes);
            let mut g = b.when(pre[p.stream_row]);
            for w in 0..8 {
                let public: AB::Expr = (0..nu)
                    .map(|i| pre[p.wsel + i].into() * pv[h0 + 8 * i + w].into())
                    .sum();
                g.assert_eq(limbs(&local, l.out + 2 * w, 2), public);
            }
        }
        // The voter_id row only: its private output words (voter_id) and the carried weight
        // T_ballot range-checked.
        if groups::on(TMSS_CRED) {
            let send = || Count::bounded(pre[p.vid_row].into(), 1);
            for w in 0..8 {
                let word = limbs(&local, l.out + 2 * w, 2);
                let tag = k(u64::from(TAG_CRED) + w as u64);
                b.push_interaction(CRED_BUS, [tag, word], send());
            }
            let tag = k(u64::from(TAG_CRED) + 8);
            b.push_interaction(CRED_BUS, [tag, weight], send());
        }
    }
}

/// `2^k mod p` for `k < 128`.
fn pow2(k: usize) -> u64 {
    ((1u128 << k) % u128::from(P)) as u64
}

/// 16-bit limb `j` of a Keccak state, lanes little-endian.
fn state_limb(state: &[u64; 25], j: usize) -> u64 {
    state
        .get(j / 4)
        .map_or(0, |x| (x >> (16 * (j % 4))) & 0xFFFF)
}

/// The secret inputs of T_tmss.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct TmssWitness {
    /// `[l][k]`, canonical; `coeffs[l][0]` is lane `l`.
    pub coeffs: Vec<Vec<u64>>,
    pub keys: Vec<[u8; 32]>,
    pub weight: u64,
    pub sk_v: [u8; 32],
    pub rho: [u8; 32],
}

impl TmssWitness {
    /// From the voter's witness.
    pub fn from_package(vw: &VoterWitness, weight: u64) -> Self {
        let w = &vw.package;
        Self {
            coeffs: (w.coeffs.iter())
                .map(|c| c.iter().map(|x| x.value()).collect())
                .collect(),
            keys: w.keys.iter().map(|k| *k.as_bytes()).collect(),
            weight,
            sk_v: vw.handle.sk_v,
            rho: vw.handle.rho,
        }
    }

    fn check(&self, air: &TmssAir) -> Result<(), TmssError> {
        let (nu, l, theta) = (
            usize::from(air.nu),
            usize::from(air.lanes),
            usize::from(air.theta),
        );
        let ok = self.keys.len() == nu
            && self.coeffs.len() == l
            && self.coeffs.iter().all(|c| c.len() == theta);
        ok.then_some(()).ok_or(TmssError::Shape)
    }
}

/// The permutations of the statement in T_tmss row order, after checking the witness shape:
/// the streams under ctx of the package's public fields, then voter_id from `sk_v` and the
/// handle under the policy's eid. Does not check that the handle is the package's.
pub fn tmss_schedule(
    air: &TmssAir,
    pkg: &Package,
    w: &TmssWitness,
) -> Result<Vec<ShakePerm>, TmssError> {
    w.check(air)?;
    let mut sched = shake_schedule(&pkg.election_id, &pkg.voter_id, &pkg.nonce, &w.keys)
        .map_err(|_| TmssError::Shape)?;
    let vid = voter_id_perm(&w.sk_v);
    let voter_id = Zeroizing::new(commitment(&vid.output));
    let hdl = handle_perm(&air.eid, &voter_id, &w.rho);
    sched.extend([vid, hdl]);
    check_schedule(air, &sched)?;
    Ok(sched)
}

/// One permutation per row of `air`, each of its row's kind (warden index, header kind byte).
pub(crate) fn check_schedule(air: &TmssAir, sched: &[ShakePerm]) -> Result<(), TmssError> {
    let kind = |s: &ShakePerm| (s.input[0] >> 16) as u8;
    let same = sched.len() == air.perms()
        && (sched.iter().enumerate()).all(|(r, s)| match air.row(r) {
            Some(Row::Stream(i)) => s.warden == i,
            Some(Row::VoterId) => s.warden == 0 && kind(s) == SHAKE_KIND_VOTER_ID,
            Some(Row::Handle) => s.warden == 0 && kind(s) == SHAKE_KIND_HANDLE,
            None => false,
        });
    same.then_some(()).ok_or(TmssError::Schedule)
}

/// Full-width trace of `Table::Tmss` (zero ring columns). Refuses a witness or schedule of
/// another shape; does not check that the witness opens the package (the prover does).
pub fn tmss_trace(
    air: &TmssAir,
    sched: &[ShakePerm],
    w: &TmssWitness,
) -> Result<RowMajorMatrix<Val>, TmssError> {
    w.check(air)?;
    check_schedule(air, sched)?;
    Ok(fill(air, sched, w))
}

/// Trace of the given values without checks: row `r` holds the limbs of `sched[r]`.
pub(crate) fn fill(air: &TmssAir, sched: &[ShakePerm], w: &TmssWitness) -> RowMajorMatrix<Val> {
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
        if let Some(s) = sched.get(r) {
            for j in 0..IN_LIMBS {
                row[l.inp + j] = Val::from_u64(state_limb(&s.input, j));
            }
            for j in 0..OUT_LIMBS {
                row[l.out + j] = Val::from_u64(state_limb(&s.output, j));
            }
        }
    }
    trace
}

/// Test-only `cred` receiver: preprocessed `sel` (row 0) and the 9 words T_sponge absorbs, i.e.
/// the test plays T_sponge. Gated by `TMSS-CRED` too, so the kill switch removes both ends.
#[cfg(test)]
#[derive(Clone, Debug)]
pub struct CredSink {
    pub words: [u32; 9],
}

#[cfg(test)]
impl CredSink {
    pub const PRE_WIDTH: usize = 10;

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
        if groups::on(TMSS_CRED) {
            for w in 0..9u32 {
                let fields = [AB::Expr::from_u32(TAG_CRED + w), pre[1 + w as usize].into()];
                b.push_interaction(CRED_BUS, fields, -Count::bounded(pre[0].into(), 1));
            }
        }
    }
}

/// Batch harness of the T_tmss tests: Ballot + Tmss + Keccak (exporting only the T_tmss
/// permutations) + CredSink, with a real package from the `ballot::testing` fixture.
#[cfg(test)]
pub(crate) mod testkit {
    use std::panic::{AssertUnwindSafe, catch_unwind};

    use ballot::mode::BallotMode;
    use ballot::public::public_values;
    use ballot::testing::fixture;
    use p3_field::PrimeField64;
    use p3_matrix::Matrix;
    use rand::SeedableRng;
    use rand::rngs::StdRng;
    use wardens_crypto::eval_poly;

    use super::*;
    use crate::blind::RingValues;
    use crate::config::{ProverConfig, PublicConfig};
    use crate::groups::with_disabled;
    use crate::stark::{StarkError, prove, setup, verify};
    use crate::tables::ballot::{BallotAir, ballot_trace};
    use crate::tables::keccak::{KeccakTable, fill_keccak};
    use crate::tables::sponge::cred_words;
    use crate::tables::{Table, fill_ring};

    pub(crate) struct Case {
        pub ballot: BallotAir,
        pub ballot_trace: RowMajorMatrix<Val>,
        pub air: TmssAir,
        pub kec: KeccakTable,
        pub pkg: Package,
        pub wit: TmssWitness,
        /// `shares[i−1][l]`, the `s_{i,l}` the attacker's package masks (`f_l(i)` if honest).
        pub shares: Vec<Vec<u64>>,
        pub sched: Vec<ShakePerm>,
        pub tmss: RowMajorMatrix<Val>,
        pub keccak: RowMajorMatrix<Val>,
        pub pv: Vec<u64>,
        /// What T_sponge absorbs from `cred`.
        pub cred: [u32; 9],
    }

    /// `(n, weighted, max_weight)` giving `lanes` lanes at census 4 (B = 6, 26, 36, 36).
    fn mode_for(lanes: u8) -> (BallotMode, u64) {
        let (n, weighted, max_weight) = match lanes {
            1 => (2, false, 100),
            2 => (4, true, 1 << 20),
            5 => (5, true, 1 << 30),
            6 => (6, true, 1 << 30),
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

    pub(crate) fn honest_case(nu: u8, theta: u8, lanes: u8) -> Case {
        let (mode, max_weight) = mode_for(lanes);
        let f = fixture(nu, theta, mode, max_weight, 4, 1);
        assert_eq!(f.policy.packing().lanes, lanes);
        let votes = &[3, 0, 15, 7, 1, 2, 9, 4][..usize::from(mode.num_fields)];
        let seed = u64::from(nu) << 16 | u64::from(theta) << 8 | u64::from(lanes);
        let (_, pkg, witness) = f.ballot(0, votes, WEIGHT, &mut StdRng::seed_from_u64(seed));
        let wit = TmssWitness::from_package(&witness, WEIGHT);
        let air = TmssAir::new(nu, theta, lanes, pkg.election_id).unwrap();
        let sched = tmss_schedule(&air, &pkg, &wit).unwrap();
        let perms = SPONGE_PERMS + air.perms();
        let kec = KeccakTable::exporting(perms, SPONGE_PERMS..perms).unwrap();
        let ballot = BallotAir::new(&f.policy).unwrap();
        let mut c = Case {
            ballot_trace: ballot_trace(&ballot, votes, WEIGHT).unwrap(),
            ballot,
            tmss: tmss_trace(&air, &sched, &wit).unwrap(),
            keccak: RowMajorMatrix::new(vec![], 1),
            air,
            kec,
            shares: vec![],
            wit,
            sched,
            pv: public_values(&f.policy, &pkg).unwrap(),
            cred: cred_words(&f.voter_id(0), WEIGHT),
            pkg,
        };
        assert_eq!(c.voter_id(), f.voter_id(0));
        c.shares = c.shares_of(&c.wit.coeffs.clone());
        c.keccak = fill_keccak(&c.keccak_inputs(), c.kec.height());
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

        pub fn row_of(&self, warden: u8) -> usize {
            tmss_perm(warden) - SPONGE_PERMS
        }

        /// voter_id as the trace's voter_id row outputs it.
        pub fn voter_id(&self) -> [u8; 32] {
            commitment(&self.sched[self.air.vid_row()].output)
        }

        /// T_keccak's inputs: zero states for the ML-DSA slots (not exported), then T_tmss's.
        pub fn keccak_inputs(&self) -> Vec<[u64; 25]> {
            let mut inputs = vec![[0u64; 25]; SPONGE_PERMS];
            inputs.extend(self.sched.iter().map(|s| s.input));
            inputs
        }

        /// The schedule of other stream inputs (same shape), the voter_id and handle rows
        /// kept, for splicing rows into `sched`.
        pub fn schedule_of(&self, nonce: &[u8; 32], keys: &[[u8; 32]]) -> Vec<ShakePerm> {
            let mut s =
                shake_schedule(&self.pkg.election_id, &self.pkg.voter_id, nonce, keys).unwrap();
            s.extend_from_slice(&self.sched[self.air.vid_row()..]);
            s
        }

        /// After the voter_id row changed: the handle row hashes its output under `eid` and the
        /// trace's rho, T_sponge absorbs it (`cred`), and the package carries the new handle.
        pub fn follow_voter_id(&mut self, eid: &[u8; 32]) {
            let r = self.air.hdl_row();
            self.sched[r] = handle_perm(eid, &self.voter_id(), &self.wit.rho);
            self.cred = cred_words(&self.voter_id(), WEIGHT);
            self.rebuild();
            self.recompute_pv();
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

        /// The attacker's statement for `wit` and `shares`: schedule, traces, e, h (pv ctx
        /// stays honest).
        pub fn reprove_inputs(&mut self) {
            self.sched = self.schedule_of(&self.pkg.nonce, &self.wit.keys);
            self.rebuild();
            self.recompute_pv();
        }

        /// Recomputes T_tmss and T_keccak from `sched` and `wit` (no shape checks).
        pub fn rebuild(&mut self) {
            self.tmss = fill(&self.air, &self.sched, &self.wit);
            self.keccak = fill_keccak(&self.keccak_inputs(), self.kec.height());
        }

        /// Row `r` permutes `input` in both tables, with e and h recomputed.
        pub fn set_input(&mut self, r: usize, input: [u64; 25]) {
            let mut output = input;
            ballot::keccak_ref::keccak_f1600(&mut output);
            self.sched[r] = ShakePerm {
                warden: self.sched[r].warden,
                input,
                output,
            };
            self.rebuild();
            self.recompute_pv();
        }

        /// Row `r` absorbs its rate block with `edit` applied.
        pub fn edit_block(&mut self, r: usize, edit: impl FnOnce(&mut [u8; RATE_SHAKE256])) {
            let mut input = self.sched[r].input;
            let mut block = [0u8; RATE_SHAKE256];
            for (dst, src) in block
                .iter_mut()
                .zip(input.iter().flat_map(|l| l.to_le_bytes()))
            {
                *dst = src;
            }
            edit(&mut block);
            for (lane, bytes) in input.iter_mut().zip(block.as_chunks::<8>().0) {
                *lane = u64::from_le_bytes(*bytes);
            }
            self.set_input(r, input);
        }

        pub fn get(&self, r: usize, c: usize) -> u64 {
            self.tmss.values[r * self.tmss.width + c].as_canonical_u64()
        }

        pub fn tmss_row(&mut self, r: usize) -> &mut [Val] {
            let w = self.tmss.width;
            &mut self.tmss.values[r * w..(r + 1) * w]
        }

        /// e, h and t of the attacker's package: `shares` plus the trace's masks, the trace's h
        /// and handle.
        pub fn recompute_pv(&mut self) {
            let l = self.air.layout();
            let (nu, lanes) = (usize::from(self.air.nu), self.lanes());
            let h0 = pv_h(nu, lanes);
            let t = commitment(&self.sched[self.air.hdl_row()].output);
            for (q, &b) in t.iter().enumerate() {
                self.pv[PV_HANDLE + q] = u64::from(b);
            }
            for r in 0..self.air.perms() {
                let Some(Row::Stream(i)) = self.air.row(r) else {
                    continue;
                };
                let i = usize::from(i) - 1;
                for lane in 0..lanes {
                    let mask: Val = (0..8)
                        .map(|q| {
                            Val::from_u64(self.get(r, l.mask(lane, q)))
                                * Val::from_u64(pow2(16 * q))
                        })
                        .sum();
                    let s = Val::from_u64(self.shares[i][lane]);
                    self.pv[PV_E + i * lanes + lane] = (s + mask).as_canonical_u64();
                }
                for w in 0..8 {
                    let h = self.get(r, l.out + 2 * w) + (self.get(r, l.out + 2 * w + 1) << 16);
                    self.pv[h0 + 8 * i + w] = h;
                }
            }
        }

        pub fn batch(&self) -> (Vec<Table>, Vec<RowMajorMatrix<Val>>, Vec<Vec<Val>>) {
            let airs = vec![
                Table::Ballot(self.ballot.clone()),
                Table::Tmss(self.air.clone()),
                Table::Keccak(self.kec.clone()),
                Table::CredSink(CredSink { words: self.cred }),
            ];
            let traces = vec![
                self.ballot_trace.clone(),
                self.tmss.clone(),
                self.keccak.clone(),
                RowMajorMatrix::new(Val::zero_vec(TMSS_HEIGHT * RING_MAIN), RING_MAIN),
            ];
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
    use ballot::shake_ref::rate_block;
    use p3_air::symbolic::AirLayout;
    use p3_field::PrimeField64;
    use p3_lookup::InteractionSymbolicBuilder;
    use wardens_crypto::ballot_ctx;

    use super::testkit::*;
    use super::*;
    use crate::config::Challenge;
    use crate::groups::with_disabled;
    use crate::tables::Table;
    use crate::tables::ballot::BUS_BALLOT;
    use crate::tables::keccak::{KEC_SEND, fill_keccak};
    use crate::tables::sponge::cred_words;

    // --- honest statements and shape ---

    #[test]
    fn honest_nu1_theta1_l1() {
        run(&honest_case(1, 1, 1)).unwrap();
    }

    #[test]
    fn honest_nu3_theta2_l2() {
        run(&honest_case(3, 2, 2)).unwrap();
    }

    #[test]
    fn honest_nu5_theta3_l6() {
        run(&honest_case(5, 3, 6)).unwrap();
    }

    #[test]
    fn honest_nu16_theta16_l6() {
        run(&honest_case(16, 16, 6)).unwrap();
    }

    #[test]
    fn constraint_degree_and_interactions() {
        for (nu, theta, lanes) in [(16, 16, 6), (1, 1, 1), (5, 3, 5)] {
            let t = Table::Tmss(TmssAir::new(nu, theta, lanes, [7; 32]).unwrap());
            let sym = InteractionSymbolicBuilder::<Val, Challenge>::from_air(
                &t,
                AirLayout::from_air::<Val>(&t),
            );
            let max = (sym.base_constraints().iter())
                .map(|c| c.degree_multiple())
                .max();
            assert_eq!(max, Some(3), "nu {nu} theta {theta} lanes {lanes}");
            // 50 Keccak lanes, ballot_out, 9 cred words and the ring pair.
            assert_eq!(sym.global_interactions().len(), 62);
        }
    }

    /// Lanes 7 and 8 need a second squeeze block, which no row proves.
    #[test]
    fn air_refuses_unsupported_shapes() {
        for (nu, theta, lanes) in [
            (0, 1, 1),
            (17, 1, 1),
            (3, 0, 1),
            (3, 4, 1),
            (3, 2, 0),
            (3, 2, 7),
            (3, 2, 8),
            (16, 16, 7),
        ] {
            assert_eq!(
                TmssAir::new(nu, theta, lanes, [0; 32]).err(),
                Some(TmssError::Policy),
                "{nu} {theta} {lanes}"
            );
        }
        let a = TmssAir::new(16, 16, 6, [0; 32]).unwrap();
        assert_eq!((a.perms(), a.vid_row(), a.hdl_row()), (18, 16, 17));
    }

    /// Each limb's rule rebuilds the block the row's permutation absorbs (`shake_ref::rate_block`,
    /// `handle::voter_id_perm`, `handle::handle_perm`); the header limbs are spelled out.
    #[test]
    fn every_input_limb_has_exactly_one_rule() {
        let [key, ctx, sk, eid, vid, rho] = [0xA5u8, 0x3C, 0x5B, 0x11, 0x22, 0x66].map(|b| [b; 32]);
        let stream = ShakePerm::of_block(9, &rate_block(9, &key, &ctx));
        let air = TmssAir::new(3, 2, 1, eid).unwrap();
        let half = |b: &[u8; 32], q: usize| u64::from(b[2 * q]) | u64::from(b[2 * q + 1]) << 8;
        for (row, perm) in [
            (Row::Stream(9), stream),
            (Row::VoterId, voter_id_perm(&sk)),
            (Row::Handle, handle_perm(&eid, &vid, &rho)),
        ] {
            let mut free = 0;
            for j in 0..IN_LIMBS {
                let got = state_limb(&perm.input, j);
                let want = match limb_rule(row, j) {
                    Limb::Const(c) => u64::from(c),
                    Limb::Hdr => u64::from(SHAKE_KIND_STREAM) + 256 * 9,
                    Limb::Eid(q) => air.eid_limb(q),
                    Limb::Key(q) => half(&key, q),
                    Limb::Ctx(w, t) => half(&ctx, 2 * w + t),
                    Limb::Secret(q) => half(&sk, q),
                    Limb::Vid(q) => half(&vid, q),
                    Limb::Rho(q) => half(&rho, q),
                };
                free += usize::from(!matches!(limb_rule(row, j), Limb::Const(_) | Limb::Hdr));
                assert_eq!(got, want, "{row:?} limb {j}");
            }
            let header = (limb_rule(row, 0), limb_rule(row, 1));
            match row {
                Row::Stream(_) => assert_eq!((free, header.1), (32, Limb::Hdr)),
                Row::VoterId => assert_eq!((free, header.1), (16, Limb::Const(0x0008))),
                Row::Handle => assert_eq!((free, header.1), (48, Limb::Const(0x0007))),
            }
            assert_eq!(header.0, Limb::Const(0x0276));
        }
        assert_eq!(u64::from(SHAKE_KIND_STREAM) + 256 * 9, 0x0904);
    }

    /// `tag0` is the permutation index of the row (the warden's stream, then voter_id and the
    /// handle); tags are unique; `ipow` is `i^k`; each used row has exactly one kind selector.
    #[test]
    fn preprocessed_rows_follow_the_permutation_map() {
        for (nu, theta) in [(16u8, 16u8), (3, 2)] {
            let a = TmssAir::new(nu, theta, 2, [3; 32]).unwrap();
            let p = a.pre_layout();
            let m = a.preprocessed::<Val>();
            let cell = |r: usize, c: usize| m.values[r * p.width + c].as_canonical_u64();
            let mut tags = std::collections::BTreeSet::new();
            for r in 0..TMSS_HEIGHT {
                let stream = r < usize::from(nu);
                assert_eq!(cell(r, p.hash_row), u64::from(r < usize::from(nu) + 2));
                assert_eq!(cell(r, p.stream_row), u64::from(stream));
                assert_eq!(cell(r, p.vid_row), u64::from(r == usize::from(nu)));
                assert_eq!(cell(r, p.hdl_row), u64::from(r == usize::from(nu) + 1));
                assert_eq!(cell(r, p.ballot_row), u64::from(r == 0));
                let wsel: u64 = (0..usize::from(nu)).map(|i| cell(r, p.wsel + i)).sum();
                assert_eq!(wsel, u64::from(stream));
                let Some(row) = a.row(r) else {
                    assert_eq!(cell(r, p.tag0), 0);
                    continue;
                };
                let tag = cell(r, p.tag0);
                assert_eq!(tag, u64::from(TAG_KECCAK) + 64 * (10 + r as u64));
                assert!(tags.insert(tag));
                let Row::Stream(i) = row else {
                    assert_eq!(cell(r, p.hdr1) + cell(r, p.ipow), 0);
                    continue;
                };
                assert_eq!(cell(r, p.wsel + usize::from(i) - 1), 1);
                assert_eq!(cell(r, p.hdr1), 4 + 256 * u64::from(i));
                for k in 0..usize::from(theta) {
                    let want = Fp::from(i).pow(k as u64).value();
                    assert_eq!(cell(r, p.ipow + k), want);
                }
                assert_eq!(tag, u64::from(TAG_KECCAK) + 64 * tmss_perm(i) as u64);
            }
            assert_eq!(tags.len(), usize::from(nu) + 2);
        }
    }

    #[test]
    fn schedule_and_trace_refuse_other_shapes() {
        let c = honest_case(3, 2, 2);
        let edits: [fn(&mut TmssWitness); 4] = [
            |w| w.keys.truncate(2),
            |w| w.keys.push([0; 32]),
            |w| w.coeffs[0].truncate(1),
            |w| w.coeffs.push(vec![0, 0]),
        ];
        for edit in edits {
            let mut w = TmssWitness {
                coeffs: c.wit.coeffs.clone(),
                keys: c.wit.keys.clone(),
                weight: WEIGHT,
                sk_v: c.wit.sk_v,
                rho: c.wit.rho,
            };
            edit(&mut w);
            assert_eq!(
                tmss_schedule(&c.air, &c.pkg, &w).err(),
                Some(TmssError::Shape)
            );
            assert_eq!(
                tmss_trace(&c.air, &c.sched, &w).err(),
                Some(TmssError::Shape)
            );
        }
        assert_eq!(
            tmss_trace(&c.air, &c.sched[1..], &c.wit).err(),
            Some(TmssError::Schedule)
        );
        for (a, b) in [
            (0, 1),
            (c.air.vid_row(), c.air.hdl_row()),
            (2, c.air.vid_row()),
        ] {
            let mut sched = c.sched.clone();
            sched.swap(a, b);
            assert_eq!(
                tmss_trace(&c.air, &sched, &c.wit).err(),
                Some(TmssError::Schedule),
                "rows {a} {b}"
            );
        }
    }

    #[test]
    fn every_public_value_is_bound() {
        let c = honest_case(3, 2, 1);
        let p = prove_case(&c).unwrap();
        verify_proved(&p, &p.pvs).unwrap();
        for i in 0..p.pvs[1].len() {
            let mut pvs = p.pvs.clone();
            pvs[1][i] += Val::ONE;
            assert!(verify_proved(&p, &pvs).is_err(), "public value {i}");
        }
    }

    // --- R-MASK: Shamir evaluation in `e`, carried values ---

    /// The paper's attack: shares shifted by `δ_i = g(i)` with `deg g = θ − 1`, while the
    /// coefficients stay; `g(0) = 1` would move the vote. e is recomputed, h needs no change.
    fn delta_attack(g0: u64) -> Case {
        let mut c = honest_case(5, 3, 2);
        let g: Vec<u64> = [g0, 7, 11].to_vec();
        let delta = c.shares_of(&[g]);
        for (s, d) in c.shares.iter_mut().zip(&delta) {
            s[0] = (Fp::from_canonical(s[0]).unwrap() + Fp::from_canonical(d[0]).unwrap()).value();
        }
        let h = c.pv[pv_h(5, 2)..].to_vec();
        c.recompute_pv();
        assert_eq!(c.pv[pv_h(5, 2)..], h[..]);
        c
    }

    #[test]
    fn neg_mask_e_delta_attack() {
        for g0 in [0u64, 1] {
            assert_rejected(&delta_attack(g0), "OodEvaluationMismatch");
        }
    }

    /// Audit F14: with `MASK-E` off the delta attack verifies, so `MASK-E` is what stops it.
    #[test]
    fn kill_mask_e_delta_attack_verifies() {
        for g0 in [0u64, 1] {
            with_disabled(&[MASK_E], || run(&delta_attack(g0))).unwrap();
        }
    }

    #[test]
    fn neg_mask_e_degree_theta() {
        let mut c = honest_case(3, 2, 2);
        // f_1 + 9·x^2: degree θ, one more than the trace's coefficients allow.
        for (i, s) in (1u8..).zip(c.shares.iter_mut()) {
            let x = Fp::from(i);
            s[1] = (Fp::from_canonical(s[1]).unwrap() + Fp::from(9u8) * x * x).value();
        }
        c.recompute_pv();
        assert_caught_by(MASK_E, &c);
    }

    #[test]
    fn neg_mask_e_share_plus_one() {
        let mut c = honest_case(3, 2, 1);
        c.shares[2][0] = (Fp::from_canonical(c.shares[2][0]).unwrap() + Fp::from(1u8)).value();
        c.recompute_pv();
        assert_caught_by(MASK_E, &c);
    }

    /// A consistent sharing of `lane_0 + 1`.
    fn ballot_lane_differs() -> Case {
        let mut c = honest_case(3, 2, 2);
        c.wit.coeffs[0][0] =
            (Fp::from_canonical(c.wit.coeffs[0][0]).unwrap() + Fp::from(1u8)).value();
        c.shares = c.shares_of(&c.wit.coeffs.clone());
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
        let mut c = honest_case(3, 2, 1);
        let mut coeffs = c.wit.coeffs.clone();
        coeffs[0][1] = (Fp::from_canonical(coeffs[0][1]).unwrap() + Fp::from(1u8)).value();
        c.shares[1] = c.shares_of(&coeffs)[1].clone();
        c.recompute_pv();
        let (col, r) = (c.air.layout().a(0, 1), c.row_of(2));
        c.tmss_row(r)[col] = Val::from_u64(coeffs[0][1]);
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

    // --- R-SHA: block layout ---

    /// Warden 1's row absorbs `76 01 02 1`, the package v2 mask header; e and h recomputed.
    fn header_of_package_v2() -> Case {
        let mut c = honest_case(3, 2, 2);
        let r = c.row_of(1);
        c.edit_block(r, |b| (b[1], b[2]) = (0x01, 0x02));
        c
    }

    #[test]
    fn neg_tmss_blk_header_of_package_v2() {
        assert_rejected(&header_of_package_v2(), "OodEvaluationMismatch");
    }

    #[test]
    fn kill_tmss_blk_header_of_package_v2_verifies() {
        with_disabled(&[TMSS_BLK], || run(&header_of_package_v2())).unwrap();
    }

    /// The v2 mask and commitment kinds, and the next kind, under the v3 format byte.
    #[test]
    fn neg_tmss_blk_header_kind_other() {
        for kind in [0x02, 0x03, 0x05] {
            let mut c = honest_case(3, 2, 2);
            let r = c.row_of(2);
            c.edit_block(r, |b| b[2] = kind);
            assert_caught_by(TMSS_BLK, &c);
        }
    }

    /// Warden 2 hashed with index 3.
    #[test]
    fn neg_tmss_blk_header_index_other() {
        let mut c = honest_case(3, 2, 2);
        let r = c.row_of(2);
        c.edit_block(r, |b| b[3] = 3);
        assert_caught_by(TMSS_BLK, &c);
    }

    /// Every block absorbs the ctx of another nonce; e and h follow, `pv` ctx is the package's.
    fn ctx_of_another_nonce() -> Case {
        let mut c = honest_case(3, 2, 2);
        let mut nonce = c.pkg.nonce;
        nonce[0] ^= 0x80;
        let sched = c.schedule_of(&nonce, &c.wit.keys);
        let ctx = ballot_ctx(&c.pkg.election_id, &c.pkg.voter_id, &nonce);
        assert_eq!(
            state_limb(&sched[0].input, 18),
            u64::from(ctx[0]) | u64::from(ctx[1]) << 8
        );
        c.sched = sched;
        c.rebuild();
        c.recompute_pv();
        c
    }

    #[test]
    fn neg_tmss_blk_ctx_of_another_nonce() {
        assert_rejected(&ctx_of_another_nonce(), "OodEvaluationMismatch");
    }

    #[test]
    fn kill_tmss_blk_ctx_of_another_nonce_verifies() {
        with_disabled(&[TMSS_BLK], || run(&ctx_of_another_nonce())).unwrap();
    }

    #[test]
    fn neg_tmss_blk_padding_1e() {
        let mut c = honest_case(3, 2, 1);
        let r = c.row_of(2);
        c.edit_block(r, |b| b[68] = 0x1E);
        assert_caught_by(TMSS_BLK, &c);
    }

    /// The shares absorbed after ctx and the padding after them, as a v2 commitment did.
    #[test]
    fn neg_tmss_blk_padding_after_shares() {
        let mut c = honest_case(3, 2, 2);
        let r = c.row_of(3);
        let s: Vec<u8> = c.shares[2].iter().flat_map(|x| x.to_le_bytes()).collect();
        c.edit_block(r, |b| {
            b[68..84].copy_from_slice(&s);
            b[84] = 0x1F;
        });
        assert_caught_by(TMSS_BLK, &c);
    }

    #[test]
    fn neg_tmss_blk_final_padding_bit_cleared() {
        let mut c = honest_case(3, 2, 6);
        let r = c.row_of(1);
        c.edit_block(r, |b| b[RATE_SHAKE256 - 1] = 0);
        assert_caught_by(TMSS_BLK, &c);
    }

    #[test]
    fn neg_tmss_blk_unused_limb_nonzero() {
        let mut c = honest_case(3, 2, 2);
        let r = c.row_of(1);
        c.edit_block(r, |b| b[100] = 1);
        assert_caught_by(TMSS_BLK, &c);
    }

    // --- KEC-RECV ---

    /// Input lane 20 (capacity) is 1 in T_keccak; T_tmss's rate limbs and output follow.
    fn capacity_lane_nonzero() -> Case {
        let mut c = honest_case(3, 2, 2);
        let r = c.row_of(2);
        let mut input = c.sched[r].input;
        input[20] = 1;
        c.set_input(r, input);
        c
    }

    #[test]
    fn neg_kec_recv_capacity_lane_nonzero() {
        assert_rejected(&capacity_lane_nonzero(), "Lookup");
    }

    #[test]
    fn kill_kec_recv_capacity_lane_nonzero_verifies() {
        with_disabled(&[KEC_RECV, KEC_SEND], || run(&capacity_lane_nonzero())).unwrap();
    }

    /// T_keccak proves two permutations in swapped slots; T_tmss is honest.
    fn keccak_slots_swapped(a: usize, b: usize) -> Case {
        let mut c = honest_case(3, 2, 2);
        let mut inputs = c.keccak_inputs();
        inputs.swap(a, b);
        c.keccak = fill_keccak(&inputs, c.kec.height());
        c
    }

    #[test]
    fn neg_kec_recv_stream_from_other_warden() {
        let c = keccak_slots_swapped(tmss_perm(1), tmss_perm(2));
        assert_bus_caught(&[KEC_RECV, KEC_SEND], &c);
    }

    /// Warden 3's stream proved in an ML-DSA sponge slot, which the harness does not export.
    #[test]
    fn neg_kec_recv_stream_from_sponge_slot() {
        let c = keccak_slots_swapped(SPONGE_PERMS - 1, tmss_perm(3));
        assert_bus_caught(&[KEC_RECV, KEC_SEND], &c);
    }

    /// T_tmss's output limbs of one row differ from the permutation T_keccak proves.
    #[test]
    fn neg_kec_recv_output_limb_forged() {
        let mut c = honest_case(3, 2, 2);
        let r = c.row_of(1);
        let col = c.air.layout().out + 3;
        let x = c.get(r, col) ^ 1;
        c.tmss_row(r)[col] = Val::from_u64(x);
        c.recompute_pv();
        assert_bus_caught(&[KEC_RECV, KEC_SEND], &c);
    }

    // --- R-MASK e, R-COM h ---

    /// The package's e uses only the low 64 bits of the mask's u128.
    fn high_bits_dropped() -> Case {
        let mut c = honest_case(5, 3, 2);
        let (i, l) = (2usize, 1usize);
        let r = c.row_of(i as u8 + 1);
        let low = Fp::from_u64_reduced(c.sched[r].output[4 + 2 * l]);
        let s = Fp::from_canonical(c.shares[i][l]).unwrap();
        c.pv[PV_E + i * 2 + l] = (s + low).value();
        c
    }

    #[test]
    fn neg_mask_e_high_bits_dropped() {
        assert_rejected(&high_bits_dropped(), "OodEvaluationMismatch");
    }

    #[test]
    fn kill_mask_e_high_bits_dropped_verifies() {
        with_disabled(&[MASK_E], || run(&high_bits_dropped())).unwrap();
    }

    /// The package's e is the mask of field `l + 1` (contiguous fields from byte 0, as in v2).
    fn mask_of_next_field() -> Case {
        let mut c = honest_case(5, 3, 2);
        let (i, l) = (3usize, 0usize);
        let r = c.row_of(i as u8 + 1);
        let m = ballot::shake_ref::mask_lane(&c.sched[r].output, l + 1).unwrap();
        let s = Fp::from_canonical(c.shares[i][l]).unwrap();
        c.pv[PV_E + i * 2 + l] = (s + Fp::from_u64_reduced(m)).value();
        c
    }

    #[test]
    fn neg_mask_e_mask_of_next_field() {
        assert_rejected(&mask_of_next_field(), "OodEvaluationMismatch");
    }

    #[test]
    fn kill_mask_e_mask_of_next_field_verifies() {
        with_disabled(&[MASK_E], || run(&mask_of_next_field())).unwrap();
    }

    fn e_mismatch() -> Case {
        let mut c = honest_case(5, 3, 2);
        let at = PV_E + 2 * 4 + 1;
        c.pv[at] = (Fp::from_canonical(c.pv[at]).unwrap() + Fp::from(1u8)).value();
        c
    }

    #[test]
    fn neg_mask_e_e_mismatch() {
        assert_rejected(&e_mismatch(), "OodEvaluationMismatch");
    }

    #[test]
    fn kill_mask_e_e_mismatch_verifies() {
        with_disabled(&[MASK_E], || run(&e_mismatch())).unwrap();
    }

    fn h_mismatch() -> Case {
        let mut c = honest_case(5, 3, 2);
        let at = pv_h(5, 2) + 8 * 3 + 6;
        c.pv[at] = (c.pv[at] + 1) % (1 << 32);
        c
    }

    #[test]
    fn neg_com_h_h_mismatch() {
        assert_rejected(&h_mismatch(), "OodEvaluationMismatch");
    }

    #[test]
    fn kill_com_h_h_mismatch_verifies() {
        with_disabled(&[COM_H], || run(&h_mismatch())).unwrap();
    }

    /// Warden 2 uses `K_1` or a wrong key against the honest package: e_2 and h_2 differ.
    #[test]
    fn neg_mask_e_key_of_another_warden_or_wrong_key() {
        for key in [0usize, 1] {
            let mut c = honest_case(3, 2, 2);
            c.wit.keys[1] = c.wit.keys[0];
            c.wit.keys[1][31] ^= key as u8;
            c.sched = c.schedule_of(&c.pkg.nonce, &c.wit.keys);
            c.rebuild();
            assert_caught_by_all(&[MASK_E, COM_H], &c);
        }
    }

    /// A package whose e_1 masks under `K` and h_1 hashes under `K'`: the row proves one
    /// stream, so whichever key the trace uses, `COM-H` or `MASK-E` fails.
    #[test]
    fn neg_com_h_mask_and_h_under_different_keys() {
        let mut c = honest_case(3, 2, 2);
        let mut keys = c.wit.keys.clone();
        keys[0][5] ^= 0x40;
        let other = c.schedule_of(&c.pkg.nonce, &keys);
        let h0 = pv_h(3, 2);
        for w in 0..8 {
            let x = other[0].output[w / 2] >> (32 * (w % 2));
            c.pv[h0 + w] = x & 0xFFFF_FFFF;
        }
        assert_caught_by(COM_H, &c);
        c.wit.keys = keys;
        c.sched = other;
        c.rebuild();
        assert_caught_by(MASK_E, &c);
    }

    // --- R-CRED ---

    /// T_sponge absorbs the voter_id of another credential; T_tmss sends the one `sk_v` gives.
    #[test]
    fn neg_tmss_cred_voter_id_of_another_credential() {
        let mut c = honest_case(3, 2, 1);
        let mut vid = c.voter_id();
        vid[9] ^= 1;
        c.cred = cred_words(&vid, WEIGHT);
        assert_bus_caught(&[TMSS_CRED], &c);
    }

    /// The same with voter_id's last word.
    #[test]
    fn neg_tmss_cred_last_word_of_another_credential() {
        let mut c = honest_case(3, 2, 1);
        let mut vid = c.voter_id();
        vid[31] ^= 0x80;
        c.cred = cred_words(&vid, WEIGHT);
        assert_bus_caught(&[TMSS_CRED], &c);
    }

    /// A credential issued for the public handle, as package v3 sent it: the tuple carries the
    /// private voter_id, never `t`.
    fn credential_for_the_handle() -> Case {
        let mut c = honest_case(3, 2, 2);
        c.cred = cred_words(&c.pkg.voter_id, WEIGHT);
        c
    }

    #[test]
    fn neg_tmss_cred_credential_for_the_handle() {
        assert_rejected(&credential_for_the_handle(), "Lookup");
    }

    #[test]
    fn kill_tmss_cred_credential_for_the_handle_verifies() {
        with_disabled(&[TMSS_CRED], || run(&credential_for_the_handle())).unwrap();
    }

    /// The enrolment secret of another voter: voter_id, the handle and the package follow it,
    /// the credential stays the enrolled voter's.
    #[test]
    fn neg_tmss_cred_secret_of_another_voter() {
        let mut c = honest_case(3, 2, 1);
        let cred = c.cred;
        let r = c.air.vid_row();
        c.sched[r] = voter_id_perm(&[0x5A; 32]);
        c.follow_voter_id(&c.pkg.election_id.clone());
        c.cred = cred;
        assert_bus_caught(&[TMSS_CRED], &c);
    }

    /// T_sponge absorbs another weight than the one T_ballot range-checks and sends.
    fn cred_weight_differs() -> Case {
        let mut c = honest_case(3, 2, 1);
        c.cred = cred_words(&c.voter_id(), WEIGHT + 1);
        c
    }

    #[test]
    fn neg_tmss_cred_weight_differs() {
        assert_rejected(&cred_weight_differs(), "Lookup");
    }

    #[test]
    fn kill_tmss_cred_weight_differs_verifies() {
        with_disabled(&[TMSS_CRED], || run(&cred_weight_differs())).unwrap();
    }

    // --- R-HANDLE ---

    /// The voter_id row's block with `edit`; the handle, the credential and the package follow
    /// the new voter_id, so only the row's limb map is broken.
    fn voter_id_block(edit: impl FnOnce(&mut [u8; RATE_SHAKE256])) -> Case {
        let mut c = honest_case(3, 2, 2);
        let eid = c.pkg.election_id;
        c.edit_block(c.air.vid_row(), edit);
        c.follow_voter_id(&eid);
        c
    }

    /// voter_id hashed as a warden stream (kind 0x04), as the handle (0x07), the next kind, and
    /// with a nonzero fourth header byte.
    #[test]
    fn neg_vid_blk_header_bytes_other() {
        for (at, x) in [(2, 0x04), (2, 0x07), (2, 0x09), (3, 0x01)] {
            assert_caught_by(VID_BLK, &voter_id_block(|b| b[at] = x));
        }
    }

    #[test]
    fn kill_vid_blk_header_of_the_stream_kind_verifies() {
        with_disabled(&[VID_BLK], || run(&voter_id_block(|b| b[2] = 0x04))).unwrap();
    }

    /// A 40-byte secret: the padding moves from byte 36 to 40.
    #[test]
    fn neg_vid_blk_secret_longer() {
        let c = voter_id_block(|b| {
            b[36..40].copy_from_slice(&[0xAA; 4]);
            b[40] = 0x1F;
        });
        assert_caught_by(VID_BLK, &c);
    }

    #[test]
    fn neg_vid_blk_final_padding_bit_cleared() {
        assert_caught_by(VID_BLK, &voter_id_block(|b| b[RATE_SHAKE256 - 1] = 0));
    }

    /// The handle row's block with `edit`; the package carries the handle it gives.
    fn handle_block(edit: impl FnOnce(&mut [u8; RATE_SHAKE256])) -> Case {
        let mut c = honest_case(3, 2, 2);
        c.edit_block(c.air.hdl_row(), edit);
        c
    }

    /// `t` of the same voter and rho in another election.
    fn handle_of_another_election() -> Case {
        let c = handle_block(|b| b[4] ^= 1);
        let mut eid = c.pkg.election_id;
        eid[0] ^= 1;
        let t = ballot::handle::handle(&eid, &c.voter_id(), &c.wit.rho);
        assert_eq!(commitment(&c.sched[c.air.hdl_row()].output), t);
        c
    }

    #[test]
    fn neg_hdl_blk_eid_of_another_election() {
        assert_rejected(&handle_of_another_election(), "OodEvaluationMismatch");
    }

    #[test]
    fn kill_hdl_blk_eid_of_another_election_verifies() {
        with_disabled(&[HDL_BLK], || run(&handle_of_another_election())).unwrap();
    }

    /// The handle hashed with the voter_id kind, another kind and a nonzero fourth header byte.
    #[test]
    fn neg_hdl_blk_header_bytes_other() {
        for (at, x) in [(2, 0x08), (2, 0x04), (3, 0x01)] {
            assert_caught_by(HDL_BLK, &handle_block(|b| b[at] = x));
        }
    }

    #[test]
    fn neg_hdl_blk_final_padding_bit_cleared() {
        assert_caught_by(HDL_BLK, &handle_block(|b| b[RATE_SHAKE256 - 1] = 0));
    }

    /// A nonzero byte in the zero limbs `in[51..67]` after the padding byte: the first and the
    /// last of them.
    #[test]
    fn neg_hdl_blk_nonzero_limb_after_padding() {
        for at in [102, 133] {
            assert_caught_by(HDL_BLK, &handle_block(|b| b[at] = 0x01));
        }
    }

    /// A nonzero capacity input on the voter_id row (`ν`) or the handle row (`ν + 1`): T_tmss
    /// receives the capacity as zero, so `keccak` does not balance. What follows the outputs
    /// (handle, credential, package) is made consistent.
    #[test]
    fn neg_kec_recv_nonzero_capacity_on_the_handle_rows() {
        for row in ["voter_id", "handle"] {
            let mut c = honest_case(3, 2, 2);
            let r = if row == "voter_id" {
                c.air.vid_row()
            } else {
                c.air.hdl_row()
            };
            assert_eq!(r, 3 + usize::from(row == "handle"));
            let mut input = c.sched[r].input;
            input[RATE_LANES + 2] ^= 1;
            c.set_input(r, input);
            if row == "voter_id" {
                c.follow_voter_id(&c.pkg.election_id.clone());
            } else {
                c.recompute_pv();
            }
            assert_bus_caught(&[KEC_RECV, KEC_SEND], &c);
        }
    }

    /// A 104-byte message (rho and 4 more bytes): the padding moves from byte 100 to 104.
    #[test]
    fn neg_hdl_blk_padding_after_rho_moved() {
        let c = handle_block(|b| {
            b[100..104].copy_from_slice(&[0x01; 4]);
            b[104] = 0x1F;
        });
        assert_caught_by(HDL_BLK, &c);
    }

    /// The handle of another voter_id than the one `sk_v` gives (and the credential carries),
    /// byte `at` flipped; the package carries that handle.
    fn handle_of_another_voter_id(at: usize) -> Case {
        let mut c = honest_case(3, 2, 2);
        let mut vid = c.voter_id();
        vid[at] ^= 1;
        let r = c.air.hdl_row();
        c.sched[r] = handle_perm(&c.pkg.election_id, &vid, &c.wit.rho);
        c.rebuild();
        c.recompute_pv();
        c
    }

    #[test]
    fn neg_hdl_vid_handle_of_another_voter_id() {
        assert_rejected(&handle_of_another_voter_id(0), "OodEvaluationMismatch");
    }

    #[test]
    fn kill_hdl_vid_handle_of_another_voter_id_verifies() {
        with_disabled(&[HDL_VID], || run(&handle_of_another_voter_id(0))).unwrap();
    }

    /// voter_id's last byte, the high half of its last limb.
    #[test]
    fn neg_hdl_vid_last_byte_of_another_voter_id() {
        assert_caught_by(HDL_VID, &handle_of_another_voter_id(31));
    }

    /// The public handle's last byte only, the high half of `t`'s last limb; the trace is honest.
    #[test]
    fn neg_hdl_t_last_byte_of_the_handle() {
        let mut c = honest_case(3, 2, 2);
        c.pv[PV_HANDLE + 31] ^= 1;
        assert_caught_by(HDL_T, &c);
    }

    /// The public handle is the voter's handle under another rho; the trace is honest.
    fn handle_of_another_rho() -> Case {
        let mut c = honest_case(3, 2, 2);
        let mut rho = c.wit.rho;
        rho[31] ^= 0x80;
        let t = ballot::handle::handle(&c.pkg.election_id, &c.voter_id(), &rho);
        for (q, &b) in t.iter().enumerate() {
            c.pv[PV_HANDLE + q] = u64::from(b);
        }
        c
    }

    #[test]
    fn neg_hdl_t_handle_of_another_rho() {
        assert_rejected(&handle_of_another_rho(), "OodEvaluationMismatch");
    }

    #[test]
    fn kill_hdl_t_handle_of_another_rho_verifies() {
        with_disabled(&[HDL_T], || run(&handle_of_another_rho())).unwrap();
    }

    /// voter_id is the permutation's output: a forged output limb of the voter_id row, which
    /// the handle, the credential and the package all follow, unbalances `keccak`.
    #[test]
    fn neg_kec_recv_voter_id_output_forged() {
        let mut c = honest_case(3, 2, 1);
        let mut vid = c.voter_id();
        vid[2] ^= 1;
        let r = c.air.hdl_row();
        c.sched[r] = handle_perm(&c.pkg.election_id, &vid, &c.wit.rho);
        c.cred = cred_words(&vid, WEIGHT);
        c.rebuild();
        c.recompute_pv();
        let (col, row) = (c.air.layout().out + 1, c.air.vid_row());
        c.tmss_row(row)[col] = Val::from_u64(u64::from(u16::from_le_bytes([vid[2], vid[3]])));
        assert_bus_caught(&[KEC_RECV, KEC_SEND], &c);
    }
}
