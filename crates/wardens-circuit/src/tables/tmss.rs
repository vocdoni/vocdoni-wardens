//! T_tmss (STATEMENT.md §R-SHA, §R-MASK, §R-COM, §R-CRED): rows `2(i−1)`, `2(i−1)+1` hold warden
//! `i`'s mask and commitment permutations, received from T_keccak under verifier-fixed tags. Row 0
//! takes the lanes and weight from T_ballot and sends voter_id and the weight to T_sponge (`cred`).

use ballot::keccak_ref::RATE_SHAKE256;
use ballot::public::{PV_CTX, PV_E, PV_VOTER_ID, num_public_values, pv_h};
use ballot::shake_ref::{RATE_LANES, ShakeKind, ShakePerm, shake_schedule};
use p3_air::{AirBuilder, WindowAccess};
use p3_field::{Field, PrimeCharacteristicRing};
use p3_lookup::{Count, InteractionBuilder};
use p3_matrix::dense::RowMajorMatrix;
use wardens_crypto::{Fp, P, eval_poly};
use wardens_protocol::package::{Package, PackageWitness};
use wardens_protocol::params::MAX_NU;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::blind::RING_MAIN;
use crate::bus::{BALLOT_OUT_BUS, CRED_BUS, KECCAK_BUS, TAG_BALLOT, TAG_CRED, TAG_KECCAK};
use crate::config::{MIN_TABLE_HEIGHT, Val};
use crate::groups;
use crate::tables::sponge::SPONGE_PERMS;

pub const TMSS_CARRY: &str = "TMSS-CARRY";
pub const TMSS_BALLOT: &str = "TMSS-BALLOT";
pub const KEC_RECV: &str = "KEC-RECV";
pub const TMSS_BLK: &str = "TMSS-BLK";
pub const TMSS_KEY: &str = "TMSS-KEY";
pub const SHA_EVAL: &str = "SHA-EVAL";
pub const MASK_E: &str = "MASK-E";
pub const COM_CANON: &str = "COM-CANON";
pub const COM_H: &str = "COM-H";
pub const TMSS_CRED: &str = "TMSS-CRED";

pub const TMSS_HEIGHT: usize = MIN_TABLE_HEIGHT;
/// The ballot policy has at most 8 fields, hence at most 8 lanes.
pub const MAX_LANES: u8 = 8;
/// 16-bit limbs of the 17 rate lanes of a permutation input.
pub const IN_LIMBS: usize = 4 * RATE_LANES;
/// 16-bit limbs of all 25 output lanes.
pub const OUT_LIMBS: usize = 100;
/// Keccak lanes of a permutation.
const LANES: usize = 25;
/// First limb of the shares (byte 68).
const SHARE_LIMB: usize = 34;
/// `2^32 − 1`, the high half of the only non-canonical 64-bit encodings (`s + p`).
const HI_MAX: u64 = u32::MAX as u64;

const _: () = assert!(IN_LIMBS == 68 && 2 * RATE_SHAKE256 == 4 * IN_LIMBS);

/// Keccak permutation index of warden `i`'s mask or commitment (§Keccak permutation map).
pub const fn tmss_perm(warden: u8, kind: ShakeKind) -> usize {
    let commit = match kind {
        ShakeKind::Mask => 0,
        ShakeKind::Commit => 1,
    };
    SPONGE_PERMS + 2 * (warden as usize).saturating_sub(1) + commit
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum TmssError {
    #[error("unsupported warden, threshold or lane count")]
    Policy,
    #[error("witness dimensions do not match the statement")]
    Shape,
    #[error("permutation schedule does not match the statement")]
    Schedule,
}

/// What fixes input limb `j` of a row (STATEMENT.md §R-SHA limb map); each limb has one rule.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Limb {
    /// A constant (`TMSS-BLK`).
    Const(u16),
    /// `kind + 256·i`, the preprocessed `hdr1` (`TMSS-BLK`).
    Hdr,
    /// Limb `t` (0 low, 1 high) of ctx word `w`, against `pv[PV_CTX + w]` (`TMSS-BLK`).
    Ctx(usize, usize),
    /// Limb `q` of `K_i`, equal on both rows of a warden (`TMSS-KEY`).
    Key(usize),
    /// Limb `t` of share `l` (`SHA-EVAL`, `COM-CANON`, read by `MASK-E`).
    Share(usize, usize),
}

/// The rule of input limb `j` of a `kind` row: `H(kind, i) || K_i || ctx || shares || 0x1F … 0x80`.
pub(crate) fn limb_rule(kind: ShakeKind, j: usize, lanes: usize) -> Limb {
    let pad = SHARE_LIMB + 4 * if kind == ShakeKind::Commit { lanes } else { 0 };
    match j {
        0 => Limb::Const(0x0176),
        1 => Limb::Hdr,
        2..18 => Limb::Key(j - 2),
        18..SHARE_LIMB => Limb::Ctx((j - 18) / 2, (j - 18) % 2),
        _ if j < pad => Limb::Share((j - SHARE_LIMB) / 4, (j - SHARE_LIMB) % 4),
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
    pub cinv: usize,
    pub width: usize,
    theta: usize,
}

impl TmssLayout {
    pub fn a(&self, l: usize, k: usize) -> usize {
        self.a + l * self.theta + k
    }
}

/// Preprocessed column offsets of T_tmss.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TmssPreLayout {
    pub hash_row: usize,
    pub mrow: usize,
    pub crow: usize,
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

/// The TMSS table of one statement.
#[derive(Clone, Debug)]
pub struct TmssAir {
    nu: u8,
    theta: u8,
    lanes: u8,
}

impl TmssAir {
    pub fn new(nu: u8, theta: u8, lanes: u8) -> Result<Self, TmssError> {
        if !(1..=MAX_NU).contains(&nu)
            || !(1..=nu).contains(&theta)
            || !(1..=MAX_LANES).contains(&lanes)
            || 2 * usize::from(nu) > TMSS_HEIGHT
        {
            return Err(TmssError::Policy);
        }
        Ok(Self { nu, theta, lanes })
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

    /// Keccak permutations T_tmss receives: `2ν`, from index `SPONGE_PERMS` on.
    pub fn perms(&self) -> usize {
        2 * usize::from(self.nu)
    }

    /// `120 + ν·L + 8ν`.
    pub fn num_public_values(&self) -> usize {
        num_public_values(usize::from(self.nu), usize::from(self.lanes))
    }

    /// Warden and kind of row `r`, `None` on unused rows.
    pub fn row(&self, r: usize) -> Option<(u8, ShakeKind)> {
        let warden = u8::try_from(r / 2 + 1).ok()?;
        let kind = if r.is_multiple_of(2) {
            ShakeKind::Mask
        } else {
            ShakeKind::Commit
        };
        (r < self.perms()).then_some((warden, kind))
    }

    pub fn layout(&self) -> TmssLayout {
        let (l, theta) = (usize::from(self.lanes), usize::from(self.theta));
        let mut take = allocator();
        TmssLayout {
            inp: take(IN_LIMBS),
            out: take(OUT_LIMBS),
            weight: take(1),
            a: take(l * theta),
            cinv: take(l),
            width: take(0),
            theta,
        }
    }

    pub fn pre_layout(&self) -> TmssPreLayout {
        let mut take = allocator();
        TmssPreLayout {
            hash_row: take(1),
            mrow: take(1),
            crow: take(1),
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
            let Some((i, kind)) = self.row(r) else {
                continue;
            };
            row[p.hash_row] = F::ONE;
            row[p.mrow] = F::from_bool(kind == ShakeKind::Mask);
            row[p.crow] = F::from_bool(kind == ShakeKind::Commit);
            row[p.wsel + usize::from(i) - 1] = F::ONE;
            row[p.hdr1] = F::from_u32(u32::from(kind.byte()) + 256 * u32::from(i));
            row[p.tag0] = F::from_usize(TAG_KECCAK as usize + 64 * tmss_perm(i, kind));
            if kind == ShakeKind::Commit {
                let x = Fp::from(i);
                for k in 0..usize::from(self.theta) {
                    row[p.ipow + k] = F::from_u64(x.pow(k as u64).value());
                }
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
        let share = |row: &[AB::Var], lane: usize| limbs(row, l.inp + SHARE_LIMB + 4 * lane, 4);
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
        if groups::on(TMSS_BLK) {
            let zero = |rule: Limb, j: usize| -> Option<AB::Expr> {
                let x: AB::Expr = local[l.inp + j].into();
                match rule {
                    Limb::Const(c) => Some(x - k(c.into())),
                    Limb::Hdr => Some(x - pre[p.hdr1].into()),
                    Limb::Ctx(w, 0) => Some(limbs(&local, l.inp + j, 2) - pv[PV_CTX + w].into()),
                    _ => None,
                }
            };
            for j in 0..IN_LIMBS {
                let m = limb_rule(ShakeKind::Mask, j, lanes);
                let c = limb_rule(ShakeKind::Commit, j, lanes);
                let gated = if m == c {
                    vec![(p.hash_row, m)]
                } else {
                    vec![(p.mrow, m), (p.crow, c)]
                };
                for (sel, rule) in gated {
                    if let Some(z) = zero(rule, j) {
                        b.when(pre[sel]).assert_zero(z);
                    }
                }
            }
        }
        // The mask row is followed by the commitment row of the same warden.
        if groups::on(TMSS_KEY) {
            let mut g = b.when(pre[p.mrow]);
            for j in 0..IN_LIMBS {
                if matches!(limb_rule(ShakeKind::Mask, j, lanes), Limb::Key(_)) {
                    g.assert_eq(next[l.inp + j], local[l.inp + j]);
                }
            }
        }
        if groups::on(SHA_EVAL) {
            let mut g = b.when(pre[p.crow]);
            for lane in 0..lanes {
                let eval: AB::Expr = (0..theta)
                    .map(|j| local[l.a(lane, j)].into() * pre[p.ipow + j].into())
                    .sum();
                g.assert_eq(share(&local, lane), eval);
            }
        }
        // `e = s + mask`: the shares are on the next (commitment) row; output lanes 2l, 2l+1
        // are a u128, reduced mod p by the constants `2^(16k) mod p`.
        if groups::on(MASK_E) {
            let mut g = b.when(pre[p.mrow]);
            for lane in 0..lanes {
                let public: AB::Expr = (0..nu)
                    .map(|i| pre[p.wsel + i].into() * pv[PV_E + i * lanes + lane].into())
                    .sum();
                let mask: AB::Expr = (0..8)
                    .map(|q| local[l.out + 8 * lane + q].into() * k(pow2(16 * q)))
                    .sum();
                g.assert_eq(public, share(&next, lane) + mask);
            }
        }
        // Ungated: gating would make it degree 4. Mask and unused rows have `hi ≠ 2^32 − 1`.
        if groups::on(COM_CANON) {
            for lane in 0..lanes {
                let at = l.inp + SHARE_LIMB + 4 * lane;
                let (lo, hi) = (limbs(&local, at, 2), limbs(&local, at + 2, 2));
                let d = hi - k(HI_MAX);
                let z = AB::Expr::ONE - d.clone() * local[l.cinv + lane].into();
                b.assert_zero(d * z.clone());
                b.assert_zero(z * lo);
            }
        }
        if groups::on(COM_H) {
            let h0 = pv_h(nu, lanes);
            let mut g = b.when(pre[p.crow]);
            for w in 0..8 {
                let public: AB::Expr = (0..nu)
                    .map(|i| pre[p.wsel + i].into() * pv[h0 + 8 * i + w].into())
                    .sum();
                g.assert_eq(limbs(&local, l.out + 2 * w, 2), public);
            }
        }
        // Row 0 only: the public voter_id words and the weight T_ballot range-checked.
        if groups::on(TMSS_CRED) {
            let send = || Count::bounded(pre[p.ballot_row].into(), 1);
            for w in 0..8 {
                let word: AB::Expr = (0..4)
                    .map(|t| pv[PV_VOTER_ID + 4 * w + t].into() * k(1 << (8 * t)))
                    .sum();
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

/// The permutations of the statement in T_tmss row order, after checking the witness shape;
/// ctx comes from the package's public fields.
pub fn tmss_schedule(
    air: &TmssAir,
    pkg: &Package,
    w: &TmssWitness,
) -> Result<Vec<ShakePerm>, TmssError> {
    w.check(air)?;
    let sched = shake_schedule(
        &pkg.election_id,
        &pkg.voter_id,
        &pkg.nonce,
        &w.keys,
        &w.shares,
    )
    .map_err(|_| TmssError::Shape)?;
    check_schedule(air, &sched)?;
    Ok(sched)
}

fn check_schedule(air: &TmssAir, sched: &[ShakePerm]) -> Result<(), TmssError> {
    let same = sched.len() == air.perms()
        && (sched.iter().enumerate()).all(|(r, s)| air.row(r) == Some((s.warden, s.kind)));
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
        for lane in 0..lanes {
            let at = l.inp + SHARE_LIMB + 4 * lane + 2;
            let hi = row[at] + row[at + 1] * Val::from_u64(1 << 16);
            row[l.cinv + lane] = (hi - Val::from_u64(HI_MAX))
                .try_inverse()
                .unwrap_or(Val::ZERO);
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

    pub(crate) fn honest_case(nu: u8, theta: u8, lanes: u8) -> Case {
        let (mode, max_weight) = mode_for(lanes);
        let f = fixture(nu, theta, mode, max_weight, 4, 1);
        assert_eq!(f.policy.packing().lanes, lanes);
        let votes = &[3, 0, 15, 7, 1, 2, 9, 4][..usize::from(mode.num_fields)];
        let seed = u64::from(nu) << 16 | u64::from(theta) << 8 | u64::from(lanes);
        let (_, pkg, witness) = f.ballot(0, votes, WEIGHT, &mut StdRng::seed_from_u64(seed));
        let wit = TmssWitness::from_package(&witness, nu, WEIGHT);
        let air = TmssAir::new(nu, theta, lanes).unwrap();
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
            wit,
            sched,
            pv: public_values(&f.policy, &pkg).unwrap(),
            cred: cred_words(&pkg.voter_id, WEIGHT),
            pkg,
        };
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

        pub fn row_of(&self, warden: u8, kind: ShakeKind) -> usize {
            tmss_perm(warden, kind) - SPONGE_PERMS
        }

        /// T_keccak's inputs: zero states for the ML-DSA slots (not exported), then T_tmss's.
        pub fn keccak_inputs(&self) -> Vec<[u64; 25]> {
            let mut inputs = vec![[0u64; 25]; SPONGE_PERMS];
            inputs.extend(self.sched.iter().map(|s| s.input));
            inputs
        }

        /// The schedule of other inputs (same shape), for splicing rows into `sched`.
        pub fn schedule_of(
            &self,
            nonce: &[u8; 32],
            keys: &[[u8; 32]],
            shares: &[Vec<u64>],
        ) -> Vec<ShakePerm> {
            shake_schedule(
                &self.pkg.election_id,
                &self.pkg.voter_id,
                nonce,
                keys,
                shares,
            )
            .unwrap()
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

        /// The attacker's statement for `wit`: schedule, traces, e, h (pv ctx stays honest).
        pub fn reprove_inputs(&mut self) {
            self.sched = self.schedule_of(&self.pkg.nonce, &self.wit.keys, &self.wit.shares);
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
            let s = &self.sched[r];
            self.sched[r] = ShakePerm {
                warden: s.warden,
                kind: s.kind,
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

        /// e and h as the trace's constraints compute them (the attacker's package).
        pub fn recompute_pv(&mut self) {
            let l = self.air.layout();
            let (nu, lanes) = (usize::from(self.air.nu), self.lanes());
            let h0 = pv_h(nu, lanes);
            let limbs = |c: &Self, r: usize, at: usize, n: usize| -> Val {
                (0..n)
                    .map(|t| Val::from_u64(c.get(r, at + t)) * Val::from_u64(1 << (16 * t)))
                    .sum()
            };
            for r in 0..self.air.perms() {
                let Some((i, kind)) = self.air.row(r) else {
                    continue;
                };
                let i = usize::from(i) - 1;
                match kind {
                    ShakeKind::Mask => {
                        for lane in 0..lanes {
                            let s = limbs(self, r + 1, l.inp + SHARE_LIMB + 4 * lane, 4);
                            let mask: Val = (0..8)
                                .map(|q| {
                                    Val::from_u64(self.get(r, l.out + 8 * lane + q))
                                        * Val::from_u64(pow2(16 * q))
                                })
                                .sum();
                            self.pv[PV_E + i * lanes + lane] = (s + mask).as_canonical_u64();
                        }
                    }
                    ShakeKind::Commit => {
                        for w in 0..8 {
                            let h = limbs(self, r, l.out + 2 * w, 2);
                            self.pv[h0 + 8 * i + w] = h.as_canonical_u64();
                        }
                    }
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
    fn honest_nu5_theta3_l8() {
        run(&honest_case(5, 3, 8)).unwrap();
    }

    #[test]
    fn honest_nu16_theta16_l8() {
        run(&honest_case(16, 16, 8)).unwrap();
    }

    #[test]
    fn constraint_degree_and_interactions() {
        for (nu, theta, lanes) in [(16, 16, 8), (1, 1, 1), (5, 3, 5)] {
            let t = Table::Tmss(TmssAir::new(nu, theta, lanes).unwrap());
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
                TmssAir::new(nu, theta, lanes).err(),
                Some(TmssError::Policy),
                "{nu} {theta} {lanes}"
            );
        }
        assert_eq!(TmssAir::new(16, 16, 8).unwrap().perms(), 32);
    }

    /// Each limb's rule rebuilds the block `shake_ref::rate_block` absorbs, on both rows.
    #[test]
    fn every_input_limb_has_exactly_one_rule() {
        let (key, ctx) = ([0xA5u8; 32], [0x3Cu8; 32]);
        for lanes in 1..=usize::from(MAX_LANES) {
            let shares: Vec<u64> = (0..lanes as u64)
                .map(|l| 0x0102_0304_0506_0708 + l)
                .collect();
            for kind in [ShakeKind::Mask, ShakeKind::Commit] {
                let s = if kind == ShakeKind::Mask {
                    &[][..]
                } else {
                    &shares[..]
                };
                let block = rate_block(kind, 9, &key, &ctx, s).unwrap();
                let (mut keys, mut ctxs, mut shr) = (0, 0, 0);
                for j in 0..IN_LIMBS {
                    let got = u64::from(u16::from_le_bytes([block[2 * j], block[2 * j + 1]]));
                    let half =
                        |b: &[u8; 32], q: usize| u64::from(b[2 * q]) | u64::from(b[2 * q + 1]) << 8;
                    let want = match limb_rule(kind, j, lanes) {
                        Limb::Const(c) => u64::from(c),
                        Limb::Hdr => u64::from(kind.byte()) + 256 * 9,
                        Limb::Key(q) => {
                            keys += 1;
                            half(&key, q)
                        }
                        Limb::Ctx(w, t) => {
                            ctxs += 1;
                            half(&ctx, 2 * w + t)
                        }
                        Limb::Share(l, t) => {
                            shr += 1;
                            (shares[l] >> (16 * t)) & 0xFFFF
                        }
                    };
                    assert_eq!(got, want, "{kind:?} lanes {lanes} limb {j}");
                }
                assert_eq!((keys, ctxs), (16, 16));
                assert_eq!(
                    shr,
                    if kind == ShakeKind::Mask {
                        0
                    } else {
                        4 * lanes
                    }
                );
            }
        }
    }

    /// `tag0` is the permutation index of the row's warden and kind; tags are unique.
    #[test]
    fn preprocessed_rows_follow_the_permutation_map() {
        for (nu, theta) in [(16u8, 16u8), (3, 2)] {
            let a = TmssAir::new(nu, theta, 2).unwrap();
            let p = a.pre_layout();
            let m = a.preprocessed::<Val>();
            let cell = |r: usize, c: usize| m.values[r * p.width + c].as_canonical_u64();
            let mut tags = std::collections::BTreeSet::new();
            for r in 0..TMSS_HEIGHT {
                let used = r < 2 * usize::from(nu);
                assert_eq!(cell(r, p.hash_row), u64::from(used));
                assert_eq!(cell(r, p.ballot_row), u64::from(r == 0));
                assert_eq!(cell(r, p.mrow) + cell(r, p.crow), u64::from(used));
                let wsel: u64 = (0..usize::from(nu)).map(|i| cell(r, p.wsel + i)).sum();
                assert_eq!(wsel, u64::from(used));
                let Some((i, kind)) = a.row(r) else { continue };
                assert_eq!(cell(r, p.wsel + usize::from(i) - 1), 1);
                assert_eq!(cell(r, p.crow), u64::from(kind == ShakeKind::Commit));
                assert_eq!(cell(r, p.hdr1), u64::from(kind.byte()) + 256 * u64::from(i));
                let tag = cell(r, p.tag0);
                assert_eq!(tag, u64::from(TAG_KECCAK) + 64 * (10 + r as u64));
                assert_eq!(tag, u64::from(TAG_KECCAK) + 64 * tmss_perm(i, kind) as u64);
                assert!(tags.insert(tag));
            }
        }
    }

    #[test]
    fn schedule_and_trace_refuse_other_shapes() {
        let c = honest_case(3, 2, 2);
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
        let mut sched = c.sched.clone();
        sched.swap(0, 1);
        assert_eq!(
            tmss_trace(&c.air, &sched, &c.wit).err(),
            Some(TmssError::Schedule)
        );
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

    // --- R-SHA: Shamir evaluation and carried values ---

    /// The paper's attack: shares shifted by `δ_i = g(i)` with `deg g = θ − 1`, while the
    /// coefficients stay; `g(0) = 1` would move the vote. e and h are recomputed honestly.
    fn delta_attack(g0: u64) -> Case {
        let mut c = honest_case(5, 3, 2);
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
        let mut c = honest_case(3, 2, 2);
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
        let mut c = honest_case(3, 2, 1);
        c.wit.shares[2][0] =
            (Fp::from_canonical(c.wit.shares[2][0]).unwrap() + Fp::from(1u8)).value();
        c.reprove_inputs();
        assert_caught_by(SHA_EVAL, &c);
    }

    /// A consistent sharing of `lane_0 + 1`.
    fn ballot_lane_differs() -> Case {
        let mut c = honest_case(3, 2, 2);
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
        let mut c = honest_case(3, 2, 1);
        let mut coeffs = c.wit.coeffs.clone();
        coeffs[0][1] = (Fp::from_canonical(coeffs[0][1]).unwrap() + Fp::from(1u8)).value();
        c.wit.shares[1] = c.shares_of(&coeffs)[1].clone();
        c.reprove_inputs();
        let col = c.air.layout().a(0, 1);
        for r in [c.row_of(2, ShakeKind::Mask), c.row_of(2, ShakeKind::Commit)] {
            c.tmss_row(r)[col] = Val::from_u64(coeffs[0][1]);
        }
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

    /// Warden 1's mask block under `K` and its commitment block under `K'`, e and h recomputed.
    fn blocks_with_different_keys() -> Case {
        let mut c = honest_case(3, 2, 2);
        let mut keys = c.wit.keys.clone();
        keys[0][5] ^= 0x40;
        let other = c.schedule_of(&c.pkg.nonce, &keys, &c.wit.shares);
        let r = c.row_of(1, ShakeKind::Commit);
        c.sched[r] = other[r].clone();
        c.rebuild();
        c.recompute_pv();
        c
    }

    #[test]
    fn neg_tmss_key_blocks_with_different_keys() {
        assert_rejected(&blocks_with_different_keys(), "OodEvaluationMismatch");
    }

    #[test]
    fn kill_tmss_key_blocks_with_different_keys_verifies() {
        with_disabled(&[TMSS_KEY], || run(&blocks_with_different_keys())).unwrap();
    }

    /// Warden 1's mask row absorbs the commitment header and its commitment row the mask header.
    fn header_kind_swapped() -> Case {
        let mut c = honest_case(3, 2, 2);
        for (kind, other) in [
            (ShakeKind::Mask, ShakeKind::Commit),
            (ShakeKind::Commit, ShakeKind::Mask),
        ] {
            let r = c.row_of(1, kind);
            c.edit_block(r, |b| b[2] = other.byte());
        }
        c
    }

    #[test]
    fn neg_tmss_blk_header_kind_swapped() {
        assert_rejected(&header_kind_swapped(), "OodEvaluationMismatch");
    }

    #[test]
    fn kill_tmss_blk_header_kind_swapped_verifies() {
        with_disabled(&[TMSS_BLK], || run(&header_kind_swapped())).unwrap();
    }

    /// Warden 2's mask and commitment hashed with index 3.
    #[test]
    fn neg_tmss_blk_header_index_other() {
        let mut c = honest_case(3, 2, 2);
        for kind in [ShakeKind::Mask, ShakeKind::Commit] {
            let r = c.row_of(2, kind);
            c.edit_block(r, |b| b[3] = 3);
        }
        assert_caught_by(TMSS_BLK, &c);
    }

    /// Every block absorbs the ctx of another nonce; e and h follow, `pv` ctx is the package's.
    fn ctx_of_another_nonce() -> Case {
        let mut c = honest_case(3, 2, 2);
        let mut nonce = c.pkg.nonce;
        nonce[0] ^= 0x80;
        let sched = c.schedule_of(&nonce, &c.wit.keys, &c.wit.shares);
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
        let r = c.row_of(2, ShakeKind::Mask);
        c.edit_block(r, |b| b[68] = 0x1E);
        assert_caught_by(TMSS_BLK, &c);
    }

    #[test]
    fn neg_tmss_blk_commitment_padding_1e() {
        let mut c = honest_case(3, 2, 2);
        let r = c.row_of(3, ShakeKind::Commit);
        c.edit_block(r, |b| b[68 + 16] = 0x1E);
        assert_caught_by(TMSS_BLK, &c);
    }

    #[test]
    fn neg_tmss_blk_final_padding_bit_cleared() {
        let mut c = honest_case(3, 2, 8);
        let r = c.row_of(1, ShakeKind::Commit);
        c.edit_block(r, |b| b[RATE_SHAKE256 - 1] = 0);
        assert_caught_by(TMSS_BLK, &c);
    }

    #[test]
    fn neg_tmss_blk_unused_limb_nonzero() {
        let mut c = honest_case(3, 2, 2);
        let r = c.row_of(1, ShakeKind::Commit);
        c.edit_block(r, |b| b[100] = 1);
        assert_caught_by(TMSS_BLK, &c);
    }

    // --- KEC-RECV ---

    /// Input lane 20 (capacity) is 1 in T_keccak; T_tmss's rate limbs and output follow.
    fn capacity_lane_nonzero() -> Case {
        let mut c = honest_case(3, 2, 2);
        let r = c.row_of(2, ShakeKind::Commit);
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

    /// T_keccak proves two of T_tmss's permutations in swapped slots; T_tmss is honest.
    fn keccak_slots_swapped(a: (u8, ShakeKind), b: (u8, ShakeKind)) -> Case {
        let mut c = honest_case(3, 2, 2);
        let mut inputs = c.keccak_inputs();
        inputs.swap(tmss_perm(a.0, a.1), tmss_perm(b.0, b.1));
        c.keccak = fill_keccak(&inputs, c.kec.height());
        c
    }

    #[test]
    fn neg_kec_recv_mask_from_other_warden() {
        let c = keccak_slots_swapped((1, ShakeKind::Mask), (2, ShakeKind::Mask));
        assert_bus_caught(&[KEC_RECV, KEC_SEND], &c);
    }

    #[test]
    fn neg_kec_recv_mask_from_commitment_perm() {
        let c = keccak_slots_swapped((2, ShakeKind::Mask), (2, ShakeKind::Commit));
        assert_bus_caught(&[KEC_RECV, KEC_SEND], &c);
    }

    /// T_tmss's output limbs of one row differ from the permutation T_keccak proves.
    #[test]
    fn neg_kec_recv_output_limb_forged() {
        let mut c = honest_case(3, 2, 2);
        let r = c.row_of(1, ShakeKind::Mask);
        let col = c.air.layout().out + 3;
        let x = c.get(r, col) ^ 1;
        c.tmss_row(r)[col] = Val::from_u64(x);
        c.recompute_pv();
        assert_bus_caught(&[KEC_RECV, KEC_SEND], &c);
    }

    // --- R-COM canonicity and h, R-MASK e ---

    /// `s + p` has the same field value as `s` but other bytes: hashed into h, accepted by
    /// SHA-EVAL and MASK-E, refused only by COM-CANON.
    fn share_plus_p() -> Case {
        let mut c = honest_case(3, 2, 1);
        // f(1) = a_0 + a_1 = 5.
        let a0 = Fp::from_canonical(c.wit.coeffs[0][0]).unwrap();
        c.wit.coeffs[0][1] = (Fp::from(5u8) - a0).value();
        c.wit.shares = c.shares_of(&c.wit.coeffs.clone());
        assert_eq!(c.wit.shares[0][0], 5);
        c.reprove_inputs();
        run(&c).unwrap();
        c.wit.shares[0][0] = 5 + P;
        c.reprove_inputs();
        c
    }

    #[test]
    fn neg_com_canon_share_plus_p() {
        assert_rejected(&share_plus_p(), "OodEvaluationMismatch");
    }

    #[test]
    fn kill_com_canon_share_plus_p_verifies() {
        with_disabled(&[COM_CANON], || run(&share_plus_p())).unwrap();
    }

    /// The package's e uses only the low 64 bits of the mask's u128.
    fn high_bits_dropped() -> Case {
        let mut c = honest_case(5, 3, 2);
        let (i, l) = (2usize, 1usize);
        let r = c.row_of(i as u8 + 1, ShakeKind::Mask);
        let low = Fp::from_u64_reduced(c.sched[r].output[2 * l]);
        let s = Fp::from_canonical(c.wit.shares[i][l]).unwrap();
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

    /// Warden 2 uses `K_1` (both blocks, so TMSS-KEY holds) or a wrong key against the honest
    /// package: e_2 and h_2 differ.
    #[test]
    fn neg_mask_e_key_of_another_warden_or_wrong_key() {
        for key in [0usize, 1] {
            let mut c = honest_case(3, 2, 2);
            c.wit.keys[1] = c.wit.keys[0];
            c.wit.keys[1][31] ^= key as u8;
            c.sched = c.schedule_of(&c.pkg.nonce, &c.wit.keys, &c.wit.shares);
            c.rebuild();
            assert_caught_by_all(&[MASK_E, COM_H], &c);
        }
    }

    // --- R-CRED ---

    /// T_sponge absorbs the voter_id of another credential; T_tmss sends the package's.
    #[test]
    fn neg_tmss_cred_voter_id_of_another_credential() {
        let mut c = honest_case(3, 2, 1);
        let mut vid = c.pkg.voter_id;
        vid[9] ^= 1;
        c.cred = cred_words(&vid, WEIGHT);
        assert_bus_caught(&[TMSS_CRED], &c);
    }

    /// T_sponge absorbs another weight than the one T_ballot range-checks and sends.
    fn cred_weight_differs() -> Case {
        let mut c = honest_case(3, 2, 1);
        c.cred = cred_words(&c.pkg.voter_id, WEIGHT + 1);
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
}
