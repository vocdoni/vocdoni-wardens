//! T_zero (README §Constraints): row `i − 1` holds warden `i`'s stream permutation from T_keccak,
//! giving `h_i` and the masks. The carried coefficients `a[l][0..=2(θ−1)]`, with `a[l][0] = 0`,
//! make each `e_{i,l}` mask `Z_l(i)` of one polynomial per lane with `Z_l(0) = 0`.

use ballot::keccak_ref::RATE_SHAKE256;
use ballot::shake_ref::{RATE_LANES, ShakePerm};
use circuit::bus::{KECCAK_BUS, TAG_KECCAK};
use circuit::config::MIN_TABLE_HEIGHT;
use p3_air::{AirBuilder, WindowAccess};
use p3_field::{Field, PrimeCharacteristicRing};
use p3_lookup::{Count, InteractionBuilder};
use p3_matrix::dense::RowMajorMatrix;
use wardens_crypto::{Fp, P, SHAKE_KIND_STREAM, shake_header};

use crate::Val;
use crate::groups;
use crate::native::{NativeError, ZeroParams, ZeroPublic};

pub const ZERO_RECV: &str = "ZERO-RECV";
pub const ZERO_BLK: &str = "ZERO-BLK";
pub const ZERO_CARRY: &str = "ZERO-CARRY";
pub const ZERO_CONST: &str = "ZERO-CONST";
pub const ZERO_MASK: &str = "ZERO-MASK";
pub const ZERO_H: &str = "ZERO-H";

pub const ZERO_HEIGHT: usize = MIN_TABLE_HEIGHT;
/// 16-bit limbs of the 17 rate lanes of a permutation input.
pub const IN_LIMBS: usize = 4 * RATE_LANES;
/// 16-bit limbs of all 25 output lanes.
pub const OUT_LIMBS: usize = 100;
const LANES: usize = 25;
/// First input limb after `H(i) || K_i || ctx` (byte 68).
const PAD_LIMB: usize = 34;
/// First output limb of mask field 0 (byte 32); limbs `0..16` are `h_i`.
const MASK_LIMB: usize = 16;
const HDR0: u16 = u16::from_le_bytes([shake_header(0)[0], shake_header(0)[1]]);

const _: () = assert!(IN_LIMBS == 68 && 2 * RATE_SHAKE256 == 4 * IN_LIMBS);

/// Public values, the ballot v4 layout without the credential's policy digest: eid, `t_d` and
/// nonce as 32 bytes each, then the words of ctx and of the package digest, `e`, `h`.
pub const PV_EID: usize = 0;
pub const PV_HANDLE: usize = 32;
pub const PV_NONCE: usize = 64;
pub const PV_CTX: usize = 96;
pub const PV_PKG_DIGEST: usize = 104;
pub const PV_E: usize = 112;

/// Offset of the `h_1` words.
pub fn pv_h(nu: usize, lanes: usize) -> usize {
    PV_E + nu * lanes
}

/// What fixes input limb `j` of a row (as T_tmss's limb map); each limb has one rule.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Limb {
    Const(u16),
    /// `0x04 + 256·i`, the preprocessed `hdr1`.
    Hdr,
    /// Limb `t` of ctx word `w`, against the public ctx.
    Ctx(usize, usize),
    /// A limb of `K_i`: free, bound only through `e` and `h`.
    Key,
}

/// The rule of input limb `j`: `H(i) || K_i || ctx || 0x1F … 0x80`.
pub(crate) fn limb_rule(j: usize) -> Limb {
    match j {
        0 => Limb::Const(HDR0),
        1 => Limb::Hdr,
        2..18 => Limb::Key,
        18..PAD_LIMB => Limb::Ctx((j - 18) / 2, (j - 18) % 2),
        PAD_LIMB => Limb::Const(0x001F),
        _ if j == IN_LIMBS - 1 => Limb::Const(0x8000),
        _ => Limb::Const(0),
    }
}

/// Main column offsets; `a` is row-major (`[l][k]`, `k ≤ 2(θ − 1)`).
#[derive(Clone, Debug)]
pub struct ZeroLayout {
    pub inp: usize,
    pub out: usize,
    pub a: usize,
    pub width: usize,
    coeffs: usize,
}

impl ZeroLayout {
    pub fn a(&self, l: usize, k: usize) -> usize {
        self.a + l * self.coeffs + k
    }

    /// Output limb `q < 8` of mask field `l`.
    pub fn mask(&self, l: usize, q: usize) -> usize {
        self.out + MASK_LIMB + 8 * l + q
    }
}

/// Preprocessed column offsets: `hash_row` (rows `< ν`), `wsel[ν]` (the row of warden `i`),
/// `hdr1`, `tag0` (`TAG_KECCAK + 64·(i − 1)`), `ipow[k] = i^k`.
#[derive(Clone, Debug)]
pub struct ZeroPreLayout {
    pub hash_row: usize,
    pub wsel: usize,
    pub hdr1: usize,
    pub tag0: usize,
    pub ipow: usize,
    pub width: usize,
}

#[derive(Clone, Debug)]
pub struct ZeroAir {
    nu: u8,
    lanes: u8,
    coeffs: usize,
}

impl ZeroAir {
    pub fn new(params: &ZeroParams) -> Result<Self, NativeError> {
        params.check()?;
        Ok(Self {
            nu: params.nu,
            lanes: params.lanes,
            coeffs: params.degree() + 1,
        })
    }

    /// Keccak permutations: one per warden, permutation `i − 1` for warden `i`.
    pub fn perms(&self) -> usize {
        usize::from(self.nu)
    }

    /// `112 + ν·L + 8ν`.
    pub fn num_public_values(&self) -> usize {
        let nu = usize::from(self.nu);
        pv_h(nu, usize::from(self.lanes)) + 8 * nu
    }

    pub fn layout(&self) -> ZeroLayout {
        let a = IN_LIMBS + OUT_LIMBS;
        ZeroLayout {
            inp: 0,
            out: IN_LIMBS,
            a,
            width: a + usize::from(self.lanes) * self.coeffs,
            coeffs: self.coeffs,
        }
    }

    pub fn pre_layout(&self) -> ZeroPreLayout {
        let nu = usize::from(self.nu);
        ZeroPreLayout {
            hash_row: 0,
            wsel: 1,
            hdr1: 1 + nu,
            tag0: 2 + nu,
            ipow: 3 + nu,
            width: 3 + nu + self.coeffs,
        }
    }

    pub fn preprocessed<F: Field>(&self) -> RowMajorMatrix<F> {
        let p = self.pre_layout();
        let mut m = RowMajorMatrix::new(F::zero_vec(ZERO_HEIGHT * p.width), p.width);
        for (r, row) in m
            .values
            .chunks_exact_mut(p.width)
            .take(self.perms())
            .enumerate()
        {
            let i = r as u8 + 1;
            row[p.hash_row] = F::ONE;
            row[p.wsel + r] = F::ONE;
            row[p.hdr1] = F::from_u32(u32::from(SHAKE_KIND_STREAM) + 256 * u32::from(i));
            row[p.tag0] = F::from_usize(TAG_KECCAK as usize + 64 * r);
            for k in 0..self.coeffs {
                row[p.ipow + k] = F::from_u64(Fp::from(i).pow(k as u64).value());
            }
        }
        m
    }

    pub fn eval<AB: InteractionBuilder>(&self, b: &mut AB) {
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
        let (nu, lanes) = (usize::from(self.nu), usize::from(self.lanes));
        let k = |x: u64| AB::Expr::from_u64(x);
        // Σ_t row[at + t]·2^(16t) over at most 4 limbs, so every constant is below p.
        let limbs = |row: &[AB::Var], at: usize, n: usize| -> AB::Expr {
            (0..n).map(|t| row[at + t].into() * k(1 << (16 * t))).sum()
        };

        if groups::on(ZERO_CARRY) {
            let mut t = b.when_transition();
            for c in l.a..l.width {
                t.assert_eq(next[c], local[c]);
            }
        }
        if groups::on(ZERO_CONST) {
            for lane in 0..lanes {
                b.assert_zero(local[l.a(lane, 0)]);
            }
        }
        // All 50 lane tuples of the row's permutation; the capacity input is the constant 0.
        if groups::on(ZERO_RECV) {
            for lane in 0..LANES {
                let tag = |io: usize| -> AB::Expr {
                    pre[p.tag0].into() + AB::Expr::from_usize(2 * lane + io)
                };
                let input = (0..4).map(|t| {
                    if lane < RATE_LANES {
                        local[l.inp + 4 * lane + t].into()
                    } else {
                        AB::Expr::ZERO
                    }
                });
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
        if groups::on(ZERO_BLK) {
            let mut g = b.when(pre[p.hash_row]);
            for j in 0..IN_LIMBS {
                let x: AB::Expr = local[l.inp + j].into();
                match limb_rule(j) {
                    Limb::Const(c) => g.assert_zero(x - k(c.into())),
                    Limb::Hdr => g.assert_zero(x - pre[p.hdr1].into()),
                    Limb::Ctx(w, 0) => {
                        g.assert_zero(limbs(&local, l.inp + j, 2) - pv[PV_CTX + w].into());
                    }
                    Limb::Ctx(..) | Limb::Key => {}
                }
            }
        }
        // `e = Z_l(i) + mask`: the eight 16-bit limbs of the field's u128 are reduced mod p by
        // the constants `2^(16q) mod p`.
        if groups::on(ZERO_MASK) {
            let mut g = b.when(pre[p.hash_row]);
            for lane in 0..lanes {
                let public: AB::Expr = (0..nu)
                    .map(|i| pre[p.wsel + i].into() * pv[PV_E + i * lanes + lane].into())
                    .sum();
                let share: AB::Expr = (0..self.coeffs)
                    .map(|j| local[l.a(lane, j)].into() * pre[p.ipow + j].into())
                    .sum();
                let mask: AB::Expr = (0..8)
                    .map(|q| local[l.mask(lane, q)].into() * k(pow2(16 * q)))
                    .sum();
                g.assert_eq(public, share + mask);
            }
        }
        if groups::on(ZERO_H) {
            let h0 = pv_h(nu, lanes);
            let mut g = b.when(pre[p.hash_row]);
            for w in 0..8 {
                let public: AB::Expr = (0..nu)
                    .map(|i| pre[p.wsel + i].into() * pv[h0 + 8 * i + w].into())
                    .sum();
                g.assert_eq(limbs(&local, l.out + 2 * w, 2), public);
            }
        }
    }
}

/// `2^k mod p` for `k < 128`.
pub(crate) fn pow2(k: usize) -> u64 {
    ((1u128 << k) % u128::from(P)) as u64
}

/// 16-bit limb `j` of a Keccak state, lanes little-endian.
pub(crate) fn state_limb(state: &[u64; 25], j: usize) -> u64 {
    (state[j / 4] >> (16 * (j % 4))) & 0xFFFF
}

fn words(b: &[u8; 32]) -> impl Iterator<Item = Val> + '_ {
    b.as_chunks::<4>()
        .0
        .iter()
        .map(|w| Val::from_u32(u32::from_le_bytes(*w)))
}

/// The public values, in the order of `PV_*`.
pub fn public_values(p: &ZeroPublic) -> Vec<Val> {
    let mut pv = Vec::new();
    for bytes in [&p.eid, &p.t, &p.nonce] {
        pv.extend(bytes.iter().map(|&x| Val::from_u8(x)));
    }
    pv.extend(words(&p.ctx));
    pv.extend(words(&p.digest));
    pv.extend(p.e.iter().map(|&x| Val::from_u64(x)));
    for h in &p.h {
        pv.extend(words(h));
    }
    pv
}

/// Full-width T_zero trace (ring columns zero): row `r` holds `sched[r]`, every row the
/// coefficients `coeffs[l]` (`a[l][0]` included); no check.
pub fn fill_zero(
    air: &ZeroAir,
    sched: &[ShakePerm],
    coeffs: &[Vec<u64>],
    ring: usize,
) -> RowMajorMatrix<Val> {
    let l = air.layout();
    let width = l.width + ring;
    let mut t = RowMajorMatrix::new(Val::zero_vec(ZERO_HEIGHT * width), width);
    for (r, row) in t.values.chunks_exact_mut(width).enumerate() {
        for (lane, c) in coeffs.iter().enumerate().take(usize::from(air.lanes)) {
            for (j, &x) in c.iter().enumerate().take(air.coeffs) {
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
    t
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The limb map rebuilds `shake_ref::rate_block`, as T_tmss's does.
    #[test]
    fn limb_rules_match_the_rate_block() {
        let (key, ctx) = ([0xA5u8; 32], [0x3Cu8; 32]);
        let perm = ShakePerm::of_block(9, &ballot::shake_ref::rate_block(9, &key, &ctx));
        let half = |b: &[u8; 32], q: usize| u64::from(b[2 * q]) | u64::from(b[2 * q + 1]) << 8;
        for j in 0..IN_LIMBS {
            let want = match limb_rule(j) {
                Limb::Const(c) => u64::from(c),
                Limb::Hdr => u64::from(SHAKE_KIND_STREAM) + 256 * 9,
                Limb::Ctx(w, t) => half(&ctx, 2 * w + t),
                Limb::Key => half(&key, j - 2),
            };
            assert_eq!(state_limb(&perm.input, j), want, "limb {j}");
        }
    }
}
