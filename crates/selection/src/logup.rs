//! The cross-chunk LogUp (README §Chunks): challenges derived from every round-1 commitment, the
//! fingerprints of the two global buses, and the `F_{p^2}` arithmetic the tables do in base
//! columns. Each message adds `count / (γ − Σ_i α^i·f_i)`, with `f_0` the bus id.

use circuit::config::Challenge;
use p3_air::AirBuilder;
use p3_field::{BasedVectorSpace, Field, PrimeCharacteristicRing};

use crate::Val;
use crate::native::reduce16;

pub const BUS_PERM: u64 = 1;
pub const BUS_CENSUS: u64 = 2;
/// `(bus, w_0..w_7, ord, dummy, b)`.
pub const PERM_FIELDS: usize = 12;
/// `(bus, w_0..w_7, dummy)`.
pub const CENSUS_FIELDS: usize = 10;
/// Public values: `α^1..α^11`, then `γ`, two base coordinates each.
pub const PV_GAMMA: usize = 2 * (PERM_FIELDS - 1);
pub const NUM_PVS: usize = PV_GAMMA + 2;
/// `X^2 = W` in Goldilocks' quadratic extension (`challenge_arithmetic_matches_the_extension`).
pub const W: u64 = 7;

/// The global challenges of one selection proof.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Challenges {
    pub alpha: Challenge,
    pub gamma: Challenge,
}

fn ext(x: &[u8; 32]) -> Challenge {
    Challenge::from_basis_coefficients_fn(|i| Val::from_u64(reduce16(&x[16 * i..])))
}

impl Challenges {
    /// From the challenge seed `T`; each coordinate is 16 bytes reduced mod p.
    pub fn derive(t: &[u8; 32]) -> Self {
        Self {
            alpha: ext(&wardens_crypto::h("selection-lookup-alpha", &[t])),
            gamma: ext(&wardens_crypto::h("selection-lookup-gamma", &[t])),
        }
    }

    pub fn pvs(&self) -> Vec<Val> {
        let mut out = Vec::with_capacity(NUM_PVS);
        let mut a = self.alpha;
        for _ in 1..PERM_FIELDS {
            out.extend_from_slice(a.as_basis_coefficients_slice());
            a *= self.alpha;
        }
        out.extend_from_slice(self.gamma.as_basis_coefficients_slice());
        out
    }

    pub fn fingerprint(&self, fields: &[Val]) -> Challenge {
        let mut acc = Challenge::ZERO;
        let mut a = Challenge::ONE;
        for &f in fields {
            acc += a * f;
            a *= self.alpha;
        }
        acc
    }

    /// `1 / (γ − fp)`; `None` with probability about `2^-128`.
    pub fn inverse(&self, fields: &[Val]) -> Option<Challenge> {
        (self.gamma - self.fingerprint(fields)).try_inverse()
    }
}

pub fn perm_fields(w: &[u32; 8], ord: u32, dummy: Val, b: Val) -> [Val; PERM_FIELDS] {
    let mut f = [Val::ZERO; PERM_FIELDS];
    f[0] = Val::from_u64(BUS_PERM);
    for (d, &x) in f[1..9].iter_mut().zip(w) {
        *d = Val::from_u32(x);
    }
    f[9] = Val::from_u32(ord);
    f[10] = dummy;
    f[11] = b;
    f
}

pub fn census_fields(w: &[u32; 8], dummy: Val) -> [Val; CENSUS_FIELDS] {
    let mut f = [Val::ZERO; CENSUS_FIELDS];
    f[0] = Val::from_u64(BUS_CENSUS);
    for (d, &x) in f[1..9].iter_mut().zip(w) {
        *d = Val::from_u32(x);
    }
    f[9] = dummy;
    f
}

/// Base coordinates of an extension element.
pub fn coords(x: Challenge) -> [Val; 2] {
    let c = x.as_basis_coefficients_slice();
    [c[0], c[1]]
}

/// `Σ_i α^i·f_i` from the public values; `fields[0]` is the bus id.
pub fn fingerprint_expr<AB: AirBuilder>(
    pv: &[AB::PublicVar],
    fields: &[AB::Expr],
) -> [AB::Expr; 2] {
    let mut c0 = fields[0].clone();
    let mut c1 = AB::Expr::ZERO;
    for (i, f) in fields.iter().enumerate().skip(1) {
        let (a0, a1): (AB::Expr, AB::Expr) = (pv[2 * (i - 1)].into(), pv[2 * (i - 1) + 1].into());
        c0 += f.clone() * a0;
        c1 += f.clone() * a1;
    }
    [c0, c1]
}

/// `cond · (inv · (γ − fp) − 1) = 0` in `F_{p^2}`, two base constraints of degree 3.
pub fn assert_inverse<AB: AirBuilder>(
    b: &mut AB,
    cond: AB::Expr,
    inv: [AB::Expr; 2],
    pv: &[AB::PublicVar],
    fields: &[AB::Expr],
) {
    let fp = fingerprint_expr::<AB>(pv, fields);
    let d0: AB::Expr = pv[PV_GAMMA].into() - fp[0].clone();
    let d1: AB::Expr = pv[PV_GAMMA + 1].into() - fp[1].clone();
    let w = AB::Expr::from_u64(W);
    let p0 = inv[0].clone() * d0.clone() + w * inv[1].clone() * d1.clone();
    let p1 = inv[0].clone() * d1 + inv[1].clone() * d0;
    let mut g = b.when(cond);
    g.assert_one(p0);
    g.assert_zero(p1);
}

#[cfg(test)]
mod tests {
    use p3_field::extension::BinomiallyExtendable;

    use super::*;

    #[test]
    fn challenge_arithmetic_matches_the_extension() {
        assert_eq!(<Val as BinomiallyExtendable<2>>::W, Val::from_u64(W));
        let ch = Challenges::derive(&[7; 32]);
        let x = ch.alpha;
        let y = ch.gamma;
        let [x0, x1] = coords(x);
        let [y0, y1] = coords(y);
        let w = Val::from_u64(W);
        assert_eq!(coords(x * y), [x0 * y0 + w * x1 * y1, x0 * y1 + x1 * y0]);
        let pv = ch.pvs();
        assert_eq!(pv.len(), NUM_PVS);
        assert_eq!(coords(ch.alpha * ch.alpha), [pv[2], pv[3]]);
        assert_eq!(coords(ch.gamma), [pv[PV_GAMMA], pv[PV_GAMMA + 1]]);
        let f = perm_fields(&[1, 2, 3, 4, 5, 6, 7, 8], 9, Val::ONE, Val::ZERO);
        let inv = ch.inverse(&f).unwrap();
        assert_eq!(inv * (ch.gamma - ch.fingerprint(&f)), Challenge::ONE);
        assert_ne!(Challenges::derive(&[8; 32]), ch);
    }
}
