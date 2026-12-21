//! Arithmetic of `K = F[u]/(u² − 7)` on AIR expressions (STATEMENT.md "Conventions"). A `K`
//! value occupies two base columns `(a, b)` for `a + b·u`; every product is one degree-2
//! expression per component.

use p3_field::PrimeCharacteristicRing;

/// `W` of Goldilocks's quadratic extension: `u² = 7` (`p3_goldilocks::extension`).
pub const W: u64 = 7;

/// A `K` element as two expressions.
#[derive(Clone, Debug)]
pub struct KE<E> {
    pub a: E,
    pub b: E,
}

impl<E: PrimeCharacteristicRing + Clone> KE<E> {
    pub fn zero() -> Self {
        Self {
            a: E::ZERO,
            b: E::ZERO,
        }
    }

    pub fn add(&self, o: &Self) -> Self {
        Self {
            a: self.a.clone() + o.a.clone(),
            b: self.b.clone() + o.b.clone(),
        }
    }

    pub fn sub(&self, o: &Self) -> Self {
        Self {
            a: self.a.clone() - o.a.clone(),
            b: self.b.clone() - o.b.clone(),
        }
    }

    /// `(a + b·u)(c + d·u) = (ac + 7bd) + (ad + bc)·u`.
    pub fn mul(&self, o: &Self) -> Self {
        let w = E::from_u64(W);
        Self {
            a: self.a.clone() * o.a.clone() + w * self.b.clone() * o.b.clone(),
            b: self.a.clone() * o.b.clone() + self.b.clone() * o.a.clone(),
        }
    }

    /// Scaling by a base-field constant.
    pub fn scale(&self, c: E) -> Self {
        Self {
            a: self.a.clone() * c.clone(),
            b: self.b.clone() * c,
        }
    }
}

#[cfg(test)]
mod tests {
    use p3_field::PrimeCharacteristicRing;

    use super::*;
    use crate::config::Val;

    #[test]
    fn mul_matches_the_extension_field() {
        use ballot_sumcheck_proof::field::{K, base_to_k, k_to_base};
        let x = base_to_k(Val::from_u64(3), Val::from_u64(5));
        let y = base_to_k(Val::from_u64(11), Val::from_u64(13));
        let (xa, xb) = k_to_base(x);
        let (ya, yb) = k_to_base(y);
        let p = KE { a: xa, b: xb }.mul(&KE { a: ya, b: yb });
        let want: K = x * y;
        assert_eq!(k_to_base(want), (p.a, p.b));
    }
}
