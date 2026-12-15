//! Field aliases and the conversions the witness and the lattice reader need.
//! `F` is p3's Goldilocks (the `wardens_crypto::Fp` byte image). `K` is its quadratic extension.
use p3_field::extension::BinomialExtensionField;
use p3_field::{BasedVectorSpace, PrimeCharacteristicRing};
use p3_goldilocks::Goldilocks;
use wardens_crypto::Fp;

pub type F = Goldilocks;
pub type K = BinomialExtensionField<F, 2>;

/// `wardens_crypto::Fp` -> p3's Goldilocks. Both are the canonical element below `p`.
pub fn fp_to_f(x: Fp) -> F {
    F::from_u64(x.value())
}

/// Signed-coefficient lift to `F`. Matches `wardens_crypto::Fp::from_signed`: a value `< 0`
/// is `p + x`.
pub fn i8_to_f(x: i8) -> F {
    F::from_u64(Fp::from_signed(i64::from(x)).value())
}

/// A `K` element as its two base-field components.
pub fn k_to_base(x: K) -> (F, F) {
    let s = x.as_basis_coefficients_slice();
    // BinomialExtensionField<_, 2> always has two components; `get` keeps the no-index-slicing lint happy.
    let a = s.first().copied().unwrap_or(F::ZERO);
    let b = s.get(1).copied().unwrap_or(F::ZERO);
    (a, b)
}

/// Inverse of [`k_to_base`]: `a + u·b`.
pub fn base_to_k(a: F, b: F) -> K {
    K::from_basis_coefficients_iter([a, b].into_iter()).unwrap_or_else(|| K::from(a) + K::from(b))
}

/// Overwrites a base-field buffer with zeros; `black_box` keeps the stores from being
/// optimised away (Goldilocks does not implement `Zeroize`).
pub fn wipe_f(v: &mut [F]) {
    for x in v.iter_mut() {
        *x = F::ZERO;
    }
    core::hint::black_box(&*v);
}

/// [`wipe_f`] for extension-field buffers.
pub fn wipe_k(v: &mut [K]) {
    for x in v.iter_mut() {
        *x = K::ZERO;
    }
    core::hint::black_box(&*v);
}
