//! Shamir sharing over Goldilocks with evaluation points x_i = i (spec D2, paper Def. 1 / Lemma 1).
use rand_core::CryptoRng;
use zeroize::Zeroizing;

use crate::error::CryptoError;
use crate::field::Fp;

/// Horner evaluation of `coeffs[0] + coeffs[1] x + ...`.
pub fn eval_poly(coeffs: &[Fp], x: Fp) -> Fp {
    coeffs.iter().rev().fold(Fp::ZERO, |acc, c| acc * x + *c)
}

/// `(coefficients, shares)` of one sharing.
pub type CoeffsAndShares = (Zeroizing<Vec<Fp>>, Zeroizing<Vec<Fp>>);

/// Shares `secret` with a uniform polynomial of degree <= theta-1; returns `[P(1), ..., P(nu)]`.
/// The polynomial coefficients are zeroized on return.
pub fn share<R: CryptoRng + ?Sized>(
    secret: Fp,
    theta: u8,
    nu: u8,
    rng: &mut R,
) -> Result<Zeroizing<Vec<Fp>>, CryptoError> {
    share_with_coeffs(secret, theta, nu, rng).map(|(_, shares)| shares)
}

/// [`share`] that also returns the `theta` polynomial coefficients (`coeffs[0] = secret`),
/// the witness of a validity proof. Both are secret, so the caller must keep them zeroizing.
pub fn share_with_coeffs<R: CryptoRng + ?Sized>(
    secret: Fp,
    theta: u8,
    nu: u8,
    rng: &mut R,
) -> Result<CoeffsAndShares, CryptoError> {
    if theta == 0 || theta > nu {
        return Err(CryptoError::InvalidThreshold);
    }
    let mut coeffs: Zeroizing<Vec<Fp>> = Zeroizing::new(Vec::with_capacity(usize::from(theta)));
    coeffs.push(secret);
    for _ in 1..theta {
        coeffs.push(Fp::random(rng));
    }
    let shares = (1..=nu).map(|i| eval_poly(&coeffs, Fp::from(i))).collect();
    Ok((coeffs, Zeroizing::new(shares)))
}

fn check_indices(xs: &[u8]) -> Result<(), CryptoError> {
    if xs.is_empty() {
        return Err(CryptoError::NoPoints);
    }
    let mut seen = [false; 256];
    for &x in xs {
        if x == 0 {
            return Err(CryptoError::ZeroIndex);
        }
        let slot = seen.get_mut(usize::from(x)).ok_or(CryptoError::ZeroIndex)?;
        if *slot {
            return Err(CryptoError::DuplicateIndex(x));
        }
        *slot = true;
    }
    Ok(())
}

/// Lagrange coefficients `lambda_j(at) = prod_{m != j} (at - x_m) / (x_j - x_m)` for distinct non-zero x_j.
pub fn lagrange_coefficients(xs: &[u8], at: Fp) -> Result<Vec<Fp>, CryptoError> {
    check_indices(xs)?;
    let mut out = Vec::with_capacity(xs.len());
    for (j, &xj) in xs.iter().enumerate() {
        let xj = Fp::from(xj);
        let mut num = Fp::ONE;
        let mut den = Fp::ONE;
        for (m, &xm) in xs.iter().enumerate() {
            if m != j {
                let xm = Fp::from(xm);
                num *= at - xm;
                den *= xj - xm;
            }
        }
        // Indices are distinct and < p, so den != 0.
        let inv = den.inverse().ok_or(CryptoError::DuplicateIndex(0))?;
        out.push(num * inv);
    }
    Ok(out)
}

/// Evaluates at `at` the unique polynomial of degree < points.len() through `points`.
pub fn interpolate_at(points: &[(u8, Fp)], at: Fp) -> Result<Fp, CryptoError> {
    let xs: Vec<u8> = points.iter().map(|(x, _)| *x).collect();
    let lambdas = lagrange_coefficients(&xs, at)?;
    Ok(lambdas
        .iter()
        .zip(points)
        .fold(Fp::ZERO, |acc, (l, (_, y))| acc + *l * *y))
}

/// Reconstructs the secret `P(0)` from shares.
pub fn reconstruct(points: &[(u8, Fp)]) -> Result<Fp, CryptoError> {
    interpolate_at(points, Fp::ZERO)
}
