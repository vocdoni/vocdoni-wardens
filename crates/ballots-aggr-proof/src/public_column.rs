//! The public values of a shard's ballots as one trace column, and its evaluation at a point
//! (STATEMENT.md "Public values"). The verifier binds the column it recomputes from its own
//! packages to the one the proof commits by comparing the column polynomial's value at the
//! STARK's out-of-domain point, which the opening already carries; no hash of the public values
//! is ever computed in-circuit. This module is the native half; the opening-side comparison
//! lands with the binding milestone.

use p3_field::{Field, PrimeCharacteristicRing, TwoAdicField, batch_multiplicative_inverse};

use crate::config::{Challenge, Val};

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ColumnError {
    #[error("the public values do not fit the column height")]
    Height,
    #[error("the column height is not a power of two")]
    NotPowerOfTwo,
}

/// The ballots' public values, concatenated in ballot order and zero-padded to `height`.
pub fn encode(public_values: &[Vec<u64>], height: usize) -> Result<Vec<Val>, ColumnError> {
    if !height.is_power_of_two() {
        return Err(ColumnError::NotPowerOfTwo);
    }
    let total: usize = public_values.iter().map(Vec::len).sum();
    if total > height {
        return Err(ColumnError::Height);
    }
    let mut column = Vec::with_capacity(height);
    for pv in public_values {
        column.extend(pv.iter().map(|v| Val::from_u64(*v)));
    }
    column.resize(height, Val::ZERO);
    Ok(column)
}

/// The value at `zeta` of the degree-`< N` polynomial that takes `column[i]` at `g^i`, `g` the
/// generator of the order-`N` subgroup p3's trace domain uses. Barycentric form with one batch
/// inversion: `p(ζ) = (ζ^N − 1)/N · Σ_i column[i]·g^i/(ζ − g^i)`; a `ζ` in the subgroup
/// returns the column entry itself.
pub fn evaluate(column: &[Val], zeta: Challenge) -> Result<Challenge, ColumnError> {
    let n = column.len();
    if !n.is_power_of_two() {
        return Err(ColumnError::NotPowerOfTwo);
    }
    let log_n = n.trailing_zeros() as usize;
    let g = Val::two_adic_generator(log_n);
    let mut powers = Vec::with_capacity(n);
    let mut p = Val::ONE;
    for _ in 0..n {
        powers.push(p);
        p *= g;
    }
    let denominators: Vec<Challenge> = powers
        .iter()
        .map(|gi| zeta - Challenge::from(*gi))
        .collect();
    if let Some(i) = denominators.iter().position(|d| d.is_zero()) {
        return Ok(column
            .get(i)
            .copied()
            .map(Challenge::from)
            .unwrap_or(Challenge::ZERO));
    }
    let inverses = batch_multiplicative_inverse(&denominators);
    let mut sum = Challenge::ZERO;
    for ((c, gi), inv) in column.iter().zip(&powers).zip(&inverses) {
        sum += *inv * Challenge::from(*c * *gi);
    }
    let zn = zeta.exp_u64(n as u64) - Challenge::ONE;
    let inv_n = Challenge::from(Val::from_u64(n as u64))
        .try_inverse()
        .unwrap_or(Challenge::ZERO);
    Ok(zn * inv_n * sum)
}

#[cfg(test)]
mod tests {
    use p3_dft::{Radix2Dit, TwoAdicSubgroupDft};
    use p3_matrix::dense::RowMajorMatrix;
    use rand::rngs::StdRng;
    use rand::{RngExt, SeedableRng};

    use super::*;

    fn horner(coeffs: &[Val], zeta: Challenge) -> Challenge {
        coeffs
            .iter()
            .rev()
            .fold(Challenge::ZERO, |acc, c| acc * zeta + Challenge::from(*c))
    }

    #[test]
    fn evaluate_matches_the_interpolant_from_the_dft() {
        let mut rng = StdRng::seed_from_u64(1);
        let pvs: Vec<Vec<u64>> = (0..3)
            .map(|_| (0..37).map(|_| rng.random::<u64>() % 1_000_000).collect())
            .collect();
        let column = encode(&pvs, 128).unwrap();
        // Coefficients of the interpolant: an inverse DFT over the same subgroup.
        let coeffs = Radix2Dit::default()
            .idft_batch(RowMajorMatrix::new_col(column.clone()))
            .values;
        let zeta = Challenge::from(Val::from_u64(987_654_321)) * Challenge::from(Val::TWO)
            + Challenge::from(Val::from_u64(5));
        assert_eq!(evaluate(&column, zeta).unwrap(), horner(&coeffs, zeta));
        // On the subgroup the value is the entry.
        let g = Val::two_adic_generator(7);
        assert_eq!(
            evaluate(&column, Challenge::from(g.exp_u64(5))).unwrap(),
            Challenge::from(column[5])
        );
    }

    #[test]
    fn encode_refuses_overflow_and_odd_heights() {
        assert_eq!(encode(&[vec![1; 10]], 8), Err(ColumnError::Height));
        assert_eq!(encode(&[vec![1; 3]], 12), Err(ColumnError::NotPowerOfTwo));
        assert_eq!(encode(&[vec![1, 2], vec![3]], 4).unwrap().len(), 4);
    }
}
