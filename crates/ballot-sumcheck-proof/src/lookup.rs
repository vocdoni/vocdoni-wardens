//! The `R` range check as a LogUp lookup (STATEMENT.md "Lookup (ZC-L, ZC-T, lookup sum)").
//! `h = 1/(α − w)` on the `R` prefix; `ht = mu/(α − T)` on `HT` (256 live entries). The table
//! `T` is the lift of `[−127, 127]` plus `0` at index 255 (as `T_range`).

use p3_field::{Field, PrimeCharacteristicRing};
use wardens_crypto::lattice::BOUND;

use crate::field::{F, K, i8_to_f};

/// Length of the lookup table (STATEMENT.md "Lookup"): 256 entries, placed at `HT`'s address.
pub const TABLE_LEN: usize = 256;

/// `T_v` for `v = 0..256` (STATEMENT.md "Lookup"). `v ∈ [0, 254]` carries the signed-lifted
/// integer `v − BOUND` (so `v = 0` → `−127`, `v = 254` → `127`, `v = 127` → `0`); `v = 255` is
/// the extra zero slot (`T_range`). Returned as `K` ready for `ht_v = mu / (α − T_v)`.
pub fn table() -> Vec<K> {
    let mut t = Vec::with_capacity(TABLE_LEN);
    for v in 0..TABLE_LEN {
        if v == 255 {
            t.push(K::ZERO);
            continue;
        }
        let signed = v as i32 - BOUND;
        let c = i8::try_from(signed).unwrap_or(0);
        t.push(K::from(i8_to_f(c)));
    }
    t
}

/// Index of coefficient `c ∈ [−BOUND, BOUND]` in the table: `c + BOUND`. Slot 255 (the extra
/// zero) is never written by the live R entries; a value outside `[−BOUND, BOUND]` returns
/// `None`, which the caller turns into a soundness failure (STATEMENT.md "Lookup").
pub fn mu_index(c: i32) -> Option<usize> {
    let b = BOUND;
    if c < -b || c > b {
        return None;
    }
    usize::try_from(c + b).ok()
}

/// Batch-inverted `h_x = 1/(α − w_x)` on a slice. Panics on a zero denominator via `Err`.
/// `h_x` is a `K` element (base + `u·base`), so it does not impl `Zeroize`; the caller clears
/// it on drop with explicit `fill(K::ZERO)` in the prover.
pub fn invert_denominators(alpha: K, w: &[F]) -> Result<Vec<K>, LookupError> {
    let mut denoms = Vec::with_capacity(w.len());
    for &wi in w {
        let d = alpha - K::from(wi);
        if d == K::ZERO {
            return Err(LookupError::ZeroDenominator);
        }
        denoms.push(d);
    }
    // Montgomery's trick for batch inversion.
    let mut prefix = Vec::with_capacity(denoms.len());
    let mut acc = K::ONE;
    for &d in &denoms {
        prefix.push(acc);
        acc *= d;
    }
    let mut inv_acc = acc.try_inverse().ok_or(LookupError::ZeroDenominator)?;
    let mut out = vec![K::ZERO; denoms.len()];
    for i in (0..denoms.len()).rev() {
        let d = denoms.get(i).copied().unwrap_or(K::ONE);
        let p = prefix.get(i).copied().unwrap_or(K::ONE);
        if let Some(cell) = out.get_mut(i) {
            *cell = inv_acc * p;
        }
        inv_acc *= d;
    }
    Ok(out)
}

#[derive(Debug, thiserror::Error)]
pub enum LookupError {
    #[error("LogUp denominator is zero: refuse to prove")]
    ZeroDenominator,
}

#[cfg(test)]
mod tests {
    use rand::rngs::StdRng;
    use rand::{RngExt, SeedableRng};

    use super::*;

    #[test]
    fn table_has_256_entries_and_zero_at_slot_255() {
        let t = table();
        assert_eq!(t.len(), 256);
        assert_eq!(t.get(255).copied(), Some(K::ZERO));
        // Slot 127 is zero (value 0 = 127 − BOUND); slot 0 is −BOUND, slot 254 is +BOUND.
        assert_eq!(t.get(127).copied(), Some(K::ZERO));
        assert_eq!(t.first().copied(), Some(K::from(i8_to_f(-127))));
        assert_eq!(t.get(254).copied(), Some(K::from(i8_to_f(127))));
    }

    #[test]
    fn mu_index_maps_each_signed_byte() {
        assert_eq!(mu_index(-127), Some(0));
        assert_eq!(mu_index(0), Some(127));
        assert_eq!(mu_index(127), Some(254));
        assert_eq!(mu_index(128), None);
        assert_eq!(mu_index(-128), None);
    }

    #[test]
    fn batch_inversion_matches_direct() {
        let mut rng = StdRng::seed_from_u64(0xBEEF);
        let alpha = K::from_u64(0x9999 ^ (rng.random::<u64>() % 7919));
        let w: Vec<F> = (0..16).map(|i| F::from_u64(i as u64 + 10)).collect();
        let got = invert_denominators(alpha, &w).unwrap();
        for (i, &wi) in w.iter().enumerate() {
            let direct = (alpha - K::from(wi)).try_inverse().unwrap();
            assert_eq!(got[i], direct);
        }
    }

    #[test]
    fn zero_denominator_refused() {
        let w = vec![F::from_u64(5)];
        let alpha = K::from(F::from_u64(5));
        assert!(matches!(
            invert_denominators(alpha, &w),
            Err(LookupError::ZeroDenominator)
        ));
    }
}
