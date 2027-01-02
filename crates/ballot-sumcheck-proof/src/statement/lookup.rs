//! The `R` range check as a LogUp lookup (STATEMENT.md "Checks" §ZC-G, §ZC-T, §SC-SUM).
//! `h(g) = 1/((α − w_{2g})(α − w_{2g+1}))` on the live pairs of `R`; `ht_v = mu_v/(α − T_v)`
//! on `HT` (256 live entries). The table `T` is the lift of `[−127, 127]` plus `0` at index
//! 255 (as `T_range`). The constraint closures of the three lookup sumchecks live here so the
//! prover and the verifier evaluate one definition.

use p3_field::{Field, PrimeCharacteristicRing};
use wardens_crypto::lattice::BOUND;

use crate::field::{F, K, i8_to_f};
use crate::statement::claims::k_unit;

/// ZC-G constraint on the group columns `[h_lo, h_hi, w_even, w_odd]`:
/// `(h_lo + u·h_hi)·(α − w_even)·(α − w_odd) − 1` (STATEMENT.md "Checks" §ZC-G). `active`
/// is the check's kill switch (`groups::on`), read by the caller.
pub fn zc_g_closure(alpha: K, active: bool) -> impl Fn(&[K]) -> Vec<K> + Clone {
    let u = k_unit();
    move |c: &[K]| -> Vec<K> {
        if !active {
            return vec![K::ZERO];
        }
        let h = c.first().copied().unwrap_or(K::ZERO) + u * c.get(1).copied().unwrap_or(K::ZERO);
        let w_e = c.get(2).copied().unwrap_or(K::ZERO);
        let w_o = c.get(3).copied().unwrap_or(K::ZERO);
        vec![h * (alpha - w_e) * (alpha - w_o) - K::ONE]
    }
}

/// SC-SUM summand on the six group columns `[h_lo, h_hi, w_even, w_odd, act_G, act_HT]`:
/// `act_G·(h_lo + u·h_hi)·(2α − w_even − w_odd) − act_HT·(h_lo + u·h_hi)`, the two LogUp terms
/// of a live pair over their shared inverse minus a live table term (STATEMENT.md "Checks"
/// §SC-SUM); the sum over every group is zero. `active` is the check's kill switch.
pub fn sc_sum_closure(alpha: K, active: bool) -> impl Fn(&[K]) -> Vec<K> + Clone {
    let u = k_unit();
    move |c: &[K]| -> Vec<K> {
        if !active {
            return vec![K::ZERO];
        }
        let h = c.first().copied().unwrap_or(K::ZERO) + u * c.get(1).copied().unwrap_or(K::ZERO);
        let w_e = c.get(2).copied().unwrap_or(K::ZERO);
        let w_o = c.get(3).copied().unwrap_or(K::ZERO);
        let act_g = c.get(4).copied().unwrap_or(K::ZERO);
        let act_ht = c.get(5).copied().unwrap_or(K::ZERO);
        vec![act_g * h * (alpha.double() - w_e - w_o) - act_ht * h]
    }
}

/// `act_HT` over the `N/2` groups: one on the live table groups `[ht.offset, ht.offset +
/// TABLE_LEN)`, zero elsewhere (the prover's sixth SC-SUM column; the verifier evaluates it
/// in closed form with `mle::block_prefix_mle_at`).
pub fn ht_act_groups(layout: &crate::statement::layout::Layout) -> Vec<K> {
    let half = layout.n / 2;
    let ht_off = layout.ht.offset;
    (0..half)
        .map(|g| {
            if g >= ht_off && g < ht_off + TABLE_LEN {
                K::ONE
            } else {
                K::ZERO
            }
        })
        .collect()
}

/// ZC-T constraint on the HT columns `[ht_lo, ht_hi, mu, T]`: `(ht_lo + u·ht_hi)·(α − T) − mu`
/// (STATEMENT.md "Checks" §ZC-T).
pub fn zc_t_closure(alpha: K, active: bool) -> impl Fn(&[K]) -> Vec<K> + Clone {
    let u = k_unit();
    move |c: &[K]| -> Vec<K> {
        if !active {
            return vec![K::ZERO];
        }
        let ht = c.first().copied().unwrap_or(K::ZERO) + u * c.get(1).copied().unwrap_or(K::ZERO);
        let mu = c.get(2).copied().unwrap_or(K::ZERO);
        let t = c.get(3).copied().unwrap_or(K::ZERO);
        vec![ht * (alpha - t) - mu]
    }
}

/// The public `T` column over the HT block of `block_len` entries: `table` on the live
/// entries, then the table repeated so the non-live half is well defined (STATEMENT.md
/// "Checks" §ZC-T). Both sides build it; the verifier evaluates its MLE at `σ_T`.
pub fn ht_table_column(block_len: usize) -> Vec<K> {
    let t = table();
    (0..block_len)
        .map(|i| t.get(i % TABLE_LEN).copied().unwrap_or(K::ZERO))
        .collect()
}

/// `act_T` over the HT block: one on the `TABLE_LEN` live entries, zero after.
pub fn ht_act(block_len: usize) -> Vec<K> {
    (0..block_len)
        .map(|i| if i < TABLE_LEN { K::ONE } else { K::ZERO })
        .collect()
}

/// Length of the lookup table (STATEMENT.md "Checks"): 256 entries, placed at `HT`'s address.
pub const TABLE_LEN: usize = 256;

/// `T_v` for `v = 0..256` (STATEMENT.md "Checks"). `v ∈ [0, 254]` carries the signed-lifted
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
/// `None`, which the caller turns into a soundness failure (STATEMENT.md "Checks").
pub fn mu_index(c: i32) -> Option<usize> {
    let b = BOUND;
    if c < -b || c > b {
        return None;
    }
    usize::try_from(c + b).ok()
}

/// Batch-inverted `h_x = 1/(α − w_x)` on a slice; a zero denominator is an `Err`. `K` does
/// not impl `Zeroize`; `prover::build_h_columns` overwrites the vector with zeros once it
/// has split it into the two base columns.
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
