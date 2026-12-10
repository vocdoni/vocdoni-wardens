//! The opening sampler `ExpandR` (R2): each coefficient compares a 192-bit uniform word with the
//! thresholds of the certified [`CDT`], with no secret-dependent branch, index or early exit.
use shake::XofReader;
use subtle::{Choice, ConditionallySelectable};
use zeroize::Zeroizing;

use super::cdt::CDT;
use super::{BOUND, DST_R, PROFILE_ID, R_LEN, shake_dst};

/// Bytes of one coefficient's uniform word: three u64 LE limbs, least significant first.
const WORD: usize = 24;

/// `r = ExpandR(seed)`: `R_LEN` coefficients in `[−127, 127]`, coefficient `t` is degree `t mod 256`
/// of polynomial `t / 256`. The XOF state, its output and the result zeroize on drop.
pub fn expand_r(seed: &[u8; 32]) -> Zeroizing<Vec<i8>> {
    let mut bytes = Zeroizing::new(vec![0u8; WORD * R_LEN]);
    shake_dst(DST_R, &[&[PROFILE_ID], seed]).read(&mut bytes);
    let mut r = Zeroizing::new(vec![0i8; R_LEN]);
    for (x, w) in r.iter_mut().zip(bytes.as_chunks::<WORD>().0) {
        *x = sample(w);
    }
    r
}

/// Thresholds scanned per coefficient: the lower half of the table.
const HALF: usize = CDT.len() / 2;

/// `CDT[j] + CDT[253 − j] = 2^192 − 1` for every `j`, and only the upper half has the top bit set:
/// the fold in [`sample`] relies on both.
#[allow(clippy::indexing_slicing)]
const fn cdt_is_symmetric() -> bool {
    let n = CDT.len();
    let mut j = 0;
    while j < n {
        let (a, b) = (CDT[j], CDT[n - 1 - j]);
        // `a + b = 2^192 − 1` exactly when `b = !a`, limb by limb.
        let paired = b[0] == !a[0] && b[1] == !a[1] && b[2] == !a[2];
        if !paired || (a[2] >> 63 == 1) != (j >= n / 2) {
            return false;
        }
        j += 1;
    }
    n.is_multiple_of(2)
}
const _: () = assert!(cdt_is_symmetric());

/// `−127 + #{k : u ≥ CDT[k]}`, scanning the lower half only. With the top bit clear, `u` is below
/// every upper threshold; with it set, `u` passes every lower one and the upper count is
/// `127 − #{k < 127 : 2^192 − 2 − u ≥ CDT[k]}`, except for `u = 2^192 − 1`, whose sample is 127.
fn sample(w: &[u8; WORD]) -> i8 {
    let mut u = [0u64; 3];
    for (x, b) in u.iter_mut().zip(w.as_chunks::<8>().0) {
        *x = u64::from_le_bytes(*b);
    }
    let [u0, u1, u2] = u;
    let top = u2 >> 63;
    let flip = top.wrapping_neg();
    // `v = u` or `v = 2^192 − 2 − u = !u − 1`; the final borrow is set only for `u = 2^192 − 1`.
    let (v0, c0) = (u0 ^ flip).overflowing_sub(top);
    let (v1, c1) = (u1 ^ flip).overflowing_sub(u64::from(c0));
    let (v2, c2) = (u2 ^ flip).overflowing_sub(u64::from(c1));
    let mut ge: i32 = 0;
    for &[t0, t1, t2] in CDT.iter().take(HALF) {
        let (_, b0) = v0.overflowing_sub(t0);
        let (d1, b1) = v1.overflowing_sub(t1);
        let (_, b1x) = d1.overflowing_sub(u64::from(b0));
        let (d2, b2) = v2.overflowing_sub(t2);
        let (_, b2x) = d2.overflowing_sub(u64::from(b1 | b1x));
        ge += i32::from(!(b2 | b2x));
    }
    // ge ≤ 127: `ge − 127` for a clear top bit, `127 − ge` for a set one, in [−127, 127].
    let low = ge - BOUND;
    let neg = (top as i32).wrapping_neg();
    let x = (low ^ neg) - neg;
    i32::conditional_select(&x, &BOUND, Choice::from(u8::from(c2))) as i8
}

#[cfg(test)]
mod tests {
    use rand::rngs::ChaCha20Rng;
    use rand::{RngExt, SeedableRng};

    use super::*;

    fn word(u: [u64; 3]) -> [u8; WORD] {
        let mut w = [0u8; WORD];
        for (c, x) in w.as_chunks_mut::<8>().0.iter_mut().zip(u) {
            *c = x.to_le_bytes();
        }
        w
    }

    /// Binary search with exact 192-bit comparison, most significant limb first.
    fn reference(u: [u64; 3]) -> i8 {
        let key = (u[2], u[1], u[0]);
        let n = CDT.partition_point(|t| (t[2], t[1], t[0]) <= key);
        i8::try_from(n as i32 - 127).unwrap()
    }

    /// `t ± 1` over 192 bits.
    fn step(t: [u64; 3], up: bool) -> [u64; 3] {
        let lo = u128::from(t[1]) << 64 | u128::from(t[0]);
        let (v, c) = if up {
            lo.overflowing_add(1)
        } else {
            lo.overflowing_sub(1)
        };
        let hi = if up {
            t[2].wrapping_add(u64::from(c))
        } else {
            t[2].wrapping_sub(u64::from(c))
        };
        [v as u64, (v >> 64) as u64, hi]
    }

    /// The full 254-threshold scan the folded [`sample`] replaces.
    fn full_scan(u: [u64; 3]) -> i8 {
        let [u0, u1, u2] = u;
        let mut ge: i32 = 0;
        for &[t0, t1, t2] in CDT.iter() {
            let (_, b0) = u0.overflowing_sub(t0);
            let (d1, b1) = u1.overflowing_sub(t1);
            let (_, b1x) = d1.overflowing_sub(u64::from(b0));
            let (d2, b2) = u2.overflowing_sub(t2);
            let (_, b2x) = d2.overflowing_sub(u64::from(b1 | b1x));
            ge += i32::from(!(b2 | b2x));
        }
        (ge - BOUND) as i8
    }

    /// Endpoints, the fold's edges, every threshold with its neighbours and limb-borrow boundaries.
    fn boundary_inputs() -> Vec<[u64; 3]> {
        let half = 1u64 << 63;
        let mut inputs = vec![
            [0; 3],
            [1, 0, 0],
            [u64::MAX; 3],
            [u64::MAX - 1, u64::MAX, u64::MAX],
            [u64::MAX, u64::MAX, half - 1],
            [0, 0, half],
            [1, 0, half],
        ];
        for &t in CDT.iter() {
            assert_ne!(t, [0; 3]);
            inputs.extend([t, step(t, false), step(t, true)]);
            inputs.extend([
                [0, t[1], t[2]],
                [u64::MAX, t[1], t[2]],
                [0, 0, t[2]],
                [u64::MAX, u64::MAX, t[2]],
                [t[0], t[1].wrapping_sub(1), t[2]],
                [t[0], t[1].wrapping_add(1), t[2]],
                [t[0], t[1], t[2].wrapping_sub(1)],
                [t[0], t[1], t[2].wrapping_add(1)],
            ]);
        }
        inputs
    }

    #[test]
    fn cdt_thresholds_pair_to_the_word_maximum() {
        assert_eq!(CDT.len(), 254);
        for j in 0..CDT.len() {
            let (a, b) = (CDT[j], CDT[253 - j]);
            // a + b over 192 bits, least significant limb first.
            let mut carry = 0u128;
            for k in 0..3 {
                let s = u128::from(a[k]) + u128::from(b[k]) + carry;
                assert_eq!(s as u64, u64::MAX, "j = {j}, limb {k}");
                carry = s >> 64;
            }
            assert_eq!(carry, 0, "j = {j}");
        }
        // The fold point 2^191 sits between the two halves.
        assert!(CDT[HALF - 1][2] < 1 << 63 && CDT[HALF][2] >= 1 << 63);
    }

    #[test]
    fn sample_matches_the_full_scan() {
        let mut inputs = boundary_inputs();
        let mut rng = ChaCha20Rng::seed_from_u64(8);
        inputs.extend((0..200_000).map(|_| [rng.random(), rng.random(), rng.random()]));
        for u in inputs {
            assert_eq!(sample(&word(u)), full_scan(u), "{u:x?}");
        }
    }

    #[test]
    fn sample_matches_a_binary_search() {
        let mut inputs = boundary_inputs();
        let mut rng = ChaCha20Rng::seed_from_u64(7);
        inputs.extend((0..100_000).map(|_| [rng.random(), rng.random(), rng.random()]));
        for u in inputs {
            assert_eq!(sample(&word(u)), reference(u), "{u:x?}");
        }
        assert_eq!(sample(&word([0; 3])), -127);
        assert_eq!(sample(&word([u64::MAX; 3])), 127);
        assert_eq!(sample(&word([u64::MAX - 1, u64::MAX, u64::MAX])), 127);
    }
}
