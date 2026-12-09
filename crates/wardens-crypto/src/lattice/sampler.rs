//! The opening sampler `ExpandR` (R2): each coefficient compares a 192-bit uniform word with every
//! threshold of the certified [`CDT`], with no secret-dependent branch, index or early exit.
use shake::XofReader;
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

/// `−127 + #{k : u ≥ CDT[k]}`: a full scan with a three-limb borrow chain per threshold.
fn sample(w: &[u8; WORD]) -> i8 {
    let mut u = [0u64; 3];
    for (x, b) in u.iter_mut().zip(w.as_chunks::<8>().0) {
        *x = u64::from_le_bytes(*b);
    }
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
    // ge ≤ 254, so the result is in [−127, 127].
    (ge - BOUND) as i8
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

    #[test]
    fn sample_matches_a_binary_search() {
        let mut inputs = vec![[0; 3], [u64::MAX; 3]];
        for &t in CDT.iter() {
            assert_ne!(t, [0; 3]);
            inputs.extend([t, step(t, false), step(t, true)]);
            // Limb-borrow boundaries around the threshold.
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
        let mut rng = ChaCha20Rng::seed_from_u64(7);
        inputs.extend((0..100_000).map(|_| [rng.random(), rng.random(), rng.random()]));
        for u in inputs {
            assert_eq!(sample(&word(u)), reference(u), "{u:x?}");
        }
        assert_eq!(sample(&word([0; 3])), -127);
        assert_eq!(sample(&word([u64::MAX; 3])), 127);
    }
}
