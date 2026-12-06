//! Pure parts of the clocked epochs of verified elections (README "Hidden revotes"): when an
//! epoch ends, which submissions it takes, in what order and in which batches. None of it looks
//! at who submitted (R1).
use std::ops::Range;

use rand::{Rng, RngExt};
use wardens_protocol::wire::{BATCH_FRAMING_BYTES, batch_item_bytes};

/// The first epoch boundary after `now` (unix ms): epochs of `epoch_ms` from `start_ms`, the
/// one holding `end_ms` cut there; past `end_ms` the same clock goes on.
pub fn next_boundary(start_ms: i64, end_ms: i64, epoch_ms: i64, now: i64) -> i64 {
    let e = epoch_ms.max(1);
    let k = if now < start_ms {
        0
    } else {
        (now - start_ms) / e
    };
    let next = start_ms.saturating_add(k.saturating_add(1).saturating_mul(e));
    if now < end_ms && next > end_ms {
        end_ms
    } else {
        next
    }
}

/// Private randomness for an epoch: a uniform index below `n` (`n >= 1`).
pub trait Draw {
    fn below(&mut self, n: usize) -> usize;
}

impl<R: Rng + ?Sized> Draw for R {
    fn below(&mut self, n: usize) -> usize {
        self.random_range(0..n.max(1))
    }
}

/// Test-hook randomness from a seed, so two runs can be compared position by position; slightly
/// biased modulo draws are fine for tests.
#[cfg(feature = "test-hooks")]
pub struct SeededDraw {
    seed: u64,
    counter: u64,
}

#[cfg(feature = "test-hooks")]
impl SeededDraw {
    pub fn new(seed: u64) -> SeededDraw {
        SeededDraw { seed, counter: 0 }
    }
}

#[cfg(feature = "test-hooks")]
impl Draw for SeededDraw {
    fn below(&mut self, n: usize) -> usize {
        self.counter += 1;
        let d = wardens_crypto::h(
            "test-epoch-draw",
            &[&self.seed.to_le_bytes(), &self.counter.to_le_bytes()],
        );
        let mut b = [0u8; 8];
        b.copy_from_slice(&d[..8]);
        (u64::from_le_bytes(b) % (n.max(1) as u64)) as usize
    }
}

/// A uniform draw in `min..=max`, from private randomness.
pub fn draw_count(min: u32, max: u32, draw: &mut dyn Draw) -> u32 {
    if min >= max {
        min
    } else {
        min + draw.below((max - min) as usize + 1) as u32
    }
}

/// A uniformly random order of `n` items, whoever they belong to (R1: no identity-dependent
/// rule). Returns item indices in the new order.
pub fn arrange(n: usize, draw: &mut dyn Draw) -> Vec<usize> {
    let mut order: Vec<usize> = (0..n).collect();
    for i in (1..n).rev() {
        order.swap(i, draw.below(i + 1));
    }
    order
}

/// RH4: which submissions (arrival order; each its package count) an epoch with room for
/// `intake` packages takes: all if they fit, else a uniformly random set that fills the room,
/// whoever submitted them; the rest waits for the next epoch. One flag per submission.
pub fn take_for_epoch(sizes: &[usize], intake: usize, draw: &mut dyn Draw) -> Vec<bool> {
    if sizes.iter().sum::<usize>() <= intake {
        return vec![true; sizes.len()];
    }
    let mut take = vec![false; sizes.len()];
    let mut room = intake;
    for i in arrange(sizes.len(), draw) {
        let n = sizes.get(i).copied().unwrap_or(usize::MAX);
        if n <= room {
            room -= n;
            if let Some(t) = take.get_mut(i) {
                *t = true;
            }
        }
    }
    take
}

/// Splits items of `(package, proof)` byte sizes, in order, into batches of at most
/// `max_count` items and `max_bytes` encoded (an item too large alone goes alone).
pub fn windows(sizes: &[(usize, usize)], max_count: usize, max_bytes: usize) -> Vec<Range<usize>> {
    let mut out = Vec::new();
    let (mut start, mut bytes) = (0, BATCH_FRAMING_BYTES);
    for (i, (pkg, proof)) in sizes.iter().enumerate() {
        let item = batch_item_bytes(*pkg, *proof);
        let n = i - start;
        if n > 0 && (n >= max_count.max(1) || bytes.saturating_add(item) > max_bytes) {
            out.push(start..i);
            (start, bytes) = (i, BATCH_FRAMING_BYTES);
        }
        bytes = bytes.saturating_add(item);
    }
    if start < sizes.len() {
        out.push(start..sizes.len());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::SeedableRng;
    use rand::rngs::ChaCha20Rng;

    #[test]
    fn boundaries_follow_the_clock_and_cut_at_the_end() {
        assert_eq!(next_boundary(1000, 10_000, 3000, 0), 4000);
        assert_eq!(next_boundary(1000, 10_000, 3000, 1000), 4000);
        assert_eq!(next_boundary(1000, 10_000, 3000, 3999), 4000);
        assert_eq!(next_boundary(1000, 10_000, 3000, 4000), 7000);
        assert_eq!(next_boundary(1000, 10_000, 3000, 7000), 10_000);
        assert_eq!(next_boundary(1000, 10_000, 3000, 10_000), 13_000);
    }

    #[test]
    fn arrange_is_a_uniform_permutation() {
        let mut firsts = [0usize; 4];
        let mut rng = ChaCha20Rng::seed_from_u64(1);
        for _ in 0..4000 {
            let order = arrange(4, &mut rng);
            let mut sorted = order.clone();
            sorted.sort_unstable();
            assert_eq!(sorted, vec![0, 1, 2, 3]);
            firsts[order[0]] += 1;
        }
        // Each item leads about a quarter of the orders.
        assert!(firsts.iter().all(|n| (800..1200).contains(n)), "{firsts:?}");
    }

    #[test]
    fn take_for_epoch_fills_the_room_with_a_random_set() {
        let sizes = vec![1, 2, 1, 1, 1];
        assert_eq!(
            take_for_epoch(&sizes, 10, &mut ChaCha20Rng::seed_from_u64(1)),
            vec![true; 5]
        );
        let mut taken = [0usize; 5];
        for seed in 0..1000 {
            let take = take_for_epoch(&sizes, 3, &mut ChaCha20Rng::seed_from_u64(seed));
            let n: usize = sizes.iter().zip(&take).filter(|x| *x.1).map(|x| x.0).sum();
            assert!((2..=3).contains(&n), "seed {seed}: {take:?}");
            for (t, k) in taken.iter_mut().zip(&take) {
                *t += usize::from(*k);
            }
        }
        // Every single-package submission is as likely to wait as any other.
        let singles = [taken[0], taken[2], taken[3], taken[4]];
        let (lo, hi) = (singles.iter().min().unwrap(), singles.iter().max().unwrap());
        assert!(hi - lo < 120, "{taken:?}");
    }

    #[cfg(feature = "test-hooks")]
    #[test]
    fn seeded_draws_repeat() {
        let a = arrange(9, &mut SeededDraw::new(5));
        assert_eq!(a, arrange(9, &mut SeededDraw::new(5)));
        assert_ne!(a, arrange(9, &mut SeededDraw::new(6)));
    }

    #[test]
    fn windows_cut_by_count_and_bytes() {
        let small = vec![(100, 100); 10];
        assert_eq!(windows(&small, 4, usize::MAX), vec![0..4, 4..8, 8..10]);
        let big = vec![(10, 1000); 5];
        let per = batch_item_bytes(10, 1000);
        let cap = BATCH_FRAMING_BYTES + 2 * per;
        assert_eq!(windows(&big, 100, cap), vec![0..2, 2..4, 4..5]);
        assert_eq!(windows(&[(10, cap * 2)], 100, cap), vec![0..1]);
        assert!(windows(&[], 4, cap).is_empty());
    }

    #[test]
    fn draws_cover_the_range() {
        let mut rng = ChaCha20Rng::seed_from_u64(9);
        let got: std::collections::BTreeSet<u32> =
            (0..400).map(|_| draw_count(2, 5, &mut rng)).collect();
        assert_eq!(got, [2, 3, 4, 5].into_iter().collect());
        assert_eq!(draw_count(3, 3, &mut rng), 3);
    }
}
