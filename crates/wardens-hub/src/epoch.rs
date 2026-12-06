//! Pure parts of the clocked epochs of verified elections (README "Hidden revotes"): when an
//! epoch ends, which submissions it takes, in what order and in which batches.
use std::collections::{BTreeMap, HashSet};
use std::ops::Range;

use rand::{Rng, RngExt};
use wardens_protocol::VoterId;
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

/// A uniform draw in `min..=max`, from private randomness.
pub fn draw_count<R: Rng + ?Sized>(min: u32, max: u32, rng: &mut R) -> u32 {
    if min >= max {
        min
    } else {
        rng.random_range(min..=max)
    }
}

/// A uniformly random order of the items, except that two items of the same voter keep their
/// input (arrival) order. Returns item indices in the new order.
pub fn arrange<R: Rng + ?Sized>(voters: &[VoterId], rng: &mut R) -> Vec<usize> {
    let mut slots: Vec<usize> = (0..voters.len()).collect();
    for i in (1..slots.len()).rev() {
        let j = rng.random_range(0..=i);
        slots.swap(i, j);
    }
    // slots[item] is the item's random position; each voter's items take that voter's
    // positions in arrival order.
    let mut by_voter: BTreeMap<&VoterId, Vec<usize>> = BTreeMap::new();
    for (item, v) in voters.iter().enumerate() {
        by_voter.entry(v).or_default().push(item);
    }
    let mut order = vec![0usize; voters.len()];
    for items in by_voter.values() {
        let mut pos: Vec<usize> = items
            .iter()
            .filter_map(|i| slots.get(*i).copied())
            .collect();
        pos.sort_unstable();
        for (item, p) in items.iter().zip(pos) {
            if let Some(o) = order.get_mut(p) {
                *o = *item;
            }
        }
    }
    order
}

/// RH4: which submissions (arrival order; each its voters) an epoch with room for `intake`
/// packages takes. A random set fills the room; a submission is carried to the next epoch when
/// it was not drawn or when an earlier one of the same voter is carried, so a voter's packages
/// never overtake each other. Returns one flag per submission (true: taken now).
pub fn take_for_epoch<R: Rng + ?Sized>(
    subs: &[Vec<VoterId>],
    intake: usize,
    rng: &mut R,
) -> Vec<bool> {
    let total: usize = subs.iter().map(Vec::len).sum();
    let mut drawn = vec![total <= intake; subs.len()];
    if total > intake {
        let mut idx: Vec<usize> = (0..subs.len()).collect();
        for i in (1..idx.len()).rev() {
            let j = rng.random_range(0..=i);
            idx.swap(i, j);
        }
        let mut room = intake;
        for i in idx {
            let n = subs.get(i).map_or(0, Vec::len);
            if n <= room {
                room -= n;
                if let Some(d) = drawn.get_mut(i) {
                    *d = true;
                }
            }
        }
    }
    let mut blocked: HashSet<VoterId> = HashSet::new();
    subs.iter()
        .zip(drawn)
        .map(|(voters, d)| {
            let take = d && !voters.iter().any(|v| blocked.contains(v));
            if !take {
                blocked.extend(voters.iter().copied());
            }
            take
        })
        .collect()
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
    fn arrange_keeps_each_voters_order_and_mixes_the_rest() {
        let (a, b, c) = ([1u8; 32], [2u8; 32], [3u8; 32]);
        let voters = vec![a, b, a, c, b, a, c, c];
        let mut firsts = std::collections::HashSet::new();
        for seed in 0..200 {
            let order = arrange(&voters, &mut ChaCha20Rng::seed_from_u64(seed));
            let mut sorted = order.clone();
            sorted.sort_unstable();
            assert_eq!(sorted, (0..voters.len()).collect::<Vec<_>>());
            for v in [a, b, c] {
                let mine: Vec<usize> = order.iter().copied().filter(|i| voters[*i] == v).collect();
                assert!(
                    mine.windows(2).all(|w| w[0] < w[1]),
                    "seed {seed}: {order:?}"
                );
            }
            firsts.insert(order[0]);
        }
        // Every voter's first item leads some order.
        assert_eq!(firsts, [0usize, 1, 3].into_iter().collect());
    }

    #[test]
    fn take_for_epoch_fills_the_room_and_never_lets_a_voter_overtake_itself() {
        let (a, b, c, d) = ([1u8; 32], [2u8; 32], [3u8; 32], [4u8; 32]);
        let subs = vec![vec![a], vec![b, c], vec![a, d], vec![c], vec![d]];
        assert_eq!(
            take_for_epoch(&subs, 10, &mut ChaCha20Rng::seed_from_u64(1)),
            vec![true; 5]
        );
        let mut seen = std::collections::HashSet::new();
        for seed in 0..300 {
            let take = take_for_epoch(&subs, 3, &mut ChaCha20Rng::seed_from_u64(seed));
            let n: usize = subs
                .iter()
                .zip(&take)
                .filter(|x| *x.1)
                .map(|x| x.0.len())
                .sum();
            assert!(n <= 3, "seed {seed}");
            // A carried submission carries every later one sharing a voter with it.
            for i in 0..subs.len() {
                for j in i + 1..subs.len() {
                    if !take[i] && subs[j].iter().any(|v| subs[i].contains(v)) {
                        assert!(!take[j], "seed {seed}: {take:?}");
                    }
                }
            }
            seen.insert(take);
        }
        assert!(seen.len() > 3, "the carried set is random");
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
