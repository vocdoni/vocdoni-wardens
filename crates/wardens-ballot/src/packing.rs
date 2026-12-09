//! Packing of votes into field elements.
//!
//! Field j goes to lane `j / k`, slot `j % k`, as `t_j · 2^(B·slot)` with
//! `t_j = weighted ? weight · v_j : v_j`. `B` is the bit length of the largest slot tally, so
//! summing up to `census_size` ballots never carries between slots and `k·B ≤ 63` keeps a lane
//! tally below `p`.
use wardens_protocol::params::MAX_CENSUS;

use crate::mode::BallotMode;
use crate::params::PolicyError;

/// Largest `k·B`: a lane tally stays below `2^63 < p`.
pub const LANE_BITS: u32 = 63;
/// Most lanes of a verified ballot; T_prod's width and the package grow with `L`.
pub const MAX_LANES: u8 = 24;
const _: () = assert!(MAX_LANES <= wardens_protocol::params::MAX_FIELDS);

/// Radix packing derived from the policy; never hand-set.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Packing {
    /// `B`, bits per slot.
    pub bits: u8,
    /// `k`, slots per lane.
    pub slots: u8,
    /// `L`, lanes per ballot.
    pub lanes: u8,
}

/// Why votes cannot be packed or unpacked. Carries no vote value.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum PackError {
    #[error("packing does not match the mode")]
    Layout,
    #[error("wrong number of votes")]
    VoteCount,
    #[error("wrong number of lanes")]
    LaneCount,
    #[error("weight out of range")]
    Weight,
    #[error("a slot value does not fit in B bits")]
    SlotOverflow,
    #[error("a lane has bits above k·B")]
    HighBits,
    #[error("a slot beyond the last field is not zero")]
    UnusedSlot,
    #[error("a weighted slot is not a multiple of the weight")]
    NotMultiple,
}

/// Why lane tallies cannot be decoded.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum TallyDecodeError {
    #[error("packing does not match the number of fields")]
    Layout,
    #[error("wrong number of lane tallies")]
    LaneCount,
    #[error("a lane tally has bits above k·B")]
    HighBits,
    #[error("a slot beyond the last field is not zero")]
    UnusedSlot,
}

enum SplitError {
    Layout,
    LaneCount,
    HighBits,
    UnusedSlot,
}

impl Packing {
    /// `B = bitlen(census_size · S_max)`, `k = floor(63 / B)`, `L = ceil(n / k)`; validates the
    /// mode first. Products are u128, so an oversized `T_max` gives `B > 63`, `k = 0` and an error.
    pub fn derive(
        mode: &BallotMode,
        max_weight: u64,
        census_size: u32,
    ) -> Result<Packing, PolicyError> {
        mode.validate(max_weight)?;
        if census_size == 0 || census_size > MAX_CENSUS {
            return Err(PolicyError::CensusSize);
        }
        let weight = if mode.weighted { max_weight } else { 1 };
        let s_max = u128::from(mode.max_value) * u128::from(weight);
        let t_max = u128::from(census_size) * s_max;
        let bits = u128::BITS - t_max.leading_zeros();
        let slots = LANE_BITS.checked_div(bits).unwrap_or(0);
        if slots == 0 {
            return Err(PolicyError::Packing);
        }
        let lanes = u32::from(mode.num_fields).div_ceil(slots);
        Ok(Packing {
            bits: u8::try_from(bits).map_err(|_| PolicyError::Packing)?,
            slots: u8::try_from(slots).map_err(|_| PolicyError::Packing)?,
            lanes: u8::try_from(lanes).map_err(|_| PolicyError::Packing)?,
        })
    }

    /// `S_max = max_value · (weighted ? max_weight : 1)`, saturating (a saturated value can
    /// never pass `derive`).
    pub fn slot_max(mode: &BallotMode, max_weight: u64) -> u64 {
        let weight = if mode.weighted { max_weight } else { 1 };
        mode.max_value.saturating_mul(weight)
    }

    /// Per-ballot lane maximum `Σ_{s<k} S_max·2^(B·s)`, the wardens `max_value`; saturating.
    pub fn lane_max(&self, slot_max: u64) -> u64 {
        let mut acc: u128 = 0;
        for s in 0..u32::from(self.slots) {
            let shift = u32::from(self.bits) * s;
            if shift >= u64::BITS {
                return u64::MAX;
            }
            acc = acc.saturating_add(u128::from(slot_max) << shift);
        }
        u64::try_from(acc).unwrap_or(u64::MAX)
    }

    /// Packs `votes` into `L` lanes. Only checks that each slot value fits in `B` bits; the
    /// ballot rules are [`crate::mode::check_ballot`]'s.
    pub fn pack(
        &self,
        mode: &BallotMode,
        votes: &[u64],
        weight: u64,
    ) -> Result<Vec<u64>, PackError> {
        if !self.fits(mode.num_fields) {
            return Err(PackError::Layout);
        }
        if votes.len() != usize::from(mode.num_fields) {
            return Err(PackError::VoteCount);
        }
        if weight == 0 {
            return Err(PackError::Weight);
        }
        let k = usize::from(self.slots);
        let bits = u32::from(self.bits);
        let mut lanes = vec![0u64; usize::from(self.lanes)];
        for (j, &v) in votes.iter().enumerate() {
            let t = if mode.weighted {
                v.checked_mul(weight).ok_or(PackError::SlotOverflow)?
            } else {
                v
            };
            if t >> bits != 0 {
                return Err(PackError::SlotOverflow);
            }
            let slot = u32::try_from(j % k).map_err(|_| PackError::Layout)?;
            let lane = lanes.get_mut(j / k).ok_or(PackError::Layout)?;
            *lane |= t << (bits * slot);
        }
        Ok(lanes)
    }

    /// Inverse of [`Packing::pack`]; a weighted slot must be an exact multiple of `weight`.
    pub fn unpack_ballot(
        &self,
        mode: &BallotMode,
        lanes: &[u64],
        weight: u64,
    ) -> Result<Vec<u64>, PackError> {
        if weight == 0 {
            return Err(PackError::Weight);
        }
        let slots = self.split(mode.num_fields, lanes).map_err(|e| match e {
            SplitError::Layout => PackError::Layout,
            SplitError::LaneCount => PackError::LaneCount,
            SplitError::HighBits => PackError::HighBits,
            SplitError::UnusedSlot => PackError::UnusedSlot,
        })?;
        if !mode.weighted {
            return Ok(slots);
        }
        slots
            .into_iter()
            .map(|t| {
                if t % weight == 0 {
                    Ok(t / weight)
                } else {
                    Err(PackError::NotMultiple)
                }
            })
            .collect()
    }

    /// Splits each lane tally into its `k` slots of `B` bits: the per-field tally sums. A set bit
    /// above `k·B` or a non-zero slot beyond field `n−1` is an error, never truncated.
    pub fn decode_tally(
        &self,
        num_fields: u8,
        lane_tallies: &[u64],
    ) -> Result<Vec<u64>, TallyDecodeError> {
        self.split(num_fields, lane_tallies).map_err(|e| match e {
            SplitError::Layout => TallyDecodeError::Layout,
            SplitError::LaneCount => TallyDecodeError::LaneCount,
            SplitError::HighBits => TallyDecodeError::HighBits,
            SplitError::UnusedSlot => TallyDecodeError::UnusedSlot,
        })
    }

    /// `1 ≤ B`, `1 ≤ k`, `k·B ≤ 63` and `L = ceil(n / k)`.
    fn fits(&self, num_fields: u8) -> bool {
        let (bits, slots) = (u32::from(self.bits), u32::from(self.slots));
        bits >= 1
            && slots >= 1
            && bits * slots <= LANE_BITS
            && u32::from(self.lanes) == u32::from(num_fields).div_ceil(slots)
            && num_fields >= 1
    }

    fn split(&self, num_fields: u8, lanes: &[u64]) -> Result<Vec<u64>, SplitError> {
        if !self.fits(num_fields) {
            return Err(SplitError::Layout);
        }
        if lanes.len() != usize::from(self.lanes) {
            return Err(SplitError::LaneCount);
        }
        let bits = u32::from(self.bits);
        let used = bits * u32::from(self.slots);
        let mask = (1u64 << bits) - 1;
        let n = usize::from(num_fields);
        let mut out = Vec::with_capacity(n);
        for &lane in lanes {
            if lane >> used != 0 {
                return Err(SplitError::HighBits);
            }
            for s in 0..u32::from(self.slots) {
                let t = (lane >> (bits * s)) & mask;
                if out.len() < n {
                    out.push(t);
                } else if t != 0 {
                    return Err(SplitError::UnusedSlot);
                }
            }
        }
        Ok(out)
    }
}

/// The wardens shape of a policy: `(num_fields = L, max_value = lane maximum)`.
pub fn wardens_shape(
    mode: &BallotMode,
    max_weight: u64,
    census_size: u32,
) -> Result<(u8, u64), PolicyError> {
    let packing = Packing::derive(mode, max_weight, census_size)?;
    Ok((
        packing.lanes,
        packing.lane_max(Packing::slot_max(mode, max_weight)),
    ))
}

#[cfg(test)]
mod tests {
    use rand::rngs::StdRng;
    use rand::{RngExt, SeedableRng};
    use wardens_protocol::params::MAX_CENSUS_WEIGHT;

    use super::*;

    fn mode(n: u8, max: u64, weighted: bool) -> BallotMode {
        BallotMode {
            num_fields: n,
            min_value: 0,
            max_value: max,
            unique_values: false,
            cost_exponent: 1,
            max_value_sum: u64::from(n) * max,
            min_value_sum: 0,
            cost_from_weight: false,
            weighted,
        }
    }

    /// Sums `count` packed ballots lane by lane, asserting no lane sum overflows u64.
    fn add_lanes(acc: &mut [u64], lanes: &[u64], count: u64) {
        for (a, l) in acc.iter_mut().zip(lanes) {
            *a = l
                .checked_mul(count)
                .and_then(|x| a.checked_add(x))
                .expect("lane sum overflow");
        }
    }

    #[test]
    fn derive_matches_the_consult_examples() {
        // consult-fable §4 table, restricted to n <= 8: approval at 1e3/1e4/1e6 voters.
        for (census, bits, slots) in [(1_000, 10, 6), (10_000, 14, 4), (1_000_000, 20, 3)] {
            let p = Packing::derive(&mode(8, 1, false), 1, census).unwrap();
            assert_eq!(
                (p.bits, p.slots, p.lanes),
                (bits, slots, 8u8.div_ceil(slots))
            );
        }
        let p = Packing::derive(&mode(4, 15, true), 100, 1000).unwrap();
        assert_eq!((p.bits, p.slots, p.lanes), (21, 3, 2));
    }

    #[test]
    fn oversized_tally_is_rejected_without_overflow() {
        // T_max ≈ 2^72 must not wrap into an accepted packing.
        let m = mode(1, (1 << 20) - 1, true);
        assert_eq!(
            Packing::derive(&m, MAX_CENSUS_WEIGHT, 1_000_000),
            Err(PolicyError::Packing)
        );
        assert_eq!(
            wardens_shape(&m, MAX_CENSUS_WEIGHT, 1_000_000),
            Err(PolicyError::Packing)
        );
        // 2049 voters push T_max past 2^63.
        assert_eq!(
            Packing::derive(&m, MAX_CENSUS_WEIGHT, 2049),
            Err(PolicyError::Packing)
        );
        assert_eq!(
            Packing::derive(&m, 1, 0),
            Err(PolicyError::CensusSize),
            "census 0 would give B = 0"
        );
        assert_eq!(
            Packing::derive(&m, 1, MAX_CENSUS + 1),
            Err(PolicyError::CensusSize)
        );
    }

    #[test]
    fn largest_accepted_tally_round_trips() {
        let max = (1 << 20) - 1;
        let m = mode(3, max, true);
        let census = 2048u32;
        let p = Packing::derive(&m, MAX_CENSUS_WEIGHT, census).unwrap();
        assert_eq!((p.bits, p.slots, p.lanes), (63, 1, 3));
        let lanes = p.pack(&m, &[max; 3], MAX_CENSUS_WEIGHT).unwrap();
        let mut acc = vec![0u64; 3];
        add_lanes(&mut acc, &lanes, u64::from(census));
        let s_max = max * MAX_CENSUS_WEIGHT;
        assert_eq!(p.decode_tally(3, &acc).unwrap(), vec![s_max * 2048; 3]);
        assert_eq!(p.lane_max(Packing::slot_max(&m, MAX_CENSUS_WEIGHT)), s_max);
    }

    #[test]
    fn decode_of_summed_ballots_equals_the_sums() {
        let mut rng = StdRng::seed_from_u64(0x5107);
        for _ in 0..200 {
            let n = rng.random_range(1..=8u8);
            let weighted = rng.random_bool(0.5);
            let max = rng.random_range(1..(1u64 << 20));
            let max_weight = if weighted {
                rng.random_range(1..=MAX_CENSUS_WEIGHT)
            } else {
                1
            };
            let census = rng.random_range(1..=MAX_CENSUS);
            let m = mode(n, max, weighted);
            let Ok(p) = Packing::derive(&m, max_weight, census) else {
                continue;
            };
            // census ballots of all-max values at max weight: the bound.
            let mut acc = vec![0u64; usize::from(p.lanes)];
            let top = p.pack(&m, &vec![max; usize::from(n)], max_weight).unwrap();
            add_lanes(&mut acc, &top, u64::from(census));
            let s_max = Packing::slot_max(&m, max_weight);
            let want = vec![s_max * u64::from(census); usize::from(n)];
            assert_eq!(p.decode_tally(n, &acc).unwrap(), want);
            let lane_max = p.lane_max(s_max);
            assert!(top.iter().all(|&l| l <= lane_max));
            // The wardens tally check of ElectionParams::validate.
            assert!(u128::from(lane_max) * u128::from(census) < u128::from(wardens_crypto::P));
            assert_eq!(
                wardens_shape(&m, max_weight, census),
                Ok((p.lanes, lane_max))
            );

            // A few random ballots, one at a time.
            let mut acc = vec![0u64; usize::from(p.lanes)];
            let mut want = vec![0u64; usize::from(n)];
            for _ in 0..census.min(64) {
                let w = rng.random_range(1..=max_weight);
                let v: Vec<u64> = (0..n).map(|_| rng.random_range(0..=max)).collect();
                let lanes = p.pack(&m, &v, w).unwrap();
                assert_eq!(p.unpack_ballot(&m, &lanes, w).unwrap(), v);
                add_lanes(&mut acc, &lanes, 1);
                for (s, x) in want.iter_mut().zip(&v) {
                    *s += if weighted { x * w } else { *x };
                }
            }
            assert_eq!(p.decode_tally(n, &acc).unwrap(), want);
        }
    }

    #[test]
    fn decode_tally_rejects_high_bits_and_unused_slots() {
        // n = 5, B = 10, k = 6: one lane, slot 5 unused, bits 60..63 unused.
        let p = Packing::derive(&mode(5, 1, false), 1, 1000).unwrap();
        assert_eq!((p.bits, p.slots, p.lanes), (10, 6, 1));
        assert_eq!(
            p.decode_tally(5, &[1 << 60]),
            Err(TallyDecodeError::HighBits)
        );
        assert_eq!(
            p.decode_tally(5, &[1 << 50]),
            Err(TallyDecodeError::UnusedSlot)
        );
        assert_eq!(p.decode_tally(5, &[1 << 40]).unwrap(), vec![0, 0, 0, 0, 1]);
        assert_eq!(p.decode_tally(5, &[]), Err(TallyDecodeError::LaneCount));
        assert_eq!(p.decode_tally(7, &[0]), Err(TallyDecodeError::Layout));
    }

    #[test]
    fn pack_and_unpack_reject_malformed_input() {
        let m = mode(2, 10, true);
        let p = Packing::derive(&m, 100, 10).unwrap();
        assert_eq!(p.pack(&m, &[1], 1), Err(PackError::VoteCount));
        assert_eq!(p.pack(&m, &[1, 2], 0), Err(PackError::Weight));
        assert_eq!(p.pack(&m, &[1, 1 << 40], 1), Err(PackError::SlotOverflow));
        assert_eq!(p.pack(&m, &[1, u64::MAX], 2), Err(PackError::SlotOverflow));
        let lanes = p.pack(&m, &[3, 4], 7).unwrap();
        assert_eq!(p.unpack_ballot(&m, &lanes, 7).unwrap(), vec![3, 4]);
        assert_eq!(p.unpack_ballot(&m, &lanes, 2), Err(PackError::NotMultiple));
        assert_eq!(p.unpack_ballot(&m, &lanes, 0), Err(PackError::Weight));
        let bad = Packing { slots: 0, ..p };
        assert_eq!(bad.pack(&m, &[1, 2], 1), Err(PackError::Layout));
    }
}
