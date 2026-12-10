//! Ballot mode rules and validation.
use serde::{Deserialize, Serialize};
use wardens_protocol::params::MAX_CENSUS_WEIGHT;

use crate::params::PolicyError;

/// Largest `num_fields` of a ballot.
pub const MAX_NUM_FIELDS: u8 = 64;
/// Largest `num_fields` with `unique_values`: the uniqueness check takes `n(n-1)/2` columns.
pub const MAX_UNIQUE_FIELDS: u8 = 32;
/// Largest `cost_exponent`.
pub const MAX_COST_EXPONENT: u8 = 3;
/// Bit width of a vote value: `max_value < 2^VALUE_BITS`.
pub const VALUE_BITS: u32 = 20;
/// Every cost, sum and comparison operand of a valid mode is below `2^INT_BITS`.
pub const INT_BITS: u32 = 62;

/// Ballot rules of an election, after davinci's ballot mode without `group_size`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct BallotMode {
    pub num_fields: u8,
    pub min_value: u64,
    pub max_value: u64,
    pub unique_values: bool,
    pub cost_exponent: u8,
    pub max_value_sum: u64,
    pub min_value_sum: u64,
    /// The cost limit is the voter's weight instead of `max_value_sum`.
    pub cost_from_weight: bool,
    /// Every field counts `weight · v_j` in the tally.
    pub weighted: bool,
}

/// Why a ballot breaks its mode. Carries no vote value or index.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum BallotError {
    #[error("wrong number of votes")]
    VoteCount,
    #[error("weight out of range")]
    Weight,
    #[error("vote out of range")]
    VoteRange,
    #[error("duplicate vote value")]
    Duplicate,
    #[error("cost below min_value_sum")]
    CostBelowMin,
    #[error("cost above the limit")]
    CostAboveLimit,
    #[error("cost overflows")]
    Overflow,
}

impl BallotMode {
    /// The mode part of the policy checks; every product in u128.
    pub fn validate(&self, max_weight: u64) -> Result<(), PolicyError> {
        if self.num_fields == 0 || self.num_fields > MAX_NUM_FIELDS {
            return Err(PolicyError::NumFields);
        }
        if self.cost_exponent == 0 || self.cost_exponent > MAX_COST_EXPONENT {
            return Err(PolicyError::CostExponent);
        }
        if self.max_value == 0 || self.max_value >= 1 << VALUE_BITS {
            return Err(PolicyError::MaxValue);
        }
        if self.min_value > self.max_value {
            return Err(PolicyError::MinValue);
        }
        if self.unique_values && self.num_fields > MAX_UNIQUE_FIELDS {
            return Err(PolicyError::UniqueFields);
        }
        if self.unique_values && u64::from(self.num_fields) > self.max_value - self.min_value + 1 {
            return Err(PolicyError::UniqueUnsatisfiable);
        }
        let bound = 1u128 << INT_BITS;
        let max_cost = u128::from(self.num_fields)
            * u128::from(self.max_value).pow(u32::from(self.cost_exponent));
        if max_cost >= bound {
            return Err(PolicyError::CostBound);
        }
        if u128::from(self.max_value_sum) >= bound || u128::from(self.min_value_sum) >= bound {
            return Err(PolicyError::SumBound);
        }
        if !self.cost_from_weight && self.max_value_sum == 0 {
            return Err(PolicyError::MaxValueSum);
        }
        if self.weighted && self.cost_from_weight {
            return Err(PolicyError::WeightedCostFromWeight);
        }
        if max_weight == 0 || max_weight > MAX_CENSUS_WEIGHT {
            return Err(PolicyError::MaxWeight);
        }
        // Every ballot costs within `cost_range`; the bounds must leave one cost.
        let (min_cost, max_cost) = self.cost_range();
        let limit = u128::from(if self.cost_from_weight {
            max_weight
        } else {
            self.max_value_sum
        });
        let min_sum = u128::from(self.min_value_sum);
        if min_sum > max_cost || min_sum > limit || min_cost > limit {
            return Err(PolicyError::CostUnsatisfiable);
        }
        Ok(())
    }

    /// The smallest and largest cost `Σ v^e` of a ballot in range: `n` values at `min` (or
    /// `min, min + 1, ...` with `unique_values`) and `n` at `max` (or `max, max − 1, ...`).
    /// For a mode whose `max_value < 2^20` and `n <= 64` (`validate`'s first checks).
    pub fn cost_range(&self) -> (u128, u128) {
        let e = u32::from(self.cost_exponent);
        let n = u64::from(self.num_fields);
        let (lo, hi) = (u128::from(self.min_value), u128::from(self.max_value));
        if self.unique_values {
            let lows = (0..n).map(|i| (lo + u128::from(i)).pow(e)).sum();
            let highs = (0..n)
                .map(|i| hi.saturating_sub(u128::from(i)).pow(e))
                .sum();
            (lows, highs)
        } else {
            (u128::from(n) * lo.pow(e), u128::from(n) * hi.pow(e))
        }
    }

    /// The least weight a voter needs to cast any ballot when `cost_from_weight`: the larger of
    /// `min_value_sum` and the smallest cost. `None` without `cost_from_weight`.
    pub fn min_weight_to_vote(&self) -> Option<u128> {
        self.cost_from_weight
            .then(|| self.cost_range().0.max(u128::from(self.min_value_sum)))
    }
}

/// Native R-BAL: checks `votes` and `weight` against `mode` and returns the cost `Σ v^e`.
/// The upper limit is `weight` when `cost_from_weight`, else `max_value_sum` (0 never disables it).
pub fn check_ballot(
    mode: &BallotMode,
    votes: &[u64],
    weight: u64,
    max_weight: u64,
) -> Result<u64, BallotError> {
    if votes.len() != usize::from(mode.num_fields) {
        return Err(BallotError::VoteCount);
    }
    if weight == 0 || weight > max_weight {
        return Err(BallotError::Weight);
    }
    if votes
        .iter()
        .any(|&v| v < mode.min_value || v > mode.max_value)
    {
        return Err(BallotError::VoteRange);
    }
    if mode.unique_values
        && votes
            .iter()
            .enumerate()
            .any(|(i, v)| votes.iter().skip(i + 1).any(|w| w == v))
    {
        return Err(BallotError::Duplicate);
    }
    let mut cost: u128 = 0;
    for &v in votes {
        let term = u128::from(v)
            .checked_pow(u32::from(mode.cost_exponent))
            .ok_or(BallotError::Overflow)?;
        cost = cost.checked_add(term).ok_or(BallotError::Overflow)?;
    }
    let cost = u64::try_from(cost).map_err(|_| BallotError::Overflow)?;
    if cost < mode.min_value_sum {
        return Err(BallotError::CostBelowMin);
    }
    let limit = if mode.cost_from_weight {
        weight
    } else {
        mode.max_value_sum
    };
    if cost > limit {
        return Err(BallotError::CostAboveLimit);
    }
    Ok(cost)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mode(
        n: u8,
        unique: bool,
        cost_from_weight: bool,
        e: u8,
        (min, max): (u64, u64),
        (max_sum, min_sum): (u64, u64),
    ) -> BallotMode {
        BallotMode {
            num_fields: n,
            min_value: min,
            max_value: max,
            unique_values: unique,
            cost_exponent: e,
            max_value_sum: max_sum,
            min_value_sum: min_sum,
            cost_from_weight,
            weighted: false,
        }
    }

    /// davinci-stark @ 5081410 tests/ballot_e2e.rs mode cases (weight 0 there is 1 here, since
    /// R-BAL requires weight >= 1), with "max_value_sum = 0 disables the upper bound" inverted.
    #[test]
    fn check_ballot_davinci_cases() {
        type Case = (
            &'static str,
            BallotMode,
            Vec<u64>,
            u64,
            Result<u64, BallotError>,
        );
        let cases: Vec<Case> = vec![
            (
                "webapp defaults",
                mode(5, false, false, 2, (0, 16), (1125, 5)),
                vec![1, 2, 3, 4, 5],
                1,
                Ok(55),
            ),
            (
                "out of range",
                mode(5, false, false, 2, (0, 2), (1125, 0)),
                vec![1, 2, 3, 4, 5],
                1,
                Err(BallotError::VoteRange),
            ),
            (
                "duplicate with uniqueness",
                mode(4, true, false, 1, (0, 10), (20, 0)),
                vec![1, 1, 2, 3],
                1,
                Err(BallotError::Duplicate),
            ),
            (
                "cost above max_value_sum",
                mode(3, false, false, 2, (0, 10), (50, 0)),
                vec![5, 5, 5],
                1,
                Err(BallotError::CostAboveLimit),
            ),
            (
                "cost below min_value_sum",
                mode(2, false, false, 1, (0, 10), (100, 5)),
                vec![1, 1],
                1,
                Err(BallotError::CostBelowMin),
            ),
            (
                "cost_from_weight uses the weight limit",
                mode(2, false, true, 1, (0, 10), (999, 0)),
                vec![3, 3],
                5,
                Err(BallotError::CostAboveLimit),
            ),
            (
                "cost_from_weight within the weight",
                mode(2, false, true, 1, (0, 10), (0, 0)),
                vec![3, 3],
                6,
                Ok(6),
            ),
            (
                "simple valid unique",
                mode(3, true, false, 1, (0, 5), (15, 0)),
                vec![3, 2, 5],
                1,
                Ok(10),
            ),
            (
                "max_value_sum = 0 is a zero limit, not disabled",
                mode(3, false, false, 1, (0, 50), (0, 0)),
                vec![50, 49, 48],
                1,
                Err(BallotError::CostAboveLimit),
            ),
            (
                "duplicates allowed without uniqueness",
                mode(3, false, false, 1, (0, 5), (15, 0)),
                vec![5, 5, 0],
                1,
                Ok(10),
            ),
            (
                "approval exact sum",
                mode(6, false, false, 1, (0, 1), (3, 3)),
                vec![1, 0, 1, 0, 1, 0],
                1,
                Ok(3),
            ),
            (
                "ranked choice",
                mode(3, true, false, 1, (1, 3), (6, 6)),
                vec![1, 2, 3],
                1,
                Ok(6),
            ),
            (
                "approval overflow",
                mode(6, false, false, 1, (0, 1), (3, 3)),
                vec![1, 1, 1, 1, 0, 0],
                1,
                Err(BallotError::CostAboveLimit),
            ),
            (
                "ranked choice duplicate",
                mode(3, true, false, 1, (1, 3), (6, 6)),
                vec![1, 1, 2],
                1,
                Err(BallotError::Duplicate),
            ),
            (
                "all zero with positive min cost",
                mode(3, false, false, 1, (0, 5), (10, 1)),
                vec![0, 0, 0],
                1,
                Err(BallotError::CostBelowMin),
            ),
        ];
        for (name, m, votes, weight, want) in cases {
            assert_eq!(check_ballot(&m, &votes, weight, 100), want, "{name}");
        }
        // The inverted davinci row is also refused as a policy.
        let disabled = mode(3, false, false, 1, (0, 50), (0, 0));
        assert_eq!(disabled.validate(1), Err(PolicyError::MaxValueSum));
    }

    /// Cost bounds no ballot can meet are refused: `min_value_sum` above the largest cost or
    /// the limit, or the smallest cost above the limit (`max_value_sum`, or `max_weight` with
    /// `cost_from_weight`). One unit less on each side validates.
    #[test]
    fn unsatisfiable_cost_rules_are_refused() {
        let unsat = Err(PolicyError::CostUnsatisfiable);
        // n = 4, values 3..=3, e = 2: every ballot costs 36.
        let m = mode(4, false, false, 2, (3, 3), (36, 0));
        assert_eq!(m.validate(1), Ok(()));
        assert_eq!(mode(4, false, false, 2, (3, 3), (35, 0)).validate(1), unsat);
        assert_eq!(
            mode(4, false, false, 2, (3, 3), (36, 36)).validate(1),
            Ok(())
        );
        assert_eq!(
            mode(4, false, false, 2, (3, 3), (36, 37)).validate(1),
            unsat
        );
        // min_value_sum above max_value_sum, and above the largest cost n·max^e = 4·25.
        assert_eq!(
            mode(4, false, false, 2, (0, 5), (50, 50)).validate(1),
            Ok(())
        );
        assert_eq!(
            mode(4, false, false, 2, (0, 5), (50, 51)).validate(1),
            unsat
        );
        assert_eq!(
            mode(4, false, false, 2, (0, 5), (200, 100)).validate(1),
            Ok(())
        );
        assert_eq!(
            mode(4, false, false, 2, (0, 5), (200, 101)).validate(1),
            unsat
        );
        // cost_from_weight: the limit is max_weight.
        let w = mode(2, false, true, 1, (2, 9), (0, 4));
        assert_eq!(w.validate(4), Ok(()));
        assert_eq!(w.validate(3), unsat);
        let w = mode(2, false, true, 1, (0, 9), (0, 5));
        assert_eq!(w.validate(5), Ok(()));
        assert_eq!(w.validate(4), unsat);
        // Each such policy, accepted, would refuse every ballot.
        let dead = mode(4, false, false, 2, (3, 3), (20, 0));
        assert_eq!(
            check_ballot(&dead, &[3, 3, 3, 3], 1, 1),
            Err(BallotError::CostAboveLimit)
        );
        assert_eq!(dead.validate(1), unsat);
    }

    /// With `unique_values` the cost range is that of `n` distinct values: `min, min + 1, ...`
    /// at least, `max, max − 1, ...` at most; bounds outside it are refused.
    #[test]
    fn unique_values_narrow_the_cost_range() {
        let unsat = Err(PolicyError::CostUnsatisfiable);
        // n = 4 distinct values in 1..=15, e = 2: 1 + 4 + 9 + 16 = 30 at least.
        let m = mode(4, true, false, 2, (1, 15), (30, 0));
        assert_eq!(m.cost_range(), (30, 225 + 196 + 169 + 144));
        assert_eq!(m.validate(1), Ok(()));
        assert_eq!(mode(4, true, false, 2, (1, 15), (29, 0)).validate(1), unsat);
        assert_eq!(
            mode(4, false, false, 2, (1, 15), (29, 0)).validate(1),
            Ok(())
        );
        // n = 3 distinct values in 0..=2 cost at most 2 + 1 + 0 = 3.
        assert_eq!(mode(3, true, false, 1, (0, 2), (9, 3)).validate(1), Ok(()));
        assert_eq!(mode(3, true, false, 1, (0, 2), (9, 4)).validate(1), unsat);
        assert_eq!(mode(3, false, false, 1, (0, 2), (9, 4)).validate(1), Ok(()));
        // With cost_from_weight the smallest cost must fit max_weight.
        let w = mode(4, true, true, 2, (1, 15), (0, 0));
        assert_eq!(w.validate(30), Ok(()));
        assert_eq!(w.validate(29), unsat);
        assert_eq!(w.min_weight_to_vote(), Some(30));
        assert_eq!(
            mode(4, false, true, 1, (1, 15), (0, 6)).min_weight_to_vote(),
            Some(6)
        );
        assert_eq!(m.min_weight_to_vote(), None);
        // The least unique ballot proves the bound tight.
        assert_eq!(check_ballot(&m, &[4, 3, 2, 1], 1, 1), Ok(30));
    }

    /// `unique_values` takes at most `MAX_UNIQUE_FIELDS` fields, and no more fields than allowed
    /// values (no ballot could satisfy it).
    #[test]
    fn unique_values_limits() {
        let mut m = mode(
            MAX_UNIQUE_FIELDS,
            true,
            false,
            1,
            (0, 63),
            (u64::from(u32::MAX), 0),
        );
        assert_eq!(m.validate(1), Ok(()));
        m.num_fields = MAX_UNIQUE_FIELDS + 1;
        assert_eq!(m.validate(1), Err(PolicyError::UniqueFields));
        m.unique_values = false;
        m.num_fields = MAX_NUM_FIELDS;
        assert_eq!(m.validate(1), Ok(()));
        m.num_fields = MAX_NUM_FIELDS + 1;
        assert_eq!(m.validate(1), Err(PolicyError::NumFields));
        let mut m = mode(4, true, false, 1, (5, 8), (100, 0));
        assert_eq!(m.validate(1), Ok(()));
        m.num_fields = 5;
        assert_eq!(m.validate(1), Err(PolicyError::UniqueUnsatisfiable));
        m.unique_values = false;
        assert_eq!(m.validate(1), Ok(()));
    }

    #[test]
    fn check_ballot_weight_count_and_overflow() {
        let m = mode(2, false, false, 1, (0, 10), (100, 0));
        assert_eq!(check_ballot(&m, &[1], 1, 5), Err(BallotError::VoteCount));
        assert_eq!(check_ballot(&m, &[1, 2], 0, 5), Err(BallotError::Weight));
        assert_eq!(check_ballot(&m, &[1, 2], 6, 5), Err(BallotError::Weight));
        assert_eq!(check_ballot(&m, &[1, 2], 5, 5), Ok(3));
        let huge = mode(2, false, false, 3, (0, u64::MAX), (u64::MAX, 0));
        assert_eq!(
            check_ballot(&huge, &[u64::MAX, 1], 1, 1),
            Err(BallotError::Overflow)
        );
    }
}
