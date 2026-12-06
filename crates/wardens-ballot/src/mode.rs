//! Ballot mode rules and validation.
use serde::{Deserialize, Serialize};

use crate::params::PolicyError;

/// Largest `num_fields` of a ballot.
pub const MAX_NUM_FIELDS: u8 = 8;
/// Largest `cost_exponent`.
pub const MAX_COST_EXPONENT: u8 = 3;
/// Bit width of a vote value: `max_value < 2^VALUE_BITS`.
pub const VALUE_BITS: u32 = 20;
/// Every cost, sum and comparison operand of a valid mode is below `2^INT_BITS`.
pub const INT_BITS: u32 = 62;

/// Ballot rules of an election, after davinci's ballot mode without `group_size` (spec F12).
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
    /// The mode part of the policy checks (spec "Integer safety", F12); every product in u128.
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
        if max_weight == 0 || max_weight > csp::MAX_WEIGHT {
            return Err(PolicyError::MaxWeight);
        }
        Ok(())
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

/// Nodes [`filler_ballot`] visits before it gives up; far above what any mode of up to eight
/// fields needs, so `None` means no valid ballot in practice, and callers refuse the mode.
pub const FILLER_BUDGET: usize = 1 << 20;

/// The least valid ballot (lexicographically, values ascending) for `weight`, by a depth-first
/// search over sorted ballots with exact bounds on the remaining cost; a ballot's cost and validity
/// do not depend on the field order. `None` if there is none or the search exceeds its budget.
pub fn filler_ballot(mode: &BallotMode, weight: u64, max_weight: u64) -> Option<Vec<u64>> {
    if weight == 0 || weight > max_weight {
        return None;
    }
    let limit = u128::from(if mode.cost_from_weight {
        weight
    } else {
        mode.max_value_sum
    });
    let mut s = Filler {
        mode,
        e: u32::from(mode.cost_exponent),
        lo: u128::from(mode.min_value_sum),
        limit,
        nodes: 0,
        out: Vec::with_capacity(usize::from(mode.num_fields)),
    };
    s.dfs(mode.min_value, 0)?;
    let v = s.out;
    check_ballot(mode, &v, weight, max_weight).ok().map(|_| v)
}

struct Filler<'a> {
    mode: &'a BallotMode,
    e: u32,
    lo: u128,
    limit: u128,
    nodes: usize,
    out: Vec<u64>,
}

impl Filler<'_> {
    fn pow(&self, v: u64) -> u128 {
        u128::from(v).pow(self.e)
    }

    /// Least and greatest cost of `r` more fields, each at least `lb` (ascending, strictly under
    /// `unique_values`); `None` if they cannot fit under `max_value`.
    fn bounds(&self, lb: u64, r: u64) -> Option<(u128, u128)> {
        let max = self.mode.max_value;
        if r == 0 {
            return Some((0, 0));
        }
        if self.mode.unique_values {
            if lb.checked_add(r - 1)? > max {
                return None;
            }
            let lo = (0..r).map(|t| self.pow(lb + t)).sum();
            let hi = (0..r).map(|t| self.pow(max - t)).sum();
            Some((lo, hi))
        } else {
            (lb <= max).then(|| (u128::from(r) * self.pow(lb), u128::from(r) * self.pow(max)))
        }
    }

    /// Smallest `v` in `lb..=max_value` with `v^e >= target`.
    fn root_at_least(&self, lb: u64, target: u128) -> Option<u64> {
        let (mut a, mut b) = (lb, self.mode.max_value);
        if self.pow(b) < target {
            return None;
        }
        while a < b {
            let m = a + (b - a) / 2;
            if self.pow(m) >= target {
                b = m
            } else {
                a = m + 1
            }
        }
        Some(a)
    }

    /// Fills `out` from its current length with values from `lb` up; `Some` once it is full.
    fn dfs(&mut self, lb: u64, cost: u128) -> Option<()> {
        self.nodes += 1;
        if self.nodes > FILLER_BUDGET {
            return None;
        }
        let n = u64::from(self.mode.num_fields);
        let r = n - self.out.len() as u64;
        if r == 0 {
            return (self.lo..=self.limit).contains(&cost).then_some(());
        }
        if lb > self.mode.max_value {
            return None;
        }
        let step = u64::from(self.mode.unique_values);
        // After this field, `r - 1` more from `v + step` up: their greatest cost does not depend
        // on `v`, so the smallest useful `v` follows from `min_value_sum`.
        let (_, hi_after) = self.bounds(lb + step, r - 1)?;
        let need = self.lo.saturating_sub(cost + hi_after);
        let mut v = self.root_at_least(lb, need)?;
        loop {
            let (lo_after, _) = self.bounds(v + step, r - 1)?;
            if cost + self.pow(v) + lo_after > self.limit {
                return None;
            }
            self.out.push(v);
            if self.dfs(v + step, cost + self.pow(v)).is_some() {
                return Some(());
            }
            self.out.pop();
            if self.nodes > FILLER_BUDGET || v >= self.mode.max_value {
                return None;
            }
            v += 1;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn filler_mode() -> BallotMode {
        BallotMode {
            num_fields: 4,
            min_value: 0,
            max_value: 3,
            unique_values: false,
            cost_exponent: 1,
            max_value_sum: 12,
            min_value_sum: 0,
            cost_from_weight: false,
            weighted: true,
        }
    }

    #[test]
    fn filler_ballot_finds_the_least_valid_ballot_or_none() {
        let m = filler_mode();
        assert_eq!(filler_ballot(&m, 1, 10), Some(vec![0, 0, 0, 0]));
        let m7 = BallotMode {
            min_value_sum: 7,
            ..m
        };
        assert_eq!(filler_ballot(&m7, 1, 10), Some(vec![0, 1, 3, 3]));
        // Squares summing to exactly 30 out of 0..=5: a greedy search misses [0, 1, 2, 5].
        let sq = BallotMode {
            max_value: 5,
            cost_exponent: 2,
            min_value_sum: 30,
            max_value_sum: 30,
            ..m
        };
        assert_eq!(filler_ballot(&sq, 1, 10), Some(vec![0, 1, 2, 5]));
        let uniq = BallotMode {
            unique_values: true,
            ..sq
        };
        assert_eq!(filler_ballot(&uniq, 1, 10), Some(vec![0, 1, 2, 5]));
        // 31 = 25 + 4 + 1 + 1 needs a repeat; 3 has no four distinct squares.
        let thirty_one = BallotMode {
            min_value_sum: 31,
            max_value_sum: 31,
            ..sq
        };
        check_ballot(
            &thirty_one,
            &filler_ballot(&thirty_one, 1, 10).unwrap(),
            1,
            10,
        )
        .unwrap();
        let three = BallotMode {
            min_value_sum: 3,
            max_value_sum: 3,
            ..uniq
        };
        assert_eq!(filler_ballot(&three, 1, 10), None);
        // Four distinct values in 0..=2, and a minimum above the limit.
        let narrow = BallotMode {
            unique_values: true,
            max_value: 2,
            ..m
        };
        assert_eq!(filler_ballot(&narrow, 1, 10), None);
        assert_eq!(
            filler_ballot(
                &BallotMode {
                    min_value_sum: 13,
                    ..m
                },
                1,
                10
            ),
            None
        );
        // The cost limit is the weight: a low weight has no valid ballot.
        let w = BallotMode {
            cost_from_weight: true,
            weighted: false,
            min_value_sum: 2,
            ..m
        };
        assert_eq!(filler_ballot(&w, 2, 10), Some(vec![0, 0, 0, 2]));
        assert_eq!(filler_ballot(&w, 1, 10), None);
        assert_eq!(filler_ballot(&w, 11, 10), None, "weight above max_weight");
        // Every result is valid, across many small modes.
        for e in 1..=3u8 {
            for lo in 0..20u64 {
                for unique in [false, true] {
                    let m = BallotMode {
                        cost_exponent: e,
                        min_value_sum: lo,
                        max_value_sum: lo + (lo % 3),
                        unique_values: unique,
                        max_value: 4,
                        ..m
                    };
                    if let Some(v) = filler_ballot(&m, 1, 10) {
                        check_ballot(&m, &v, 1, 10).unwrap();
                    } else {
                        assert!(!any_valid(&m), "{m:?}");
                    }
                }
            }
        }
    }

    /// Exhaustive check over every ballot of a small mode.
    fn any_valid(m: &BallotMode) -> bool {
        let n = usize::from(m.num_fields);
        let k = m.max_value - m.min_value + 1;
        (0..k.pow(n as u32)).any(|mut c| {
            let v: Vec<u64> = (0..n)
                .map(|_| {
                    let x = m.min_value + c % k;
                    c /= k;
                    x
                })
                .collect();
            check_ballot(m, &v, 1, 10).is_ok()
        })
    }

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
