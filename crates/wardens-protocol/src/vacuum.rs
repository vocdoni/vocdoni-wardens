//! The pace of the `incremental_vacuum` steps hubs and wardens run after a purge (SPEC.md
//! "Retention"): each step frees as many pages as the last step's hold says fit the budget.
use std::time::Duration;

/// Pages of the first step.
pub const FIRST_PAGES: i64 = 256;
/// Fewest and most pages of one step.
pub const MIN_PAGES: i64 = 16;
pub const MAX_PAGES: i64 = 8192;
/// A step that holds the database longer halves the next one.
pub const HOLD_BUDGET: Duration = Duration::from_millis(100);
/// A step that holds it for less doubles the next one.
pub const GROW_BELOW: Duration = Duration::from_millis(25);

/// One vacuum run: the next step's size and what the steps so far freed and held.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VacuumPace {
    pages: i64,
    pub steps: u32,
    pub freed: i64,
    pub held: Duration,
    pub max_hold: Duration,
}

impl Default for VacuumPace {
    fn default() -> Self {
        VacuumPace {
            pages: FIRST_PAGES,
            steps: 0,
            freed: 0,
            held: Duration::ZERO,
            max_hold: Duration::ZERO,
        }
    }
}

impl VacuumPace {
    /// Pages the next step may free.
    pub fn pages(&self) -> i64 {
        self.pages
    }

    /// Records a step that freed `freed` pages and held the database for `held`; returns the
    /// pause before the next step, as long as the step, so other work gets at least half the time.
    pub fn record(&mut self, freed: i64, held: Duration) -> Duration {
        self.steps = self.steps.saturating_add(1);
        self.freed = self.freed.saturating_add(freed);
        self.held = self.held.saturating_add(held);
        self.max_hold = self.max_hold.max(held);
        if held > HOLD_BUDGET {
            self.pages = (self.pages / 2).max(MIN_PAGES);
        } else if held < GROW_BELOW {
            self.pages = self.pages.saturating_mul(2).min(MAX_PAGES);
        }
        held
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MS: Duration = Duration::from_millis(1);

    #[test]
    fn slow_steps_shrink_and_fast_ones_grow_within_bounds() {
        let mut p = VacuumPace::default();
        assert_eq!(p.pages(), FIRST_PAGES);
        let mut sizes = Vec::new();
        for _ in 0..10 {
            p.record(p.pages(), 150 * MS);
            sizes.push(p.pages());
        }
        assert_eq!(sizes[..4], [128, 64, 32, 16]);
        assert!(sizes.iter().all(|&s| s >= MIN_PAGES));
        assert_eq!(p.pages(), MIN_PAGES);
        for _ in 0..20 {
            p.record(p.pages(), 10 * MS);
        }
        assert_eq!(p.pages(), MAX_PAGES);
        p.record(1, 50 * MS);
        assert_eq!(p.pages(), MAX_PAGES, "within the budget the size stays");
    }

    #[test]
    fn a_step_proportional_to_its_pages_settles_within_the_budget() {
        // 1 ms per page: 256 pages hold 256 ms, then 128, then 64 stays.
        let mut p = VacuumPace::default();
        let mut holds = Vec::new();
        for _ in 0..8 {
            let n = p.pages();
            let held = MS * u32::try_from(n).unwrap();
            assert_eq!(p.record(n, held), held, "the pause is the step's own hold");
            holds.push(held);
        }
        assert_eq!(holds[..3], [256 * MS, 128 * MS, 64 * MS]);
        assert!(holds[2..].iter().all(|h| *h <= HOLD_BUDGET));
        assert_eq!(p.steps, 8);
        assert_eq!(p.freed, 256 + 128 + 6 * 64);
        assert_eq!(p.max_hold, 256 * MS);
        assert_eq!(p.held, (256 + 128 + 6 * 64) * MS);
    }
}
