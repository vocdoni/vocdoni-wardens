//! The warden's one proving budget, shared by the complaint and tally proofs of every election
//! (README "Sizing"). Callers wait in arrival order, so no election starves another and a large
//! tally proof is not overtaken by a stream of complaints.
use std::sync::{Condvar, Mutex};

use crate::locked;

/// Slots a tally proof asks for: about 12 GB and every core, where a complaint proof needs one
/// core and 0.6 GiB. It takes at most all slots but one, so complaint proofs keep moving.
pub const TALLY_PROOF_WEIGHT: usize = 20;

pub struct ProvingBudget {
    slots: usize,
    state: Mutex<State>,
    turn: Condvar,
}

struct State {
    free: usize,
    /// Next ticket to hand out, and the ticket whose turn it is.
    next: u64,
    serving: u64,
}

/// Slots held until dropped, even by a panic.
pub struct Permit<'a> {
    budget: &'a ProvingBudget,
    weight: usize,
}

impl ProvingBudget {
    pub fn new(slots: usize) -> ProvingBudget {
        let slots = slots.max(1);
        ProvingBudget {
            slots,
            state: Mutex::new(State {
                free: slots,
                next: 0,
                serving: 0,
            }),
            turn: Condvar::new(),
        }
    }

    pub fn slots(&self) -> usize {
        self.slots
    }

    /// Slots a tally proof takes: [`TALLY_PROOF_WEIGHT`], at most all but one, at least one.
    pub fn tally_weight(&self) -> usize {
        TALLY_PROOF_WEIGHT.min(self.slots.saturating_sub(1)).max(1)
    }

    /// Blocks until `weight` slots (at most all of them) are free and every earlier caller has
    /// its slots.
    pub fn acquire(&self, weight: usize) -> Permit<'_> {
        self.wait_turn(self.take_ticket(), weight)
    }

    fn take_ticket(&self) -> u64 {
        let mut s = locked(&self.state);
        let ticket = s.next;
        s.next = s.next.wrapping_add(1);
        ticket
    }

    fn wait_turn(&self, ticket: u64, weight: usize) -> Permit<'_> {
        let weight = weight.clamp(1, self.slots);
        let mut s = locked(&self.state);
        while s.serving != ticket || s.free < weight {
            s = self.turn.wait(s).unwrap_or_else(|e| e.into_inner());
        }
        s.free -= weight;
        s.serving = s.serving.wrapping_add(1);
        drop(s);
        self.turn.notify_all();
        Permit {
            budget: self,
            weight,
        }
    }
}

impl Drop for Permit<'_> {
    fn drop(&mut self) {
        locked(&self.budget.state).free += self.weight;
        self.budget.turn.notify_all();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::time::Duration;

    /// Several elections prove at once: the slots in use never pass the budget, and a tally
    /// proof queued behind a steady stream of complaints gets its turn.
    #[test]
    fn jobs_of_several_elections_share_one_budget() {
        let budget = Arc::new(ProvingBudget::new(3));
        let in_use = Arc::new(AtomicUsize::new(0));
        let peak = Arc::new(AtomicUsize::new(0));
        let done = Arc::new(AtomicUsize::new(0));
        let tallied = Arc::new(AtomicBool::new(false));
        let job = |weight: usize| {
            let (budget, in_use, peak, done) =
                (budget.clone(), in_use.clone(), peak.clone(), done.clone());
            move || {
                let _p = budget.acquire(weight);
                let w = weight.min(budget.slots());
                let now = in_use.fetch_add(w, Ordering::SeqCst) + w;
                peak.fetch_max(now, Ordering::SeqCst);
                std::thread::sleep(Duration::from_millis(5));
                in_use.fetch_sub(w, Ordering::SeqCst);
                done.fetch_add(1, Ordering::SeqCst)
            }
        };
        // Four elections, each with as many complaint workers as the budget has slots, proving
        // until the tally proof ran (or a cap a starving budget would reach).
        let mut workers = Vec::new();
        for _election in 0..4 {
            for _worker in 0..3 {
                let (j, tallied) = (job(1), tallied.clone());
                workers.push(std::thread::spawn(move || {
                    for _ in 0..1000 {
                        if tallied.load(Ordering::SeqCst) {
                            break;
                        }
                        j();
                    }
                }));
            }
        }
        std::thread::sleep(Duration::from_millis(20));
        // The ticket comes first: a job counted after it held an earlier one.
        let ticket = budget.take_ticket();
        let before = done.load(Ordering::SeqCst);
        let permit = budget.wait_turn(ticket, TALLY_PROOF_WEIGHT);
        let during = done.load(Ordering::SeqCst);
        drop(permit);
        tallied.store(true, Ordering::SeqCst);
        for t in workers {
            t.join().unwrap();
        }
        assert!(
            during - before <= 4 * 3,
            "only the jobs queued before it overtake the tally: {}",
            during - before
        );
        assert!(peak.load(Ordering::SeqCst) <= 3);
        assert_eq!(locked(&budget.state).free, 3);
    }

    #[test]
    fn a_tally_proof_leaves_a_slot_for_complaints() {
        let weight = |slots| ProvingBudget::new(slots).tally_weight();
        assert_eq!(
            [weight(1), weight(2), weight(3), weight(21), weight(32)],
            [1, 1, 2, 20, 20]
        );
    }

    #[test]
    fn a_permit_is_released_by_a_panic() {
        let budget = ProvingBudget::new(1);
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _p = budget.acquire(1);
            panic!("prover panicked");
        }));
        assert!(r.is_err());
        drop(budget.acquire(1));
    }
}
