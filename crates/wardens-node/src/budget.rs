//! The warden's one proving budget, shared by the complaint proofs of every election (SPEC.md
//! "Limits", Sizing). Callers wait in arrival order, so no election starves another.
use std::sync::{Condvar, Mutex};

use crate::locked;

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

/// One slot, held until dropped, even by a panic.
pub struct Permit<'a> {
    budget: &'a ProvingBudget,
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

    /// Blocks until a slot is free and every earlier caller has its slot.
    pub fn acquire(&self) -> Permit<'_> {
        self.wait_turn(self.take_ticket())
    }

    fn take_ticket(&self) -> u64 {
        let mut s = locked(&self.state);
        let ticket = s.next;
        s.next = s.next.wrapping_add(1);
        ticket
    }

    fn wait_turn(&self, ticket: u64) -> Permit<'_> {
        let mut s = locked(&self.state);
        while s.serving != ticket || s.free == 0 {
            s = self.turn.wait(s).unwrap_or_else(|e| e.into_inner());
        }
        s.free -= 1;
        s.serving = s.serving.wrapping_add(1);
        drop(s);
        self.turn.notify_all();
        Permit { budget: self }
    }
}

impl Drop for Permit<'_> {
    fn drop(&mut self) {
        locked(&self.budget.state).free += 1;
        self.budget.turn.notify_all();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::time::Duration;

    /// Several elections prove at once: the slots in use never pass the budget, and a proof
    /// queued behind a steady stream of others is overtaken only by those queued before it.
    #[test]
    fn jobs_of_several_elections_share_one_budget() {
        let budget = Arc::new(ProvingBudget::new(3));
        let in_use = Arc::new(AtomicUsize::new(0));
        let peak = Arc::new(AtomicUsize::new(0));
        let done = Arc::new(AtomicUsize::new(0));
        let served = Arc::new(AtomicBool::new(false));
        let job = || {
            let (budget, in_use, peak, done) =
                (budget.clone(), in_use.clone(), peak.clone(), done.clone());
            move || {
                let _p = budget.acquire();
                let now = in_use.fetch_add(1, Ordering::SeqCst) + 1;
                peak.fetch_max(now, Ordering::SeqCst);
                std::thread::sleep(Duration::from_millis(5));
                in_use.fetch_sub(1, Ordering::SeqCst);
                done.fetch_add(1, Ordering::SeqCst)
            }
        };
        // Four elections, each with as many workers as the budget has slots, proving until the
        // ticketed job ran (or a cap a starving budget would reach).
        let mut workers = Vec::new();
        for _election in 0..4 {
            for _worker in 0..3 {
                let (j, served) = (job(), served.clone());
                workers.push(std::thread::spawn(move || {
                    for _ in 0..1000 {
                        if served.load(Ordering::SeqCst) {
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
        let permit = budget.wait_turn(ticket);
        let during = done.load(Ordering::SeqCst);
        drop(permit);
        served.store(true, Ordering::SeqCst);
        for t in workers {
            t.join().unwrap();
        }
        assert!(
            during - before <= 4 * 3,
            "only the jobs queued before it overtake it: {}",
            during - before
        );
        assert!(peak.load(Ordering::SeqCst) <= 3);
        assert_eq!(locked(&budget.state).free, 3);
    }

    #[test]
    fn a_permit_is_released_by_a_panic() {
        let budget = ProvingBudget::new(1);
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _p = budget.acquire();
            panic!("prover panicked");
        }));
        assert!(r.is_err());
        drop(budget.acquire());
    }
}
