//! Constraint-group IDs and kill switch (F14). Every group's constraints are wrapped in
//! `if groups::on("ID")`; only unit tests can turn a group off, to show its negative tests fail
//! for the group's reason. Setup, prove and verify of one test run on the test's thread.

/// Whether group `id` is enforced. Always `true` outside unit tests.
#[cfg(not(test))]
#[inline(always)]
pub fn on(_id: &'static str) -> bool {
    true
}

#[cfg(test)]
thread_local! {
    static DISABLED: core::cell::RefCell<Vec<&'static str>> =
        const { core::cell::RefCell::new(Vec::new()) };
}

#[cfg(test)]
pub fn on(id: &'static str) -> bool {
    DISABLED.with(|d| !d.borrow().contains(&id))
}

/// Runs `f` with the groups `ids` turned off on this thread; restores the previous set even if
/// `f` panics.
#[cfg(test)]
pub fn with_disabled<R>(ids: &[&'static str], f: impl FnOnce() -> R) -> R {
    struct Restore(Vec<&'static str>);
    impl Drop for Restore {
        fn drop(&mut self) {
            let prev = core::mem::take(&mut self.0);
            DISABLED.with(|d| *d.borrow_mut() = prev);
        }
    }
    let _restore = Restore(DISABLED.with(|d| {
        let prev = d.borrow().clone();
        d.borrow_mut().extend_from_slice(ids);
        prev
    }));
    f()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn with_disabled_nests_and_restores() {
        assert!(on("A") && on("B"));
        with_disabled(&["A"], || {
            assert!(!on("A") && on("B"));
            with_disabled(&["B"], || assert!(!on("A") && !on("B")));
            assert!(!on("A") && on("B"));
        });
        let _ = std::panic::catch_unwind(|| with_disabled(&["A"], || panic!("inside")));
        assert!(on("A") && on("B"));
    }
}
