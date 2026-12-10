//! Constraint-group kill switches of the complaint tables, as `wardens_circuit::groups`: only unit tests
//! turn a group off, to show a negative test fails for that group's reason. Thread-local, so the
//! tests that use them must run without the `parallel` feature.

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

/// Whether any group is off on this thread (the setup cache is bypassed then).
#[cfg(test)]
pub fn any_disabled() -> bool {
    DISABLED.with(|d| !d.borrow().is_empty())
}

/// Runs `f` with the groups `ids` off on this thread; restores the previous set on unwind too.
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
