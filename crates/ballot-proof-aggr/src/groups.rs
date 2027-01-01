//! Test-only kill switches, one per check group, in the other STARK crates' shape (`on(ID)`
//! gates, `with_disabled` turns a group off for the duration of `body`). A negative test
//! refuses a bad input with the group on; its kill test turns the group off and shows the
//! same input would pass, so the negative test fails for the right reason.
//!
//! Groups:
//!
//! - `REC-DIGEST`: the transcript absorbs the preprocessed-traces digest. When off, both
//!   prover and verifier absorb `[0u8; 32]`, so a tampered trace no longer diverges the
//!   transcript and the proof verifies.
//! - `REC-LIVE`: the liveness shape checks on the preprocessed `live_b` column
//!   (`live_b · (1 − live_b) = 0` and `live_b − live_{b+1} ∈ {0, 1}` on transitions), plus
//!   `live_m = live_b` on the main column the AIR owns.

/// Whether check `id` is active.
#[inline]
pub fn on(_id: &'static str) -> bool {
    #[cfg(test)]
    {
        DISABLED.with(|s| !s.borrow().contains(&_id))
    }
    #[cfg(not(test))]
    {
        true
    }
}

#[cfg(test)]
thread_local! {
    static DISABLED: core::cell::RefCell<Vec<&'static str>> =
        const { core::cell::RefCell::new(Vec::new()) };
}

/// Runs `body` with `ids` treated as `off` on this thread, restoring on drop.
#[cfg(test)]
pub fn with_disabled<R>(ids: &[&'static str], body: impl FnOnce() -> R) -> R {
    struct Guard(usize);
    impl Drop for Guard {
        fn drop(&mut self) {
            DISABLED.with(|s| s.borrow_mut().truncate(self.0));
        }
    }
    let prev = DISABLED.with(|s| {
        let len = s.borrow().len();
        s.borrow_mut().extend_from_slice(ids);
        len
    });
    let _g = Guard(prev);
    body()
}
