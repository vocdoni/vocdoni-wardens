//! A bounded pool of scoped threads for proof checks (ballot proofs, complaints).
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, PoisonError};

/// The machine's parallelism, at most `max` and at least 1.
pub fn threads(max: usize) -> usize {
    std::thread::available_parallelism()
        .map_or(1, |n| n.get())
        .min(max)
        .max(1)
}

/// Runs `check` on every item on up to `threads` threads and returns the error of the lowest
/// failing position, which does not depend on scheduling: positions are handed out in order,
/// and a thread stops only past a known failure, so every lower position is still checked.
pub fn first_failure<T: Sync, E: Send>(
    items: &[T],
    threads: usize,
    check: impl Fn(&T) -> Result<(), E> + Sync,
) -> Result<(), (usize, E)> {
    let next = AtomicUsize::new(0);
    let first_bad = AtomicUsize::new(usize::MAX);
    let failure: Mutex<Option<(usize, E)>> = Mutex::new(None);
    let work = || {
        loop {
            let i = next.fetch_add(1, Ordering::Relaxed);
            let Some(item) = items.get(i) else { return };
            if i > first_bad.load(Ordering::Relaxed) {
                return;
            }
            if let Err(e) = check(item) {
                first_bad.fetch_min(i, Ordering::Relaxed);
                let mut f = failure.lock().unwrap_or_else(PoisonError::into_inner);
                if f.as_ref().is_none_or(|(j, _)| i < *j) {
                    *f = Some((i, e));
                }
            }
        }
    };
    std::thread::scope(|s| {
        // A thread that cannot be spawned is skipped: the caller's thread works too.
        for _ in 1..threads.min(items.len()) {
            let _ = std::thread::Builder::new().spawn_scoped(s, work);
        }
        work();
    });
    match failure.into_inner().unwrap_or_else(PoisonError::into_inner) {
        Some(f) => Err(f),
        None => Ok(()),
    }
}
