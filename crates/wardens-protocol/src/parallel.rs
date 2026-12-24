//! A bounded pool of scoped threads for proof checks (ballot proofs, complaints).
#[cfg(not(target_arch = "wasm32"))]
use std::sync::atomic::{AtomicUsize, Ordering};
#[cfg(not(target_arch = "wasm32"))]
use std::sync::{Mutex, PoisonError};

/// The machine's parallelism, at most `max` and at least 1.
pub fn threads(max: usize) -> usize {
    std::thread::available_parallelism()
        .map_or(1, |n| n.get())
        .min(max)
        .max(1)
}

/// [`first_failure`] on wasm32, which spawns no thread: in order, on the caller's thread, which
/// is where every failed spawn would leave the work anyway.
#[cfg(target_arch = "wasm32")]
pub fn first_failure<T: Sync, E: Send>(
    items: &[T],
    _threads: usize,
    check: impl Fn(&T) -> Result<(), E> + Sync,
) -> Result<(), (usize, E)> {
    for (i, item) in items.iter().enumerate() {
        check(item).map_err(|e| (i, e))?;
    }
    Ok(())
}

/// Runs `check` on every item on up to `threads` threads and returns the error of the lowest
/// failing position, which does not depend on scheduling: positions are handed out in order,
/// and a thread stops only past a known failure, so every lower position is still checked.
#[cfg(not(target_arch = "wasm32"))]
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

/// [`map`] on wasm32, on the caller's thread alone; the threaded body would only carry dead
/// spawn code into each instantiation.
#[cfg(target_arch = "wasm32")]
pub fn map<T: Sync, R: Send>(items: &[T], _threads: usize, f: impl Fn(&T) -> R + Sync) -> Vec<R> {
    items.iter().map(f).collect()
}

/// `f` of every item, in order, on up to `threads` threads (the caller's included).
#[cfg(not(target_arch = "wasm32"))]
pub fn map<T: Sync, R: Send>(items: &[T], threads: usize, f: impl Fn(&T) -> R + Sync) -> Vec<R> {
    let n = threads.clamp(1, items.len().max(1));
    let size = items.len().div_ceil(n).max(1);
    let f = &f;
    std::thread::scope(|s| {
        let mut parts = items.chunks(size);
        let first = parts.next();
        let rest: Vec<_> = parts
            .map(|part| {
                std::thread::Builder::new()
                    .spawn_scoped(s, move || part.iter().map(f).collect::<Vec<R>>())
                    .map_err(|_| part)
            })
            .collect();
        let mut out: Vec<R> = first.map(|p| p.iter().map(f).collect()).unwrap_or_default();
        for r in rest {
            match r {
                Ok(h) => match h.join() {
                    Ok(v) => out.extend(v),
                    Err(p) => std::panic::resume_unwind(p),
                },
                // A thread that cannot be spawned: the caller's thread does that part.
                Err(part) => out.extend(part.iter().map(f)),
            }
        }
        out
    })
}
