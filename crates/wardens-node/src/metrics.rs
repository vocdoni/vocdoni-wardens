//! Node counters (read by the simulator through `WardenHandle::metrics`).
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

#[derive(Debug, Default)]
pub struct Metrics {
    packages_opened: AtomicU64,
    open_ns_total: AtomicU64,
    acks_signed: AtomicU64,
    ack_sign_ns_total: AtomicU64,
    tally_ns: AtomicU64,
    batches_refused: AtomicU64,
    bodies_fetched: AtomicU64,
    body_fetch_failures: AtomicU64,
    verified_set_entries: AtomicU64,
    verified_set_evictions: AtomicU64,
}

/// A plain copy of the counters.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Snapshot {
    pub packages_opened: u64,
    pub open_ns_total: u64,
    pub acks_signed: u64,
    pub ack_sign_ns_total: u64,
    pub tally_ns: u64,
    /// Offered or caught-up batches refused for a bad ballot proof or a repeated package.
    pub batches_refused: u64,
    /// Bodies read whole from a mirror or the hub, whatever their check said.
    pub bodies_fetched_total: u64,
    /// Body reads that gave no usable bytes (missing, busy, wrong length or address, error).
    pub body_fetch_failures_total: u64,
    /// Rows of the verified set (`validated`), all elections.
    pub verified_set_entries: u64,
    pub verified_set_evictions_total: u64,
}

fn ns(d: Duration) -> u64 {
    u64::try_from(d.as_nanos()).unwrap_or(u64::MAX)
}

impl Metrics {
    pub(crate) fn opened(&self, took: Duration) {
        self.packages_opened.fetch_add(1, Ordering::Relaxed);
        self.open_ns_total.fetch_add(ns(took), Ordering::Relaxed);
    }

    pub(crate) fn ack_signed(&self, took: Duration) {
        self.acks_signed.fetch_add(1, Ordering::Relaxed);
        self.ack_sign_ns_total
            .fetch_add(ns(took), Ordering::Relaxed);
    }

    pub(crate) fn tallied(&self, took: Duration) {
        self.tally_ns.fetch_add(ns(took), Ordering::Relaxed);
    }

    pub(crate) fn batch_refused(&self) {
        self.batches_refused.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn body_fetched(&self) {
        self.bodies_fetched.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn body_fetch_failed(&self) {
        self.body_fetch_failures.fetch_add(1, Ordering::Relaxed);
    }

    /// The verified set's size as last counted (a gauge).
    #[allow(dead_code)]
    pub(crate) fn set_verified_entries(&self, n: u64) {
        self.verified_set_entries.store(n, Ordering::Relaxed);
    }

    #[allow(dead_code)]
    pub(crate) fn verified_evicted(&self, n: u64) {
        self.verified_set_evictions.fetch_add(n, Ordering::Relaxed);
    }

    pub fn snapshot(&self) -> Snapshot {
        Snapshot {
            packages_opened: self.packages_opened.load(Ordering::Relaxed),
            open_ns_total: self.open_ns_total.load(Ordering::Relaxed),
            acks_signed: self.acks_signed.load(Ordering::Relaxed),
            ack_sign_ns_total: self.ack_sign_ns_total.load(Ordering::Relaxed),
            tally_ns: self.tally_ns.load(Ordering::Relaxed),
            batches_refused: self.batches_refused.load(Ordering::Relaxed),
            bodies_fetched_total: self.bodies_fetched.load(Ordering::Relaxed),
            body_fetch_failures_total: self.body_fetch_failures.load(Ordering::Relaxed),
            verified_set_entries: self.verified_set_entries.load(Ordering::Relaxed),
            verified_set_evictions_total: self.verified_set_evictions.load(Ordering::Relaxed),
        }
    }
}
