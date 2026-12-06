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

    pub fn snapshot(&self) -> Snapshot {
        Snapshot {
            packages_opened: self.packages_opened.load(Ordering::Relaxed),
            open_ns_total: self.open_ns_total.load(Ordering::Relaxed),
            acks_signed: self.acks_signed.load(Ordering::Relaxed),
            ack_sign_ns_total: self.ack_sign_ns_total.load(Ordering::Relaxed),
            tally_ns: self.tally_ns.load(Ordering::Relaxed),
            batches_refused: self.batches_refused.load(Ordering::Relaxed),
        }
    }
}
