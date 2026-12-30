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
    bodies_fetched: [AtomicU64; FetchSource::ALL.len()],
    body_fetch_failures: [[AtomicU64; FetchFailure::ALL.len()]; FetchSource::ALL.len()],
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
    /// Bodies read whole and at their address from a mirror or the hub, whatever their check
    /// said; by source in `bodies_fetched`.
    pub bodies_fetched_total: u64,
    /// Body reads that gave no usable bytes; by source and reason in `body_fetch_failures`.
    pub body_fetch_failures_total: u64,
    /// `bodies_fetched_total{source}`, indexed by [`FetchSource`].
    pub bodies_fetched: [u64; FetchSource::ALL.len()],
    /// `body_fetch_failures_total{source,reason}`, indexed by [`FetchSource`], [`FetchFailure`].
    pub body_fetch_failures: [[u64; FetchFailure::ALL.len()]; FetchSource::ALL.len()],
    /// Rows of the verified set (`validated`), all elections, as counted on the last
    /// `BODIES_LOG_EVERY` tick.
    pub verified_set_entries: u64,
    pub verified_set_evictions_total: u64,
}

/// Where a body read went (the `source` label).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FetchSource {
    Mirror,
    Hub,
}

impl FetchSource {
    pub const ALL: [FetchSource; 2] = [FetchSource::Mirror, FetchSource::Hub];

    pub fn label(self) -> &'static str {
        match self {
            FetchSource::Mirror => "mirror",
            FetchSource::Hub => "hub",
        }
    }
}

/// Why a body read gave no usable bytes (the `reason` label).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FetchFailure {
    /// 404 or 410.
    Missing,
    /// 503.
    Busy,
    /// Another length than announced, by `Content-Length` or by the bytes.
    Length,
    /// Bytes that do not hash to the body's address.
    Address,
    /// No byte within the stall limit, or not complete within the total one.
    Stalled,
    /// No answer, or another status.
    Error,
}

impl FetchFailure {
    pub const ALL: [FetchFailure; 6] = [
        FetchFailure::Missing,
        FetchFailure::Busy,
        FetchFailure::Length,
        FetchFailure::Address,
        FetchFailure::Stalled,
        FetchFailure::Error,
    ];

    pub fn label(self) -> &'static str {
        match self {
            FetchFailure::Missing => "missing",
            FetchFailure::Busy => "busy",
            FetchFailure::Length => "length",
            FetchFailure::Address => "address",
            FetchFailure::Stalled => "stalled",
            FetchFailure::Error => "error",
        }
    }
}

impl Snapshot {
    pub fn bodies_fetched(&self, source: FetchSource) -> u64 {
        self.bodies_fetched
            .get(source as usize)
            .copied()
            .unwrap_or(0)
    }

    pub fn body_fetch_failures(&self, source: FetchSource, reason: FetchFailure) -> u64 {
        (self.body_fetch_failures.get(source as usize))
            .and_then(|r| r.get(reason as usize))
            .copied()
            .unwrap_or(0)
    }

    /// The labeled body counters with a non-zero value, as `name{labels}=n`, for the log line.
    pub fn labeled_bodies(&self) -> String {
        let mut out = Vec::new();
        for s in FetchSource::ALL {
            let n = self.bodies_fetched(s);
            if n > 0 {
                out.push(format!("bodies_fetched_total{{source={}}}={n}", s.label()));
            }
            for r in FetchFailure::ALL {
                let n = self.body_fetch_failures(s, r);
                if n > 0 {
                    out.push(format!(
                        "body_fetch_failures_total{{source={},reason={}}}={n}",
                        s.label(),
                        r.label()
                    ));
                }
            }
        }
        out.join(" ")
    }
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

    pub(crate) fn body_fetched(&self, source: FetchSource) {
        if let Some(n) = self.bodies_fetched.get(source as usize) {
            n.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub(crate) fn body_fetch_failed(&self, source: FetchSource, reason: FetchFailure) {
        if let Some(n) =
            (self.body_fetch_failures.get(source as usize)).and_then(|r| r.get(reason as usize))
        {
            n.fetch_add(1, Ordering::Relaxed);
        }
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
        let load = |a: &AtomicU64| a.load(Ordering::Relaxed);
        let bodies_fetched = self.bodies_fetched.each_ref().map(load);
        let body_fetch_failures =
            (self.body_fetch_failures.each_ref()).map(|r| r.each_ref().map(load));
        Snapshot {
            packages_opened: self.packages_opened.load(Ordering::Relaxed),
            open_ns_total: self.open_ns_total.load(Ordering::Relaxed),
            acks_signed: self.acks_signed.load(Ordering::Relaxed),
            ack_sign_ns_total: self.ack_sign_ns_total.load(Ordering::Relaxed),
            tally_ns: self.tally_ns.load(Ordering::Relaxed),
            batches_refused: self.batches_refused.load(Ordering::Relaxed),
            bodies_fetched_total: bodies_fetched.iter().sum(),
            body_fetch_failures_total: body_fetch_failures.iter().flatten().sum(),
            bodies_fetched,
            body_fetch_failures,
            verified_set_entries: self.verified_set_entries.load(Ordering::Relaxed),
            verified_set_evictions_total: self.verified_set_evictions.load(Ordering::Relaxed),
        }
    }
}
