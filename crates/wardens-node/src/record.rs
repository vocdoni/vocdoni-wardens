//! The verified set's writer (SPEC.md "Custody", "Bounds"): checked bodies are recorded in groups
//! of [`RECORD_GROUP_BODIES`] or [`RECORD_GROUP_WAIT`] per `synchronous=FULL` transaction; after
//! each commit the election's waiters are woken, then its announced items are reported to the hub
//! in `EnvelopesChecked`, at most [`MAX_PUSHES_PER_SEC`] per second per election.
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};

use rusqlite::TransactionBehavior;
use wardens_protocol::package::CLOCK_SKEW;
use wardens_protocol::wire::{
    ANNOUNCE_WINDOW, AdmissionError, ErrorCode, MAX_CHECKED_ITEMS, MAX_PUSHES_PER_SEC, WardenToHub,
    hex32,
};
use wardens_protocol::{Digest, ElectionId};

use crate::bodies::{BodySink, Failed, Item, Verified};
use crate::store::{self, Recorded, VerifiedIn};
use crate::{Core, locked};

/// Bodies per record transaction: the most that 300 bodies/s fill within the wait (plan M2).
pub(crate) const RECORD_GROUP_BODIES: usize = 16;
/// Longest a verified body waits for its group's commit.
pub(crate) const RECORD_GROUP_WAIT: Duration = Duration::from_millis(25);
/// Least time between two `EnvelopesChecked` of one election.
const REPORT_GAP: Duration = Duration::from_millis(1000 / MAX_PUSHES_PER_SEC as u64);

/// Sends a warden-initiated frame on the live session (`HubApi::notify`).
pub(crate) type Notify = Arc<dyn Fn(WardenToHub) + Send + Sync>;

/// One body's last failure: its code, the admission reason of a rejection, and when it was seen.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Failure {
    pub(crate) code: ErrorCode,
    pub(crate) why: Option<AdmissionError>,
    pub(crate) at: Instant,
}

/// Failures by body address; the oldest go past `ANNOUNCE_WINDOW`.
#[derive(Default)]
struct Recent {
    map: HashMap<Digest, Failure>,
    order: VecDeque<Digest>,
}

impl Recent {
    fn insert(&mut self, h: Digest, code: ErrorCode, why: Option<AdmissionError>) {
        let f = Failure {
            code,
            why,
            at: Instant::now(),
        };
        if self.map.insert(h, f).is_none() {
            self.order.push_back(h);
        }
        while self.order.len() as u64 > ANNOUNCE_WINDOW {
            if let Some(old) = self.order.pop_front() {
                self.map.remove(&old);
            }
        }
    }
}

/// What custody reads of an election's verified set besides the store, kept with its offer
/// state (`custody::CheckedOffer`): a signal after each record or failure, and recent failures.
#[derive(Default)]
pub(crate) struct SetState {
    changed: Arc<tokio::sync::Notify>,
    /// `rejected_bodies`: `Rejected` and `Ahead` (as `InvalidState`) bodies.
    rejected: Recent,
    /// Bodies not fetched, or kept out by the bound.
    unavailable: Recent,
}

/// `f` on the election's set state, created only for an election the gate holds live, so an
/// ended one (`Core::forget_election`) gets none back.
fn with_set<T>(core: &Core, eid: ElectionId, f: impl FnOnce(&mut SetState) -> T) -> Option<T> {
    let mut offers = locked(&core.checked_offers);
    if !offers.contains_key(&eid) && !core.gate.is_live(&eid) {
        return None;
    }
    Some(f(&mut offers.entry(eid).or_default().set))
}

/// The signal woken after each record commit and each failure of `eid`.
pub(crate) fn changes(core: &Core, eid: ElectionId) -> Arc<tokio::sync::Notify> {
    with_set(core, eid, |s| s.changed.clone()).unwrap_or_default()
}

/// The last failure of `body_hash` in `eid`, a rejection first.
pub(crate) fn failure(core: &Core, eid: ElectionId, h: &Digest) -> Option<Failure> {
    with_set(core, eid, |s| {
        (s.rejected.map.get(h))
            .or_else(|| s.unavailable.map.get(h))
            .copied()
    })
    .flatten()
}

fn note_failures(core: &Core, eid: ElectionId, f: &[(Digest, Failed)]) {
    let Some(changed) = with_set(core, eid, |s| {
        for (h, why) in f {
            match why {
                Failed::Unavailable => s.unavailable.insert(*h, why.code(), None),
                Failed::Rejected(code, why) => s.rejected.insert(*h, *code, Some(*why)),
                Failed::Ahead => s.rejected.insert(*h, why.code(), None),
            }
        }
        s.changed.clone()
    }) else {
        return;
    };
    changed.notify_waiters();
}

/// Digests waiting for their `EnvelopesChecked`, per election.
#[derive(Default)]
struct Report {
    verified: VecDeque<Digest>,
    failed: VecDeque<(Digest, ErrorCode)>,
    /// `(digest, seq)` reported already on this session, oldest dropped past the window.
    sent: HashSet<(Digest, u64)>,
    sent_order: VecDeque<(Digest, u64)>,
    last: Option<Instant>,
}

struct RecordSink {
    core: Weak<Core>,
    notify: Notify,
    queue: Mutex<VecDeque<(ElectionId, Verified)>>,
    wake: tokio::sync::Notify,
    windows: Mutex<HashMap<ElectionId, u64>>,
    reports: Mutex<HashMap<ElectionId, Report>>,
    report_wake: tokio::sync::Notify,
}

impl RecordSink {
    /// Whether `eid` may get new per-election state: held live (`announce::Gate`).
    fn live(&self, eid: &ElectionId) -> bool {
        self.core.upgrade().is_some_and(|c| c.gate.is_live(eid))
    }

    /// Queues the announced ones of `items` (`None`: verified), each once per row and session.
    fn report(&self, eid: ElectionId, items: impl IntoIterator<Item = (Item, Option<ErrorCode>)>) {
        let mut any = false;
        {
            let mut reports = locked(&self.reports);
            if !reports.contains_key(&eid) && !self.live(&eid) {
                return;
            }
            let r = reports.entry(eid).or_default();
            for (item, code) in items {
                let Some(seq) = item.seq else { continue };
                if !r.sent.insert((item.pkg_digest, seq)) {
                    continue;
                }
                r.sent_order.push_back((item.pkg_digest, seq));
                while r.sent_order.len() as u64 > 2 * ANNOUNCE_WINDOW {
                    if let Some(old) = r.sent_order.pop_front() {
                        r.sent.remove(&old);
                    }
                }
                match code {
                    None => r.verified.push_back(item.pkg_digest),
                    Some(c) => r.failed.push_back((item.pkg_digest, c)),
                }
                any = true;
            }
        }
        if any {
            self.report_wake.notify_one();
        }
    }

    /// Records one group in one transaction, then wakes the waiters and reports.
    async fn write(&self, group: Vec<(ElectionId, Verified)>) {
        let Some(core) = self.core.upgrade() else {
            return;
        };
        let mut by_election: Vec<(ElectionId, Vec<Verified>)> = Vec::new();
        let mut ahead: Vec<(ElectionId, Item)> = Vec::new();
        for (eid, v) in group {
            if v.cast_at > v.verified_at.saturating_add(CLOCK_SKEW) {
                ahead.push((eid, v.item));
                continue;
            }
            match by_election.iter_mut().find(|(e, _)| *e == eid) {
                Some((_, vs)) => vs.push(v),
                None => by_election.push((eid, vec![v])),
            }
        }
        for (eid, item) in ahead {
            self.failed(eid, vec![(item, Failed::Ahead)]);
        }
        if by_election.is_empty() {
            return;
        }
        let input: Vec<(ElectionId, Option<u64>, Vec<VerifiedIn>)> = {
            let windows = locked(&self.windows);
            (by_election.iter())
                .map(|(eid, vs)| {
                    let rows = (vs.iter())
                        .map(|v| VerifiedIn {
                            pkg_digest: v.item.pkg_digest,
                            body_hash: v.item.body_hash,
                            voter_id: v.voter_id,
                            cast_at: v.cast_at,
                            verified_at: v.verified_at,
                            ann_seq: v.item.seq,
                            package: v.package.clone(),
                        })
                        .collect();
                    (*eid, windows.get(eid).copied(), rows)
                })
                .collect()
        };
        let written = core
            .db(move |c| {
                let tx = c.transaction_with_behavior(TransactionBehavior::Immediate)?;
                let mut outs = Vec::with_capacity(input.len());
                for (eid, first_seq, rows) in &input {
                    outs.push(store::record_verified(&tx, eid, rows, *first_seq)?);
                }
                tx.commit()?;
                Ok((outs, store::verified_entries(c)?))
            })
            .await;
        let outs = match written {
            Ok((outs, entries)) => {
                core.metrics.set_verified_entries(entries);
                outs
            }
            Err(e) => {
                tracing::warn!(error = %e, bodies = by_election.iter().map(|(_, v)| v.len()).sum::<usize>(),
                    "verified bodies not recorded");
                for (eid, vs) in by_election {
                    let f = vs
                        .into_iter()
                        .map(|v| (v.item, Failed::Unavailable))
                        .collect();
                    self.failed(eid, f);
                }
                return;
            }
        };
        for ((eid, vs), out) in by_election.into_iter().zip(outs) {
            core.metrics.verified_evicted(out.evicted);
            changes(&core, eid).notify_waiters();
            let mut kept_out = Vec::new();
            let mut verified = Vec::new();
            for (v, o) in vs.into_iter().zip(out.outcomes) {
                match o {
                    Recorded::Held => verified.push((v.item, None)),
                    // A logged package offered again is a replay, from every source.
                    Recorded::Committed => kept_out.push((
                        v.item,
                        Failed::Rejected(
                            ErrorCode::BatchRejected,
                            AdmissionError::DuplicatePackage,
                        ),
                    )),
                    Recorded::OverBound | Recorded::Gone => {
                        kept_out.push((v.item, Failed::Unavailable))
                    }
                }
            }
            if !kept_out.is_empty() {
                tracing::debug!(election = %hex32(&eid), bodies = kept_out.len(), "verified bodies kept out of the set");
                self.failed(eid, kept_out);
            }
            self.report(eid, verified);
        }
    }
}

impl BodySink for RecordSink {
    fn verified(&self, eid: ElectionId, v: Vec<Verified>) {
        locked(&self.queue).extend(v.into_iter().map(|x| (eid, x)));
        self.wake.notify_one();
    }

    fn failed(&self, eid: ElectionId, f: Vec<(Item, Failed)>) {
        if let Some(core) = self.core.upgrade() {
            let seen: Vec<(Digest, Failed)> = f.iter().map(|(i, w)| (i.body_hash, *w)).collect();
            note_failures(&core, eid, &seen);
        }
        self.report(eid, f.into_iter().map(|(i, w)| (i, Some(w.code()))));
    }

    fn held(&self, eid: ElectionId, items: Vec<Item>) {
        self.report(eid, items.into_iter().map(|i| (i, None)));
    }

    fn window(&self, eid: ElectionId, first_seq: u64) {
        locked(&self.windows).insert(eid, first_seq);
    }

    fn session(&self) {
        for r in locked(&self.reports).values_mut() {
            r.sent.clear();
            r.sent_order.clear();
        }
    }

    fn forget(&self, eid: &ElectionId) {
        locked(&self.queue).retain(|(e, _)| e != eid);
        locked(&self.windows).remove(eid);
        locked(&self.reports).remove(eid);
    }

    #[cfg(feature = "test-hooks")]
    fn elections(&self) -> usize {
        let mut all: HashSet<ElectionId> = locked(&self.windows).keys().copied().collect();
        all.extend(locked(&self.reports).keys().copied());
        all.len()
    }
}

/// Collects groups and records them while the node lives.
async fn write_loop(sink: Weak<RecordSink>) {
    loop {
        let Some(s) = sink.upgrade() else {
            return;
        };
        if s.core.upgrade().is_none_or(|c| c.is_dead()) {
            return;
        }
        if locked(&s.queue).is_empty() {
            let woken = s.wake.notified();
            tokio::select! {
                _ = woken => {}
                _ = tokio::time::sleep(Duration::from_secs(5)) => {}
            }
            continue;
        }
        let close = tokio::time::Instant::now() + RECORD_GROUP_WAIT;
        while locked(&s.queue).len() < RECORD_GROUP_BODIES {
            if tokio::time::timeout_at(close, s.wake.notified())
                .await
                .is_err()
            {
                break;
            }
        }
        let group: Vec<_> = {
            let mut q = locked(&s.queue);
            let n = q.len().min(RECORD_GROUP_BODIES);
            q.drain(..n).collect()
        };
        s.write(group).await;
    }
}

/// Sends what [`RecordSink::report`] queued, one `EnvelopesChecked` of at most
/// [`MAX_CHECKED_ITEMS`] digests per election every [`REPORT_GAP`].
async fn report_loop(sink: Weak<RecordSink>) {
    loop {
        let Some(s) = sink.upgrade() else {
            return;
        };
        if s.core.upgrade().is_none_or(|c| c.is_dead()) {
            return;
        }
        let now = Instant::now();
        let mut out = Vec::new();
        let mut next: Option<Instant> = None;
        {
            let mut reports = locked(&s.reports);
            for (eid, r) in reports.iter_mut() {
                if r.verified.is_empty() && r.failed.is_empty() {
                    continue;
                }
                let due = r.last.map_or(now, |t| t + REPORT_GAP);
                if due > now {
                    next = Some(next.map_or(due, |n| n.min(due)));
                    continue;
                }
                let n = r.verified.len().min(MAX_CHECKED_ITEMS);
                let verified: Vec<Digest> = r.verified.drain(..n).collect();
                let m = r.failed.len().min(MAX_CHECKED_ITEMS - n);
                let failed = r.failed.drain(..m).collect();
                r.last = Some(now);
                if !r.verified.is_empty() || !r.failed.is_empty() {
                    let due = now + REPORT_GAP;
                    next = Some(next.map_or(due, |n| n.min(due)));
                }
                out.push(WardenToHub::EnvelopesChecked {
                    election_id: *eid,
                    verified,
                    failed,
                });
            }
        }
        for m in out {
            (s.notify)(m);
        }
        let woken = s.report_wake.notified();
        let wait = next.map_or(Duration::from_secs(5), |n| n.saturating_duration_since(now));
        tokio::select! {
            _ = woken => {}
            _ = tokio::time::sleep(wait) => {}
        }
    }
}

/// The sink `lib.rs` installs; `notify` sends on the session.
pub(crate) fn start(core: &Arc<Core>, notify: Notify) -> Arc<dyn BodySink> {
    let sink = Arc::new(RecordSink {
        core: Arc::downgrade(core),
        notify,
        queue: Mutex::default(),
        wake: tokio::sync::Notify::new(),
        windows: Mutex::default(),
        reports: Mutex::default(),
        report_wake: tokio::sync::Notify::new(),
    });
    if let Ok(rt) = tokio::runtime::Handle::try_current() {
        rt.spawn(write_loop(Arc::downgrade(&sink)));
        rt.spawn(report_loop(Arc::downgrade(&sink)));
    }
    sink
}
