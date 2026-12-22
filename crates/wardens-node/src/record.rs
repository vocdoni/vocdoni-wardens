//! The verified set's writer (SPEC.md "Custody", "Bounds"): checked bodies are recorded one
//! fetch flush per `synchronous=FULL` transaction, whole flushes of at most [`RECORD_MAX_BODIES`]
//! bodies and [`RECORD_MAX_BYTES`] of packages, a queue still filling waiting at most
//! [`RECORD_GROUP_WAIT`] for [`RECORD_GROUP_BODIES`]. After each commit the election's waiters are
//! woken; once a flush's last part committed, its announced items are reported to the hub
//! together in `EnvelopesChecked`, at most [`MAX_PUSHES_PER_SEC`] per second per election.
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

/// Bodies a filling queue waits for: the most that 300 bodies/s fill within the wait (plan M2).
pub(crate) const RECORD_GROUP_BODIES: usize = 16;
/// Longest a verified body waits for its group's commit.
pub(crate) const RECORD_GROUP_WAIT: Duration = Duration::from_millis(25);
/// Most bodies, and package bytes, of one record transaction: bounds its memory and DB hold.
pub(crate) const RECORD_MAX_BODIES: usize = 256;
pub(crate) const RECORD_MAX_BYTES: usize = 16 << 20;
/// Least time between two `EnvelopesChecked` of one election.
const REPORT_GAP: Duration = Duration::from_millis(1000 / MAX_PUSHES_PER_SEC as u64);

/// Sends a warden-initiated frame on the live session (`HubApi::notify`).
pub(crate) type Notify = Arc<dyn Fn(WardenToHub) + Send + Sync>;

/// Items to report per election, `None` for verified.
type Reports = Vec<(ElectionId, Vec<(Item, Option<ErrorCode>)>)>;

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
    /// One entry per fetch flush.
    queue: Mutex<VecDeque<(ElectionId, Vec<Verified>)>>,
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

    /// Notes failures for custody and returns their report.
    fn fail(
        &self,
        core: &Core,
        eid: ElectionId,
        f: Vec<(Item, Failed)>,
    ) -> (ElectionId, Vec<(Item, Option<ErrorCode>)>) {
        let seen: Vec<(Digest, Failed)> = f.iter().map(|(i, w)| (i.body_hash, *w)).collect();
        note_failures(core, eid, &seen);
        (
            eid,
            f.into_iter().map(|(i, w)| (i, Some(w.code()))).collect(),
        )
    }

    /// Records one group in one transaction and wakes the waiters; returns what to report,
    /// which the caller queues only after the commit.
    async fn write(&self, group: Vec<(ElectionId, Verified)>) -> Reports {
        let Some(core) = self.core.upgrade() else {
            return Vec::new();
        };
        let mut out = Reports::new();
        let mut by_election: Vec<(ElectionId, Vec<Item>, Vec<VerifiedIn>)> = Vec::new();
        let mut ahead: Vec<(ElectionId, Item)> = Vec::new();
        for (eid, v) in group {
            if v.cast_at > v.verified_at.saturating_add(CLOCK_SKEW) {
                ahead.push((eid, v.item));
                continue;
            }
            let row = VerifiedIn {
                pkg_digest: v.item.pkg_digest,
                body_hash: v.item.body_hash,
                voter_id: v.voter_id,
                cast_at: v.cast_at,
                verified_at: v.verified_at,
                ann_seq: v.item.seq,
                package: v.package,
            };
            match by_election.iter_mut().find(|(e, ..)| *e == eid) {
                Some((_, items, rows)) => {
                    items.push(v.item);
                    rows.push(row);
                }
                None => by_election.push((eid, vec![v.item], vec![row])),
            }
        }
        for (eid, item) in ahead {
            out.push(self.fail(&core, eid, vec![(item, Failed::Ahead)]));
        }
        if by_election.is_empty() {
            return out;
        }
        // The packages move into the transaction, so a group is held in memory once.
        let (items, input): (Vec<_>, Vec<_>) = {
            let windows = locked(&self.windows);
            (by_election.into_iter())
                .map(|(eid, items, rows)| ((eid, items), (eid, windows.get(&eid).copied(), rows)))
                .unzip()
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
                tracing::warn!(error = %e, bodies = items.iter().map(|(_, v)| v.len()).sum::<usize>(),
                    "verified bodies not recorded");
                for (eid, vs) in items {
                    let f = vs.into_iter().map(|i| (i, Failed::Unavailable)).collect();
                    out.push(self.fail(&core, eid, f));
                }
                return out;
            }
        };
        #[cfg(feature = "test-hooks")]
        if core.crash_at(crate::hooks::NodeCrashPoint::AfterBodiesRecorded) {
            return Vec::new();
        }
        for ((eid, vs), o) in items.into_iter().zip(outs) {
            core.metrics.verified_evicted(o.evicted);
            changes(&core, eid).notify_waiters();
            let mut kept_out = Vec::new();
            let mut verified = Vec::new();
            for (item, o) in vs.into_iter().zip(o.outcomes) {
                match o {
                    Recorded::Held => verified.push((item, None)),
                    // A logged package offered again is a replay, from every source.
                    Recorded::Committed => kept_out.push((
                        item,
                        Failed::Rejected(
                            ErrorCode::BatchRejected,
                            AdmissionError::DuplicatePackage,
                        ),
                    )),
                    Recorded::OverBound | Recorded::Gone => {
                        kept_out.push((item, Failed::Unavailable))
                    }
                }
            }
            if !kept_out.is_empty() {
                tracing::debug!(election = %hex32(&eid), bodies = kept_out.len(), "verified bodies kept out of the set");
                out.push(self.fail(&core, eid, kept_out));
            }
            out.push((eid, verified));
        }
        out
    }
}

impl BodySink for RecordSink {
    fn verified(&self, eid: ElectionId, v: Vec<Verified>) {
        if v.is_empty() {
            return;
        }
        locked(&self.queue).push_back((eid, v));
        self.wake.notify_one();
    }

    fn failed(&self, eid: ElectionId, f: Vec<(Item, Failed)>) {
        let Some(core) = self.core.upgrade() else {
            return self.report(eid, f.into_iter().map(|(i, w)| (i, Some(w.code()))));
        };
        let (eid, items) = self.fail(&core, eid, f);
        self.report(eid, items);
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

fn queued_bodies(q: &VecDeque<(ElectionId, Vec<Verified>)>) -> usize {
    q.iter().map(|(_, v)| v.len()).sum()
}

/// Takes whole flushes within [`RECORD_MAX_BODIES`] and [`RECORD_MAX_BYTES`]. A first flush over
/// them is split, its rest left at the front: then the second value is `true`.
fn take_group(
    q: &mut VecDeque<(ElectionId, Vec<Verified>)>,
) -> (Vec<(ElectionId, Verified)>, bool) {
    let (mut group, mut bytes) = (Vec::new(), 0usize);
    while let Some((eid, front)) = q.front_mut() {
        let len: usize = front.iter().map(|v| v.package.len()).sum();
        if group.len() + front.len() <= RECORD_MAX_BODIES && bytes + len <= RECORD_MAX_BYTES {
            bytes += len;
            if let Some((eid, vs)) = q.pop_front() {
                group.extend(vs.into_iter().map(|v| (eid, v)));
            }
            continue;
        }
        if !group.is_empty() {
            return (group, false);
        }
        let (mut take, mut b) = (0, 0usize);
        for v in front.iter().take(RECORD_MAX_BODIES) {
            if take > 0 && b + v.package.len() > RECORD_MAX_BYTES {
                break;
            }
            b += v.package.len();
            take += 1;
        }
        let eid = *eid;
        group.extend(front.drain(..take).map(|v| (eid, v)));
        return (group, true);
    }
    (group, false)
}

/// Collects groups and records them while the node lives.
async fn write_loop(sink: Weak<RecordSink>) {
    // The reports of a flush split by the caps, queued once its last part committed.
    let mut held = Reports::new();
    let mut split = false;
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
        while !split && queued_bodies(&locked(&s.queue)) < RECORD_GROUP_BODIES {
            if tokio::time::timeout_at(close, s.wake.notified())
                .await
                .is_err()
            {
                break;
            }
        }
        let group;
        (group, split) = take_group(&mut locked(&s.queue));
        held.extend(s.write(group).await);
        if !split {
            for (eid, items) in held.drain(..) {
                s.report(eid, items);
            }
        }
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

#[cfg(test)]
mod tests {
    use super::*;

    fn flush(eid: u8, n: usize, len: usize) -> (ElectionId, Vec<Verified>) {
        let v = |i: usize| Verified {
            item: Item {
                pkg_digest: [i as u8; 32],
                body_hash: [i as u8; 32],
                len: 0,
                seq: Some(i as u64),
            },
            package: vec![0; len],
            voter_id: [0; 32],
            cast_at: 0,
            verified_at: 0,
        };
        ([eid; 32], (0..n).map(v).collect())
    }

    #[test]
    fn whole_flushes_go_together_and_a_flush_over_the_caps_is_split() {
        let mut q = VecDeque::from([flush(1, 135, 52_000), flush(2, 100, 52_000)]);
        let (g, split) = take_group(&mut q);
        assert_eq!((g.len(), split), (235, false));
        assert!(q.is_empty());

        let mut q = VecDeque::from([flush(1, 300, 10), flush(2, 1, 10)]);
        let (g, split) = take_group(&mut q);
        assert_eq!((g.len(), split, queued_bodies(&q)), (256, true, 45));
        let (g, split) = take_group(&mut q);
        assert_eq!((g.len(), split), (45, false));

        // 135 bodies of 172.7 KB (nu = 16, 64 fields) are over 16 MiB.
        let mut q = VecDeque::from([flush(1, 135, 172_700)]);
        let (g, split) = take_group(&mut q);
        let bytes: usize = g.iter().map(|(_, v)| v.package.len()).sum();
        assert!(
            split && bytes <= RECORD_MAX_BYTES && g.len() == 97,
            "{}",
            g.len()
        );
        // A flush that does not fit after another waits for the next group.
        let mut q = VecDeque::from([flush(1, 200, 10), flush(2, 100, 10)]);
        let (g, split) = take_group(&mut q);
        assert_eq!((g.len(), split, q.len()), (200, false, 1));
        // One body over the byte cap still goes alone.
        let mut q = VecDeque::from([flush(1, 2, RECORD_MAX_BYTES + 1)]);
        assert_eq!(take_group(&mut q).0.len(), 1);
    }
}
