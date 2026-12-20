//! Ingest metrics (SPEC.md "Sizing under load"): per batch the phase times, per committee
//! member each custody offer's time in its session queue, time on the socket and bytes, and its
//! acks, and how long the enqueue and commit transactions hold the single writer. Kept in memory,
//! served by `GET /explorer/v1/metrics`, summarized in the log each minute.
use std::collections::{BTreeMap, VecDeque};
use std::sync::Mutex;
use std::time::Duration;

use serde::Serialize;
use utoipa::ToSchema;
use wardens_protocol::{ElectionId, WardenId};

use crate::explorer::dto::Hex32;

/// Batches and per-member pushes the route keeps.
pub const KEPT: usize = 64;

/// One logged batch, times from its formation in milliseconds.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct BatchPhases {
    pub election_id: Hex32,
    pub batch_no: u32,
    pub k: u32,
    /// The rows read and checked, the offer encoded.
    pub formed_ms: u64,
    /// The offer handed to every member's session.
    pub offered_ms: u64,
    pub first_ack_ms: Option<u64>,
    /// The q-th ack.
    pub quorum_ms: Option<u64>,
    pub committed_ms: u64,
    pub acks: u32,
}

/// One custody offer to one member: milliseconds queued on its session before the first byte
/// was written, milliseconds writing it, and its bytes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct Push {
    pub election_id: Hex32,
    pub batch_no: u32,
    pub bytes: u64,
    pub queued_ms: u64,
    pub write_ms: u64,
}

/// Totals of one member since start-up (or over one minute in [`Minute`]).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct MemberTotals {
    pub warden_id: Option<Hex32>,
    pub pushes: u64,
    pub bytes: u64,
    pub queued_ms: u64,
    pub write_ms: u64,
    pub acks: u64,
    /// Body bytes served to this member under its fetch token (totals since start-up only).
    pub egress_bytes: u64,
}

/// The batches logged in one minute and each member's pushes in it.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct Minute {
    pub batches: u64,
    pub rows: u64,
    pub max_committed_ms: u64,
    pub sum_committed_ms: u64,
    pub members: Vec<MemberTotals>,
}

/// Writer holds kept per kind for [`Holds`].
pub const HOLDS: usize = 1024;

/// The last [`HOLDS`] transactions of one kind: how many, and the median, p99 and maximum of
/// their writer hold in milliseconds.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct Holds {
    pub count: u64,
    pub p50_ms: u64,
    pub p99_ms: u64,
    pub max_ms: u64,
}

impl Holds {
    fn of(v: &VecDeque<u64>) -> Holds {
        let mut s: Vec<u64> = v.iter().copied().collect();
        s.sort_unstable();
        let at = |p: usize| match s.len() {
            0 => 0,
            n => s
                .get((n * p).div_ceil(100).clamp(1, n) - 1)
                .copied()
                .unwrap_or(0),
        };
        Holds {
            count: s.len() as u64,
            p50_ms: at(50),
            p99_ms: at(99),
            max_ms: s.last().copied().unwrap_or(0),
        }
    }
}

/// The single writer and the ballot bodies (SPEC.md "Ingest queue", Storage).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct WriterView {
    /// Enqueue group commits (`enqueue_hold_ms`).
    pub enqueue_hold: Holds,
    /// Batch commits (`commit_hold_ms`).
    pub commit_hold: Holds,
    /// Bodies stored, and their bytes, in every election.
    pub body_rows: u64,
    pub body_bytes: u64,
    /// Bodies found damaged by a read that decodes them, since start-up.
    pub body_corrupt_total: u64,
    /// Checkpoints since start-up: PASSIVE ones by the checkpoint task, its RESTART writer jobs
    /// (at 256 MiB of WAL), and the RESTARTs the writer forced past 512 MiB.
    pub wal_checkpoints: u64,
    pub wal_restarts: u64,
    pub wal_forced_checkpoints: u64,
}

/// The body route's pools (SPEC.md "Body route").
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReadPool {
    /// Seats of a committee member's fetch token.
    Member,
    /// Every other read.
    Public,
}

/// Body reads and batch readiness (SPEC.md "Body route", "Hub: readiness and batch formation").
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct BodiesView {
    /// Queued rows of every election not yet reported verified by q members, as last counted.
    pub rows_waiting_ready: u64,
    /// Body reads answered 503 over a member token's seats.
    pub body_reads_rejected_member: u64,
    /// Body reads answered 503 over the public seats or rate.
    pub body_reads_rejected_public: u64,
    /// Body bytes served without a member's fetch token.
    pub egress_public_bytes: u64,
}

/// `GET /explorer/v1/metrics`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct MetricsView {
    /// The last [`KEPT`] batches, oldest first.
    pub batches: Vec<BatchPhases>,
    pub members: Vec<MemberTotals>,
    /// Each member's last [`KEPT`] pushes, oldest first, in `members` order.
    pub pushes: Vec<Vec<Push>>,
    pub last_minute: Option<Minute>,
    pub writer: WriterView,
    pub bodies: BodiesView,
}

#[derive(Default)]
struct Inner {
    batches: VecDeque<BatchPhases>,
    members: BTreeMap<WardenId, (MemberTotals, VecDeque<Push>)>,
    minute: Minute,
    minute_members: BTreeMap<WardenId, MemberTotals>,
    last_minute: Option<Minute>,
    enqueue_holds: VecDeque<u64>,
    commit_holds: VecDeque<u64>,
    bodies: BodiesView,
}

fn keep(v: &mut VecDeque<u64>, d: Duration) {
    v.push_back(ms(d));
    while v.len() > HOLDS {
        v.pop_front();
    }
}

#[derive(Default)]
pub struct Metrics {
    inner: Mutex<Inner>,
}

pub fn ms(d: Duration) -> u64 {
    u64::try_from(d.as_millis()).unwrap_or(u64::MAX)
}

fn add(t: &mut MemberTotals, p: Option<&Push>, acks: u64) {
    if let Some(p) = p {
        t.pushes += 1;
        t.bytes = t.bytes.saturating_add(p.bytes);
        t.queued_ms = t.queued_ms.saturating_add(p.queued_ms);
        t.write_ms = t.write_ms.saturating_add(p.write_ms);
    }
    t.acks = t.acks.saturating_add(acks);
}

impl Metrics {
    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// A batch committed; logged at debug.
    pub fn batch(&self, b: BatchPhases) {
        tracing::debug!(election = %b.election_id.0, batch_no = b.batch_no, k = b.k, formed_ms = b.formed_ms, offered_ms = b.offered_ms, first_ack_ms = ?b.first_ack_ms, quorum_ms = ?b.quorum_ms, committed_ms = b.committed_ms, acks = b.acks, "batch phases");
        let mut m = self.lock();
        m.minute.batches += 1;
        m.minute.rows = m.minute.rows.saturating_add(u64::from(b.k));
        m.minute.max_committed_ms = m.minute.max_committed_ms.max(b.committed_ms);
        m.minute.sum_committed_ms = m.minute.sum_committed_ms.saturating_add(b.committed_ms);
        m.batches.push_back(b);
        while m.batches.len() > KEPT {
            m.batches.pop_front();
        }
    }

    /// An enqueue group commit held the writer for `d`.
    pub fn enqueue_hold(&self, d: Duration) {
        keep(&mut self.lock().enqueue_holds, d);
    }

    /// A batch commit held the writer for `d`.
    pub fn commit_hold(&self, d: Duration) {
        keep(&mut self.lock().commit_holds, d);
    }

    /// A custody offer written to `warden`'s socket.
    pub fn push(&self, warden: &WardenId, election: &ElectionId, batch_no: u32, t: PushTimes) {
        let p = Push {
            election_id: Hex32::of(election),
            batch_no,
            bytes: t.bytes,
            queued_ms: ms(t.queued),
            write_ms: ms(t.writing),
        };
        tracing::debug!(warden = %Hex32::of(warden).0, election = %p.election_id.0, batch_no, bytes = p.bytes, queued_ms = p.queued_ms, write_ms = p.write_ms, "offer pushed");
        let mut m = self.lock();
        add(m.minute_members.entry(*warden).or_default(), Some(&p), 0);
        let (totals, pushes) = m.members.entry(*warden).or_default();
        add(totals, Some(&p), 0);
        pushes.push_back(p);
        while pushes.len() > KEPT {
            pushes.pop_front();
        }
    }

    /// An ack of `warden` counted in a batch.
    pub fn ack(&self, warden: &WardenId) {
        let mut m = self.lock();
        add(m.minute_members.entry(*warden).or_default(), None, 1);
        add(&mut m.members.entry(*warden).or_default().0, None, 1);
    }

    /// The readiness gauge: queued rows waiting for q members' verification.
    pub fn set_rows_waiting_ready(&self, rows: u64) {
        self.lock().bodies.rows_waiting_ready = rows;
    }

    /// A body read answered 503 over `pool`'s limit.
    pub fn body_read_rejected(&self, pool: ReadPool) {
        let b = &mut self.lock().bodies;
        match pool {
            ReadPool::Member => b.body_reads_rejected_member += 1,
            ReadPool::Public => b.body_reads_rejected_public += 1,
        }
    }

    /// `bytes` of bodies served to `member` under its fetch token.
    pub fn egress(&self, member: &WardenId, bytes: u64) {
        let mut m = self.lock();
        let t = &mut m.members.entry(*member).or_default().0;
        t.egress_bytes = t.egress_bytes.saturating_add(bytes);
    }

    /// `bytes` of bodies served without a member's token.
    pub fn egress_public(&self, bytes: u64) {
        let b = &mut self.lock().bodies;
        b.egress_public_bytes = b.egress_public_bytes.saturating_add(bytes);
    }

    pub fn view(&self) -> MetricsView {
        let m = self.lock();
        let with_id = |id: &WardenId, t: &MemberTotals| MemberTotals {
            warden_id: Some(Hex32::of(id)),
            ..t.clone()
        };
        MetricsView {
            batches: m.batches.iter().cloned().collect(),
            members: m
                .members
                .iter()
                .map(|(id, (t, _))| with_id(id, t))
                .collect(),
            pushes: (m.members.values())
                .map(|(_, p)| p.iter().cloned().collect())
                .collect(),
            last_minute: m.last_minute.clone(),
            writer: WriterView {
                enqueue_hold: Holds::of(&m.enqueue_holds),
                commit_hold: Holds::of(&m.commit_holds),
                body_corrupt_total: crate::store::BODY_CORRUPT
                    .load(std::sync::atomic::Ordering::Relaxed),
                ..WriterView::default()
            },
            bodies: m.bodies.clone(),
        }
    }

    /// Ends the minute: logs it at info when it saw a batch or a push, and starts the next.
    pub fn roll_minute(&self) {
        let mut m = self.lock();
        let mut minute = std::mem::take(&mut m.minute);
        let members = std::mem::take(&mut m.minute_members);
        minute.members = (members.iter())
            .map(|(id, t)| MemberTotals {
                warden_id: Some(Hex32::of(id)),
                ..t.clone()
            })
            .collect();
        if minute.batches > 0 || !minute.members.is_empty() {
            let mean = minute.sum_committed_ms / minute.batches.max(1);
            tracing::info!(
                batches = minute.batches,
                rows = minute.rows,
                mean_committed_ms = mean,
                max_committed_ms = minute.max_committed_ms,
                "ingest minute"
            );
            let (enq, com) = (Holds::of(&m.enqueue_holds), Holds::of(&m.commit_holds));
            tracing::info!(
                enqueue_hold_ms_p99 = enq.p99_ms,
                enqueue_hold_ms_max = enq.max_ms,
                commit_hold_ms_p99 = com.p99_ms,
                commit_hold_ms_max = com.max_ms,
                "writer holds over the last {HOLDS} transactions of each kind"
            );
            for t in &minute.members {
                let n = t.pushes.max(1);
                tracing::info!(warden = %t.warden_id.as_ref().map_or("", |h| &h.0), pushes = t.pushes, bytes = t.bytes, mean_queued_ms = t.queued_ms / n, mean_write_ms = t.write_ms / n, acks = t.acks, "ingest minute, member");
            }
        }
        m.last_minute = Some(minute);
    }
}

/// What the session writer measured of one offer.
#[derive(Clone, Copy, Debug)]
pub struct PushTimes {
    pub bytes: u64,
    pub queued: Duration,
    pub writing: Duration,
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The minute's totals go to `last_minute` and the next minute starts empty.
    #[test]
    fn a_minute_rolls_its_totals_over() {
        let m = Metrics::default();
        let (w, e) = ([1; 32], [2; 32]);
        let t = PushTimes {
            bytes: 100,
            queued: Duration::from_millis(3),
            writing: Duration::from_millis(5),
        };
        m.push(&w, &e, 0, t);
        m.ack(&w);
        m.batch(BatchPhases {
            election_id: Hex32::of(&e),
            batch_no: 0,
            k: 7,
            formed_ms: 1,
            offered_ms: 2,
            first_ack_ms: Some(3),
            quorum_ms: Some(4),
            committed_ms: 9,
            acks: 1,
        });
        m.roll_minute();
        let last = m.view().last_minute.unwrap();
        assert_eq!((last.batches, last.rows, last.max_committed_ms), (1, 7, 9));
        let member = &last.members[0];
        assert_eq!(
            (
                member.pushes,
                member.bytes,
                member.queued_ms,
                member.write_ms,
                member.acks
            ),
            (1, 100, 3, 5, 1)
        );
        m.roll_minute();
        assert_eq!(m.view().last_minute.unwrap(), Minute::default());
        assert_eq!(m.view().members[0].pushes, 1, "totals since start-up stay");
    }

    /// The body counters start at zero and count what their helpers report.
    #[test]
    fn body_counters_follow_their_helpers() {
        let m = Metrics::default();
        assert_eq!(m.view().bodies, BodiesView::default());
        let w = [1; 32];
        m.set_rows_waiting_ready(5);
        m.body_read_rejected(ReadPool::Member);
        m.body_read_rejected(ReadPool::Public);
        m.body_read_rejected(ReadPool::Public);
        m.egress(&w, 10);
        m.egress(&w, 5);
        m.egress_public(7);
        let v = m.view();
        assert_eq!(
            v.bodies,
            BodiesView {
                rows_waiting_ready: 5,
                body_reads_rejected_member: 1,
                body_reads_rejected_public: 2,
                egress_public_bytes: 7,
            }
        );
        assert_eq!(v.members[0].egress_bytes, 15);
    }

    /// The writer holds: the last [`HOLDS`] of each kind, with their median, p99 and maximum.
    #[test]
    fn writer_holds_keep_the_last_ones_of_each_kind() {
        let m = Metrics::default();
        assert_eq!(m.view().writer.commit_hold, Holds::default());
        for i in 1..=(HOLDS as u64 + 100) {
            m.commit_hold(Duration::from_millis(i));
        }
        m.enqueue_hold(Duration::from_millis(7));
        let w = m.view().writer;
        assert_eq!(
            (
                w.commit_hold.count,
                w.commit_hold.p50_ms,
                w.commit_hold.max_ms
            ),
            (HOLDS as u64, 101 + HOLDS as u64 / 2 - 1, HOLDS as u64 + 100)
        );
        assert_eq!(
            w.commit_hold.p99_ms,
            100 + (HOLDS as u64 * 99).div_ceil(100)
        );
        assert_eq!((w.enqueue_hold.count, w.enqueue_hold.max_ms), (1, 7));
    }
}
