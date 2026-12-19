//! Ingest metrics (SPEC.md "Sizing under load"): per batch the phase times, per committee
//! member each custody offer's time in its session queue, time on the socket and bytes, and its
//! acks. Kept in memory, served by `GET /explorer/v1/metrics`, summarized in the log each minute.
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
}

#[derive(Default)]
struct Inner {
    batches: VecDeque<BatchPhases>,
    members: BTreeMap<WardenId, (MemberTotals, VecDeque<Push>)>,
    minute: Minute,
    minute_members: BTreeMap<WardenId, MemberTotals>,
    last_minute: Option<Minute>,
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
}
