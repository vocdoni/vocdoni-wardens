//! The batch in flight and its custody quorum (D6.4-D6.6).
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::Arc;
use std::time::Duration;

use tokio::time::Instant;

use wardens_protocol::batch::CustodyAck;
use wardens_protocol::params::{ElectionParams, TrustedWardens};
use wardens_protocol::wire::{ANNOUNCE_WINDOW, ErrorCode, MAX_PUSHES_PER_SEC};
use wardens_protocol::{Digest, WardenId};

use crate::admission::AdmittedBatch;

/// The one batch of an election currently offered to its committee.
#[derive(Debug)]
pub struct InFlight {
    pub batch_no: u32,
    pub prev_head: Digest,
    pub d_b: Digest,
    pub k: u32,
    pub batch: Arc<AdmittedBatch>,
    /// Valid acks by committee index (distinct positions).
    pub acks: BTreeMap<u8, CustodyAck>,
    /// Committee indices whose valid NACK of this offer arrived.
    pub nacked: std::collections::BTreeSet<u8>,
    /// Indices whose NACK already acted on this batch (one each, across its offers).
    pub spent: std::collections::BTreeSet<u8>,
    /// A re-admission batch of held packages.
    pub readmission: bool,
    /// Packages of this offer listed by NACKs that hold nothing, with their wardens' bits:
    /// taken out (and parked) only if the offer can no longer reach q.
    pub parked: BTreeMap<wardens_protocol::Digest, i64>,
    pub deadline: tokio::time::Instant,
    /// When the offer went to the sessions, and when its first and q-th acks were counted.
    pub offered_at: tokio::time::Instant,
    pub first_ack_at: Option<tokio::time::Instant>,
    pub quorum_at: Option<tokio::time::Instant>,
    /// The offer as pushed, re-pushed to a member that reconnects with its own ciphertexts.
    pub offer: Option<crate::sessions::EncodedOffer>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AckOutcome {
    Ignored,
    Recorded,
    QuorumReached,
}

impl InFlight {
    /// Ignored unless the ack fields equal `(eid, batch_no, prev_head, d_b, k)`,
    /// `committee[ack.index-1] == from`, the position has no ack yet and `ack.verify` passes.
    /// Quorum = distinct indices >= `quorum_q`. Verifies a signature: run off the executor.
    pub fn on_ack(
        &mut self,
        params: &ElectionParams,
        trusted: &TrustedWardens,
        from: &WardenId,
        ack: CustodyAck,
    ) -> AckOutcome {
        if ack.election_id != params.election_id
            || ack.batch_no != self.batch_no
            || ack.prev_head != self.prev_head
            || ack.d_b != self.d_b
            || ack.k != self.k
            || params.member(ack.index) != Some(from)
            || self.acks.contains_key(&ack.index)
            || ack.verify(params, trusted).is_err()
        {
            return AckOutcome::Ignored;
        }
        self.acks.insert(ack.index, ack);
        let now = tokio::time::Instant::now();
        self.first_ack_at.get_or_insert(now);
        if self.acks.len() >= usize::from(params.quorum_q) {
            self.quorum_at.get_or_insert(now);
            AckOutcome::QuorumReached
        } else {
            AckOutcome::Recorded
        }
    }
}

/// Committee indices as bits: index `i` is bit `i - 1` (`MAX_NU` is 16).
pub type Members = u16;

/// The bit of committee index `i` (from 1); 0 for an index out of range.
pub fn member_bit(i: u8) -> Members {
    i.checked_sub(1)
        .and_then(|b| 1u16.checked_shl(u32::from(b)))
        .unwrap_or(0)
}

/// True if row `seq` may be announced while the oldest unlogged row is `first_seq`.
pub fn inside_window(first_seq: u64, seq: u64) -> bool {
    seq < first_seq.saturating_add(ANNOUNCE_WINDOW)
}

/// What the committee reported of one announced row.
#[derive(Clone, Debug)]
struct Marks {
    seq: u64,
    /// Its first announcement to any member.
    announced_at: Instant,
    announced: Members,
    verified: Members,
    /// `BadSignature` or `BatchRejected`: the body fails its checks.
    rejected: Members,
    /// `Unavailable`: not fetched.
    unavailable: Members,
}

/// One member's announcements: the next `seq` to announce to it and its last pushes.
#[derive(Clone, Debug, Default)]
struct Pace {
    next_seq: u64,
    pushes: VecDeque<Instant>,
}

/// Announced queue rows and what each member reported of them (SPEC.md "Batches"). In memory
/// only: a restart costs the ready wait. Rows are kept from `first_seq` on, so at most
/// `ANNOUNCE_WINDOW`.
#[derive(Debug)]
pub struct Readiness {
    rows: HashMap<Digest, Marks>,
    members: Vec<Pace>,
}

/// One second: the span of [`MAX_PUSHES_PER_SEC`].
const PUSH_SPAN: Duration = Duration::from_secs(1);

impl Readiness {
    pub fn new(nu: u8) -> Readiness {
        Readiness {
            rows: HashMap::new(),
            members: vec![Pace::default(); usize::from(nu)],
        }
    }

    fn pace(&self, index: u8) -> Option<&Pace> {
        self.members.get(usize::from(index).checked_sub(1)?)
    }

    /// The `seq` to announce from to member `index` if its rate lets it get a push at `now`.
    pub fn due(&self, index: u8, now: Instant) -> Option<u64> {
        let p = self.pace(index)?;
        let full = p.pushes.len() >= MAX_PUSHES_PER_SEC as usize;
        match p.pushes.front() {
            Some(first) if full && now.saturating_duration_since(*first) < PUSH_SPAN => None,
            _ => Some(p.next_seq),
        }
    }

    /// When member `index` may get its next push.
    pub fn next_push_at(&self, index: u8) -> Option<Instant> {
        let p = self.pace(index)?;
        if p.pushes.len() < MAX_PUSHES_PER_SEC as usize {
            return None;
        }
        p.pushes.front().map(|t| *t + PUSH_SPAN)
    }

    /// `rows` (`(seq, digest)`, in `seq` order) were pushed to member `index` at `now`.
    pub fn announced(&mut self, index: u8, rows: &[(u64, Digest)], now: Instant) {
        let bit = member_bit(index);
        let Some(p) = usize::from(index)
            .checked_sub(1)
            .and_then(|i| self.members.get_mut(i))
        else {
            return;
        };
        p.pushes.push_back(now);
        while p.pushes.len() > MAX_PUSHES_PER_SEC as usize {
            p.pushes.pop_front();
        }
        if let Some((last, _)) = rows.last() {
            p.next_seq = p.next_seq.max(last.saturating_add(1));
        }
        for (seq, d) in rows {
            let m = self.rows.entry(*d).or_insert(Marks {
                seq: *seq,
                announced_at: now,
                announced: 0,
                verified: 0,
                rejected: 0,
                unavailable: 0,
            });
            m.announced |= bit;
        }
    }

    /// Member `index` has not announced rows up to `seq` yet: it reconnected, or rows below
    /// `first_seq` left the queue.
    pub fn rewind(&mut self, index: u8, seq: u64) {
        if let Some(p) = usize::from(index)
            .checked_sub(1)
            .and_then(|i| self.members.get_mut(i))
        {
            p.next_seq = seq;
        }
    }

    /// Member `index`'s `EnvelopesChecked`; digests not announced to it are ignored. Returns how
    /// many marks it set.
    pub fn checked(
        &mut self,
        index: u8,
        verified: &[Digest],
        failed: &[(Digest, ErrorCode)],
    ) -> usize {
        let bit = member_bit(index);
        let mut set = 0;
        for d in verified {
            if let Some(m) = self.rows.get_mut(d).filter(|m| m.announced & bit != 0) {
                m.verified |= bit;
                m.rejected &= !bit;
                m.unavailable &= !bit;
                set += 1;
            }
        }
        for (d, code) in failed {
            if let Some(m) = self.rows.get_mut(d).filter(|m| m.announced & bit != 0) {
                m.verified &= !bit;
                match code {
                    ErrorCode::BadSignature | ErrorCode::BatchRejected => m.rejected |= bit,
                    ErrorCode::Unavailable => m.unavailable |= bit,
                    _ => {}
                }
                set += 1;
            }
        }
        set
    }

    /// True if at least `q` of the `connected` members verified `d`.
    pub fn ready(&self, d: &Digest, connected: Members, q: u8) -> bool {
        self.rows
            .get(d)
            .is_some_and(|m| (m.verified & connected).count_ones() >= u32::from(q))
    }

    /// True if more than `over` members (`nu - q`) found `d` failing its checks.
    pub fn rejected(&self, d: &Digest, over: u8) -> bool {
        self.rows
            .get(d)
            .is_some_and(|m| m.rejected.count_ones() > u32::from(over))
    }

    /// The members that reported `d` `Unavailable`.
    pub fn unavailable(&self, d: &Digest) -> Members {
        self.rows.get(d).map_or(0, |m| m.unavailable)
    }

    /// When `d` was first announced.
    pub fn announced_at(&self, d: &Digest) -> Option<Instant> {
        self.rows.get(d).map(|m| m.announced_at)
    }

    /// Rows ready at `q` of the `connected` members.
    pub fn ready_rows(&self, connected: Members, q: u8) -> u64 {
        let n = self
            .rows
            .values()
            .filter(|m| (m.verified & connected).count_ones() >= u32::from(q));
        n.count() as u64
    }

    /// Rows that left the queue.
    pub fn remove<'a>(&mut self, digests: impl IntoIterator<Item = &'a Digest>) {
        for d in digests {
            self.rows.remove(d);
        }
    }

    /// Forgets the rows below `first_seq`, which left the queue.
    pub fn prune(&mut self, first_seq: u64) {
        self.rows.retain(|_, m| m.seq >= first_seq);
    }

    pub fn len(&self) -> usize {
        self.rows.len()
    }

    pub fn is_empty(&self) -> bool {
        self.rows.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn d(n: u8) -> Digest {
        [n; 32]
    }

    /// At most `MAX_PUSHES_PER_SEC` pushes per member in any second, each member on its own.
    #[test]
    fn pushes_are_paced_per_member() {
        let mut r = Readiness::new(2);
        let t0 = Instant::now();
        for n in 0..4u64 {
            assert_eq!(r.due(1, t0), Some(n));
            r.announced(1, &[(n, d(n as u8))], t0);
        }
        assert_eq!(r.due(1, t0), None);
        assert_eq!(r.next_push_at(1), Some(t0 + PUSH_SPAN));
        assert_eq!(r.due(1, t0 + Duration::from_millis(999)), None);
        assert_eq!(r.due(1, t0 + PUSH_SPAN), Some(4));
        assert_eq!(r.due(2, t0), Some(0), "member 2 has its own pace");
        assert_eq!(r.next_push_at(2), None);
    }

    /// Reports count only for rows announced to their member; the latest report of a member wins.
    #[test]
    fn reports_count_only_for_announced_rows() {
        let mut r = Readiness::new(4);
        let now = Instant::now();
        r.announced(1, &[(0, d(0)), (1, d(1))], now);
        r.announced(2, &[(0, d(0))], now);
        assert_eq!(r.checked(2, &[d(1)], &[]), 0, "not announced to member 2");
        assert_eq!(r.checked(3, &[d(0)], &[]), 0, "not announced to member 3");
        assert_eq!(r.checked(1, &[d(0), d(1), d(9)], &[]), 2);
        assert_eq!(r.checked(2, &[d(0)], &[]), 1);
        assert!(r.ready(&d(0), 0b1111, 2));
        assert!(!r.ready(&d(0), 0b1101, 2), "member 2 is gone");
        assert!(!r.ready(&d(1), 0b1111, 2));
        r.checked(2, &[], &[(d(0), ErrorCode::BatchRejected)]);
        assert!(!r.ready(&d(0), 0b1111, 2));
        assert!(!r.rejected(&d(0), 1));
        r.checked(1, &[], &[(d(0), ErrorCode::BadSignature)]);
        assert!(r.rejected(&d(0), 1));
        r.checked(1, &[], &[(d(1), ErrorCode::Unavailable)]);
        assert_eq!(r.unavailable(&d(1)), member_bit(1));
        r.checked(1, &[], &[(d(1), ErrorCode::InvalidState)]);
        assert!(!r.rejected(&d(1), 0));
    }

    /// Announcing moves each member's cursor; a rewind starts it over; rows below `first_seq`
    /// are forgotten.
    #[test]
    fn cursors_rewind_and_rows_prune() {
        let mut r = Readiness::new(2);
        let now = Instant::now();
        r.announced(1, &[(5, d(5)), (7, d(7))], now);
        assert_eq!(r.due(1, now), Some(8));
        r.rewind(1, 0);
        assert_eq!(r.due(1, now), Some(0));
        r.prune(6);
        assert_eq!(r.len(), 1);
        assert!(r.announced_at(&d(5)).is_none());
        r.remove(&[d(7)]);
        assert!(r.is_empty());
        assert_eq!(member_bit(0), 0);
        assert_eq!(member_bit(16), 1 << 15);
        assert_eq!(member_bit(17), 0);
    }

    /// At most `ANNOUNCE_WINDOW` rows from the oldest unlogged one are announced.
    #[test]
    fn announcements_stay_inside_the_window() {
        assert!(inside_window(10, 10));
        assert!(inside_window(10, 10 + ANNOUNCE_WINDOW - 1));
        assert!(!inside_window(10, 10 + ANNOUNCE_WINDOW));
        assert!(inside_window(u64::MAX - 1, u64::MAX - 1));
    }
}
