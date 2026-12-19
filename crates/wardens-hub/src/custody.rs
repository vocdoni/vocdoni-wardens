//! The batch in flight and its custody quorum (D6.4-D6.6).
use std::collections::BTreeMap;
use std::sync::Arc;

use wardens_protocol::batch::CustodyAck;
use wardens_protocol::params::{ElectionParams, TrustedWardens};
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
