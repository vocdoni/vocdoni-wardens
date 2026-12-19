//! D7.0 reconciliation and D8 destruction (terminal push or poll after an authorized close, hard
//! expiry at end + MAX_TALLY_DEADLINE, start-up).
use wardens_protocol::ElectionId;
use wardens_protocol::params::SignedClose;
use wardens_protocol::state::ElectionState;
use wardens_protocol::wire::{ErrorCode, WardenToHub, hex32};

use crate::error::NodeError;
use crate::hub_api::HubApi;
use crate::tally::CLOSE_SKEW;
use crate::{Core, Node, Outcome, blocking, now_secs, store};

/// Batches a live, already synced warden may lag before reconciliation catches up.
pub const SMALL_LAG: u32 = 3;

/// What the live session knows when it reconciles an election.
#[derive(Clone, Copy, Debug)]
pub struct LiveHint {
    /// A reconcile ran its catch-up on this session already (not a fresh or reconnected one).
    pub synced: bool,
    /// Jobs of any kind queued behind the reconcile job; each is counted as one batch of lag the
    /// push path may still close.
    pub queued: usize,
}

/// Consecutive reconcile steps of one election that failed to reach the hub (SPEC.md
/// "Reconciliation"); kept by the election's session worker.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FailureStreak(pub u32);

impl FailureStreak {
    /// Counts one transport failure.
    pub fn note(&mut self) {
        self.0 = self.0.saturating_add(1);
    }
}

/// Whether the hub answers, across every election of this warden: an outage is logged at `warn`
/// once, on its first failure, and its end once at `info` (SPEC.md "Reconciliation").
#[derive(Debug, Default)]
pub struct HubReach {
    down_since: std::sync::Mutex<Option<std::time::Instant>>,
    outages: std::sync::atomic::AtomicU64,
}

impl HubReach {
    /// Counts one failure to reach the hub; `true` for the first of an outage.
    pub fn failed(&self) -> bool {
        let mut down = crate::locked(&self.down_since);
        if down.is_some() {
            return false;
        }
        *down = Some(std::time::Instant::now());
        self.outages
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        true
    }

    /// The hub answered; how long it was unreachable when this ends an outage.
    pub fn reached(&self) -> Option<std::time::Duration> {
        crate::locked(&self.down_since).take().map(|t| t.elapsed())
    }

    /// Outages seen since start-up.
    pub fn outages(&self) -> u64 {
        self.outages.load(std::sync::atomic::Ordering::Relaxed)
    }
}

/// How a hinted reconcile treated the catch-up.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CatchUpOutcome {
    /// Caught up (or nothing to catch up in this state) without error.
    Synced,
    /// Skipped: queued jobs may commit the missing batches through the push path.
    DeferredBusy,
    /// Skipped once for a small lag; the next tick catches up.
    DeferredLag,
    /// Failed or not reached.
    Unsynced,
}

/// No answer from the hub, or its `Unavailable` while it starts or stops: an outage, not a
/// fault of the answer.
pub(crate) fn unreachable(e: &NodeError) -> bool {
    matches!(
        e,
        NodeError::Unreachable(_)
            | NodeError::Hub {
                code: ErrorCode::Unavailable,
                ..
            }
    )
}

impl Core {
    /// Logs a failed step of `eid`: one that could not reach the hub at `warn` only as the
    /// first of an outage, else at `debug`; any other failure at `warn`.
    pub(crate) fn hub_failed(&self, eid: &ElectionId, e: &NodeError, what: &str) {
        if !unreachable(e) {
            tracing::warn!(election = %hex32(eid), error = %e, "{what}");
        } else if self.hub_reach.failed() {
            tracing::warn!(election = %hex32(eid), error = %e, "{what}; hub unreachable, further failures at debug until it answers");
        } else {
            tracing::debug!(election = %hex32(eid), error = %e, "{what}");
        }
    }

    /// The hub answered a request: logs the end of an outage.
    pub(crate) fn hub_answered(&self) {
        if let Some(d) = self.hub_reach.reached() {
            tracing::info!(
                secs = d.as_secs(),
                "hub reachable again after {}s",
                d.as_secs()
            );
        }
    }

    /// D8 destruction: records the terminal state (if given, dropping pending entries) and the
    /// destruction durably first, so no seed load starts after it; then zeroes, fsyncs and unlinks
    /// the seed and fsyncs the directory. Idempotent; a row-less id only loses its orphan seed.
    pub(crate) fn destroy_election(
        &self,
        eid: &ElectionId,
        state: Option<ElectionState>,
    ) -> Result<(), NodeError> {
        let _gate = crate::locked(&self.seed_lock);
        self.with_db(|c| {
            if store::has_election(c, eid)? {
                if let Some(s) = state {
                    store::set_hub_state(c, eid, s)?;
                    store::delete_pending(c, eid)?;
                }
                store::mark_destroyed(c, eid)?;
            }
            Ok(())
        })?;
        crate::locked(&self.proving_at_close).remove(eid);
        crate::locked(&self.checked_complaints).retain(|(e, ..)| e != eid);
        self.forget_election(eid);
        let removed = self.secrets.destroy(eid)?;
        if removed {
            tracing::info!(election = %hex32(eid), "election seed destroyed");
        }
        // The public data goes in a separate step that never delays the seed (SPEC.md "Retention").
        self.purge_wake.notify_one();
        Ok(())
    }

    /// A terminal state from the hub destroys the seed only after an authorized close: one this
    /// warden accepted, or one it could accept now (`close_sig` verifies, or `end - CLOSE_SKEW`
    /// has passed). Before that the hub alone cannot erase it. Returns whether it was destroyed.
    pub(crate) fn destroy_if_closed(
        &self,
        eid: &ElectionId,
        state: ElectionState,
        close_sig: Option<&SignedClose>,
    ) -> Result<bool, NodeError> {
        let row = self.with_db(|c| store::election(c, eid))?;
        if let Some(row) = row {
            let closed = self.with_db(|c| store::bound_manifest(c, eid))?.is_some();
            let now = now_secs();
            let authorized = now.saturating_add(CLOSE_SKEW) >= row.end_time
                || close_sig.is_some_and(|s| row.params.verify_close(s, Some(now)).is_ok());
            if !closed && !authorized {
                return Ok(false);
            }
        }
        self.destroy_election(eid, Some(state))?;
        Ok(true)
    }
}

impl<A: HubApi> Node<A> {
    /// D8 hard expiry, independent of the election queues: destroys every seed past
    /// `end + MAX_TALLY_DEADLINE`, and retries the destruction of seed files whose election is
    /// already recorded destroyed. Returns the elections that expired now.
    pub fn expire_due(&self) -> Result<Vec<ElectionId>, NodeError> {
        let core = &self.core;
        let due = core.expire_due()?;
        for eid in core.secrets.list()? {
            if core.with_db(|c| store::secrets_destroyed(c, &eid))? {
                core.destroy_election(&eid, None)?;
            }
        }
        Ok(due)
    }

    /// The earliest pending retention deadline (unix seconds), if any election holds a seed.
    pub fn next_expiry(&self) -> Result<Option<u64>, NodeError> {
        self.core.next_expiry()
    }

    /// `Finished` / `ElectionFailed`: destroy the election's secrets if
    /// [`Core::destroy_if_closed`] allows it, answer `Ok`; otherwise refuse and keep them.
    pub(crate) async fn on_terminal(
        &self,
        eid: ElectionId,
        state: ElectionState,
    ) -> Result<Outcome, NodeError> {
        let core = self.core.clone();
        if !blocking(move || core.destroy_if_closed(&eid, state, None)).await? {
            return Err(NodeError::refused(
                ErrorCode::InvalidState,
                "no authorized close before end; the seed is kept",
            ));
        }
        Ok(Outcome::Reply(WardenToHub::Ok))
    }

    /// Start-up (D8, preflight F10): destroys expired seeds, those of terminal or destroyed
    /// elections, and every seed without an election row (no key was sent for it: the row is
    /// inserted before the reply).
    pub fn destroy_terminal_on_startup(&self) -> Result<(), NodeError> {
        let core = &self.core;
        core.expire_due()?;
        for eid in core.with_db(|c| store::terminal_not_destroyed(c))? {
            core.destroy_election(&eid, None)?;
        }
        for eid in core.secrets.list()? {
            match core.with_db(|c| store::election(c, &eid))? {
                None => {
                    core.secrets.destroy(&eid)?;
                    tracing::info!(election = %hex32(&eid), "orphan seed destroyed at start-up");
                }
                Some(row) if row.hub_state.is_terminal() || row.secrets_destroyed => {
                    core.destroy_election(&eid, None)?;
                }
                Some(_) => {}
            }
        }
        Ok(())
    }

    /// D7.0 reconciliation for every non-terminal local election; returns warden-initiated
    /// messages to send (stored report, stored tally output).
    pub async fn reconcile_all(&self) -> Vec<WardenToHub> {
        let ids = match self.core.db(|c| store::non_terminal(c)).await {
            Ok(ids) => ids,
            Err(e) => {
                tracing::warn!(error = %e, "reconciliation: cannot list elections");
                return Vec::new();
            }
        };
        let mut out = Vec::new();
        for eid in ids {
            out.extend(self.reconcile_one(&eid).await);
        }
        out
    }

    /// Reconciles one election against the polled hub state (authoritative, D7.0).
    pub(crate) async fn reconcile_one(&self, eid: &ElectionId) -> Vec<WardenToHub> {
        self.reconcile_hinted(eid, None).await.0
    }

    /// As [`Self::reconcile_one`]; with a hint from a live session the catch-up is skipped
    /// while queued jobs can explain the lag, or once for a small lag on an already synced session.
    pub async fn reconcile_hinted(
        &self,
        eid: &ElectionId,
        hint: Option<LiveHint>,
    ) -> (Vec<WardenToHub>, CatchUpOutcome) {
        self.reconcile_counted(eid, hint, &mut FailureStreak::default())
            .await
    }

    /// As [`Self::reconcile_hinted`]; `streak` counts the election's failures in a row to reach
    /// the hub, which [`Core::hub_failed`] logs.
    pub async fn reconcile_counted(
        &self,
        eid: &ElectionId,
        hint: Option<LiveHint>,
        streak: &mut FailureStreak,
    ) -> (Vec<WardenToHub>, CatchUpOutcome) {
        let mut outcome = CatchUpOutcome::Unsynced;
        let r = self.reconcile_inner(*eid, hint, &mut outcome).await;
        if !r.as_ref().is_err_and(unreachable) {
            *streak = FailureStreak::default();
        }
        match r {
            Ok(v) => (v, outcome),
            Err(NodeError::Stopped) => (Vec::new(), CatchUpOutcome::Unsynced),
            Err(e) if unreachable(&e) => {
                streak.note();
                self.core
                    .hub_failed(eid, &e, "reconciliation step failed: hub unreachable");
                (Vec::new(), CatchUpOutcome::Unsynced)
            }
            Err(e) => {
                tracing::warn!(election = %hex32(eid), error = %e, "reconciliation step failed");
                (Vec::new(), CatchUpOutcome::Unsynced)
            }
        }
    }

    async fn reconcile_inner(
        &self,
        eid: ElectionId,
        hint: Option<LiveHint>,
        outcome: &mut CatchUpOutcome,
    ) -> Result<Vec<WardenToHub>, NodeError> {
        let Some(row) = self.core.db(move |c| store::election(c, &eid)).await? else {
            return Ok(Vec::new());
        };
        if row.secrets_destroyed {
            return Ok(Vec::new());
        }
        if row.hub_state.is_terminal() {
            let core = self.core.clone();
            blocking(move || core.destroy_election(&eid, None)).await?;
            return Ok(Vec::new());
        }
        // D8 hard expiry, also run by its own timer (`Node::expire_due`) whatever the queues hold.
        if self.core.seed_expired(&row) {
            tracing::warn!(election = %hex32(&eid), "past end + MAX_TALLY_DEADLINE; destroying seed");
            let core = self.core.clone();
            blocking(move || core.destroy_election(&eid, None)).await?;
            return Ok(Vec::new());
        }
        let info = self.api.election(&eid).await?;
        self.core.hub_answered();
        if info.state.is_terminal() {
            let (core, state, sig) = (self.core.clone(), info.state, info.close_sig);
            if !blocking(move || core.destroy_if_closed(&eid, state, sig.as_ref())).await? {
                tracing::debug!(election = %hex32(&eid), "hub reports a terminal state without an authorized close; seed kept");
            }
            return Ok(Vec::new());
        }
        // Preflight F13: a halted election sends nothing, including stored outputs. It still
        // reaches the destruction paths above (terminal poll, unreachable fallback).
        if row.halted {
            return Ok(Vec::new());
        }
        if info.params != row.params {
            return Err(NodeError::Verify(
                "hub serves different params for this election".into(),
            ));
        }
        // Closing or Tallying from the hub latches nothing: only a close accepted here does.
        let reply = |o: Outcome| match o {
            Outcome::Reply(m) => vec![m],
            Outcome::Silent => Vec::new(),
        };
        // Retries failed complaint proofs, and resumes proving after a restart.
        if row.params.verified() {
            self.core.kick_prover(eid);
        }
        // SPEC.md "Custody": own ciphertexts are repaired apart from the log, also after the close.
        if matches!(info.state, ElectionState::Closing | ElectionState::Tallying)
            && let Err(e) = self.repair_own_cts(&row).await
        {
            self.core
                .hub_failed(&eid, &e, "own ciphertext repair failed");
        }
        match info.state {
            ElectionState::KeyCeremony => Ok(Vec::new()),
            ElectionState::Ready => {
                if let Some(h) = hint {
                    let local = self
                        .core
                        .db(move |c| store::committed_count_and_head(c, &eid, &[0; 32]))
                        .await?
                        .0;
                    let lag = info.batch_count.saturating_sub(local);
                    let explained = u32::try_from(h.queued)
                        .unwrap_or(u32::MAX)
                        .saturating_add(SMALL_LAG);
                    if h.queued > 0 && lag <= explained {
                        *outcome = CatchUpOutcome::DeferredBusy;
                        return Ok(Vec::new());
                    }
                    if h.synced && lag <= SMALL_LAG {
                        *outcome = CatchUpOutcome::DeferredLag;
                        return Ok(Vec::new());
                    }
                }
                self.catch_up(&eid).await?;
                *outcome = CatchUpOutcome::Synced;
                Ok(Vec::new())
            }
            ElectionState::Closing => match self.api.manifest(&eid).await? {
                Some(m) => Ok(reply(
                    self.on_tally_start(&m, info.close_sig.as_ref()).await?,
                )),
                None => Ok(Vec::new()),
            },
            ElectionState::Tallying => {
                let mut out = Vec::new();
                if let Some(m) = self.api.manifest(&eid).await? {
                    let o = self.on_tally_start(&m, info.close_sig.as_ref()).await?;
                    // A late Ready or progress still goes to the hub; a report is not needed.
                    if row.params.verified() {
                        out.extend(reply(o));
                    }
                }
                if row.params.verified() {
                    // Publish under a certificate (acked or not); before one exists, ack the
                    // freeze or re-send the stored ack.
                    let freeze = self.api.freeze(&eid).await?;
                    if let Some(cert) = freeze.certificate {
                        out.extend(reply(self.on_freeze_certificate(&cert).await?));
                        return Ok(out);
                    }
                    if let Some(summary) = freeze.summary {
                        let req = self.fetch_freeze_request(&eid, summary).await?;
                        out.extend(reply(self.on_freeze_request(&req).await?));
                    }
                    return Ok(out);
                }
                match self.api.exclusions(&eid).await?.set {
                    Some(set) => Ok(reply(self.on_exclusion_set(&set).await?)),
                    None => Ok(Vec::new()),
                }
            }
            // Destroyed above.
            ElectionState::Finished | ElectionState::Failed(_) => Ok(Vec::new()),
        }
    }
}
