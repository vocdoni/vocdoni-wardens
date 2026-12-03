//! D7.0 reconciliation and D8 destruction (terminal push or poll, 24 h fallback, start-up).
use wardens_protocol::ElectionId;
use wardens_protocol::state::ElectionState;
use wardens_protocol::wire::{WardenToHub, hex32};

use crate::error::NodeError;
use crate::hub_api::HubApi;
use crate::{Core, Node, Outcome, blocking, now_secs, store};

impl Core {
    /// D8 destruction: records the terminal state (if given) and drops pending entries, then
    /// zero-overwrites, fsyncs and unlinks the seed and fsyncs the directory, then records the
    /// destruction. Idempotent; an id without an election row only loses its (orphan) seed.
    pub(crate) fn destroy_election(
        &self,
        eid: &ElectionId,
        state: Option<ElectionState>,
    ) -> Result<(), NodeError> {
        let known = self.with_db(|c| {
            let known = store::has_election(c, eid)?;
            if known && let Some(s) = state {
                store::set_hub_state(c, eid, s)?;
                store::delete_pending(c, eid)?;
            }
            Ok(known)
        })?;
        let removed = self.secrets.destroy(eid)?;
        if known {
            self.with_db(|c| store::mark_destroyed(c, eid))?;
        }
        if removed {
            tracing::info!(election = %hex32(eid), "election seed destroyed");
        }
        Ok(())
    }
}

impl<A: HubApi> Node<A> {
    /// `Finished` / `ElectionFailed`: destroy the election's secrets, answer `Ok`.
    pub(crate) async fn on_terminal(
        &self,
        eid: ElectionId,
        state: ElectionState,
    ) -> Result<Outcome, NodeError> {
        let core = self.core.clone();
        blocking(move || core.destroy_election(&eid, Some(state))).await?;
        Ok(Outcome::Reply(WardenToHub::Ok))
    }

    /// Start-up (D8, preflight F10): retries destruction for terminal elections, destroys
    /// every seed without an election row (no key was ever sent for it: the row is inserted
    /// before the reply) and any seed of an election already terminal or destroyed.
    pub fn destroy_terminal_on_startup(&self) -> Result<(), NodeError> {
        let core = &self.core;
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
        match self.reconcile_inner(*eid).await {
            Ok(v) => v,
            Err(NodeError::Stopped) => Vec::new(),
            Err(e) => {
                tracing::warn!(election = %hex32(eid), error = %e, "reconciliation step failed");
                Vec::new()
            }
        }
    }

    async fn reconcile_inner(&self, eid: ElectionId) -> Result<Vec<WardenToHub>, NodeError> {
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
        let info = match self.api.election(&eid).await {
            Ok(info) => info,
            Err(e) => {
                let limit = row
                    .end_time
                    .saturating_add(self.core.timeouts.unreachable_destroy_after.as_secs());
                if now_secs() > limit {
                    tracing::warn!(election = %hex32(&eid), error = %e,
                        "hub unreachable past end + unreachable_destroy_after; destroying seed");
                    let core = self.core.clone();
                    blocking(move || core.destroy_election(&eid, None)).await?;
                    return Ok(Vec::new());
                }
                return Err(e);
            }
        };
        if info.state.is_terminal() {
            self.on_terminal(eid, info.state).await?;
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
        if matches!(info.state, ElectionState::Closing | ElectionState::Tallying)
            && !row.closing_seen
        {
            self.core
                .db(move |c| store::set_closing_seen(c, &eid))
                .await?;
        }
        let reply = |o: Outcome| match o {
            Outcome::Reply(m) => vec![m],
            Outcome::Silent => Vec::new(),
        };
        match info.state {
            ElectionState::KeyCeremony => Ok(Vec::new()),
            ElectionState::Ready => {
                self.catch_up(&eid).await?;
                Ok(Vec::new())
            }
            ElectionState::Closing => match self.api.manifest(&eid).await? {
                Some(m) => Ok(reply(self.on_tally_start(&m).await?)),
                None => Ok(Vec::new()),
            },
            ElectionState::Tallying => {
                if let Some(m) = self.api.manifest(&eid).await? {
                    self.on_tally_start(&m).await?;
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
