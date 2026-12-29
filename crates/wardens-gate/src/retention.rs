//! Retention at the gate (SPEC.md "Retention"): after an election's `end`, once the hub reports
//! it terminal or in any case `MAX_TALLY_DEADLINE` after `end`, its bindings, its mail counters
//! and its record go; monthly counters of past months go too. Before `end` nothing is deleted,
//! whatever the hub says.
use std::time::Duration;

use wardens_protocol::ElectionId;
use wardens_protocol::params::MAX_TALLY_DEADLINE;

use crate::State;

/// How often the sweep runs.
pub const SWEEP_EVERY: Duration = Duration::from_secs(60);

/// One pass; returns the elections forgotten.
pub(crate) async fn sweep(s: &State) -> anyhow::Result<Vec<ElectionId>> {
    let now = (s.clock)();
    let (y, m, _) = crate::api::civil_date(now / 86_400);
    s.store.prune_months(&format!("mail/month/{y:04}-{m:02}"))?;
    for eid in s.store.unrecorded()? {
        // One the hub no longer serves goes MAX_TALLY_DEADLINE from now.
        let end = match s.hub.election(&eid).await {
            Ok(i)
                if i.params.election_id == eid
                    && i.params.verify_create_sig(&i.organizer_sig).is_ok() =>
            {
                i.params.end
            }
            _ => now,
        };
        s.store.note_election(&eid, end)?;
    }
    let mut gone = Vec::new();
    for (eid, end) in s.store.past_end(now)? {
        let expired = now > end.saturating_add(MAX_TALLY_DEADLINE);
        // An unreachable hub or one that forgot the election only waits for the deadline.
        let terminal = !expired
            && s.hub.election(&eid).await.is_ok_and(|i| {
                i.params.election_id == eid && i.params.end == end && i.state.is_terminal()
            });
        if expired || terminal {
            s.store.forget_election(&eid)?;
            tracing::info!(election = %hex::encode(eid), expired, "election data deleted");
            gone.push(eid);
        }
    }
    Ok(gone)
}

/// Sweeps every [`SWEEP_EVERY`] until the gate stops.
pub(crate) async fn run(s: State) {
    let mut every = tokio::time::interval(SWEEP_EVERY);
    loop {
        every.tick().await;
        if let Err(e) = sweep(&s).await {
            tracing::warn!(error = %e, "retention sweep failed; retrying");
        }
    }
}
