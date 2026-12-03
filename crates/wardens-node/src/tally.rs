//! D7.2 exclusion report, D7.5 sit-out rule and partial sums, D7.8 publish-once.
//!
//! [`publish`] holds the crate's single call of `store::publish_once`: the signed output is
//! committed before the caller gets the bytes, and the stored bytes are what is sent, unchanged,
//! on every later request, reconnect or restart.
use std::collections::{BTreeSet, HashMap};
use std::time::Instant;

use wardens_crypto::{Digest, Fp, KemDecapsKey, os_rng};
use wardens_protocol::ElectionId;
use wardens_protocol::params::ElectionParams;
use wardens_protocol::state::ElectionState;
use wardens_protocol::tally::{
    Abstain, ExclusionReport, ExclusionSet, FinalManifest, LoggedPackage, PartialResult,
    accumulate, select_counted,
};
use wardens_protocol::wire::{ErrorCode, WardenToHub, decode, encode, hex32};
use zeroize::Zeroizing;

use crate::error::NodeError;
use crate::hub_api::HubApi;
use crate::store::{self, Binding, OutputKind, Status, StoreError};
use crate::{Core, Node, Outcome, blocking, open_one};

fn conflicting(detail: &str) -> NodeError {
    NodeError::refused(ErrorCode::ConflictingTallyInput, detail)
}

/// D7.8 rule 3, the only call site of `store::publish_once`: refuses when halted, returns an
/// existing output unchanged without calling `sign`, otherwise signs, inserts and commits.
fn publish(
    core: &Core,
    eid: &ElectionId,
    kind: OutputKind,
    sign: impl FnOnce() -> Result<WardenToHub, StoreError>,
) -> Result<Vec<u8>, NodeError> {
    core.with_db(|c| store::publish_once(c, eid, kind, sign))
}

/// Re-opens every counted package (D8: shares are recomputed, never stored) and sums the
/// shares. `None` if a package is missing or no longer opens: the caller then abstains.
/// The sums stay in zeroizing memory until the caller drops them.
fn reopen_sum(
    core: &Core,
    eid: &ElectionId,
    params: &ElectionParams,
    index: u8,
    counted: &[LoggedPackage],
) -> Result<Option<Zeroizing<Vec<Fp>>>, NodeError> {
    let seed = core
        .secrets
        .read_seed(eid)?
        .ok_or_else(|| NodeError::refused(ErrorCode::InvalidState, "seed already destroyed"))?;
    let dk = KemDecapsKey::from_seed(&seed);
    drop(seed);
    // Zeroized on every exit: a sum over a strict prefix of `C` must not linger (D7.8).
    let mut sums = Zeroizing::new(vec![Fp::ZERO; usize::from(params.num_fields)]);
    for p in counted {
        let (n, pos) = (p.batch_no, p.position);
        let Some(bytes) = core.with_db(|c| store::package_bytes(c, eid, n, pos))? else {
            return Ok(None);
        };
        let Some(shares) = open_one(params, index, &dk, &bytes) else {
            return Ok(None);
        };
        accumulate(&mut sums, &shares);
    }
    Ok(Some(sums))
}

impl<A: HubApi> Node<A> {
    /// Brings the local committed log to the manifest (catching up if needed) and checks
    /// `count == batch_count` and `head == manifest_head` (D7.2).
    async fn ensure_at_manifest(
        &self,
        eid: ElectionId,
        batch_count: u32,
        manifest_head: Digest,
    ) -> Result<(), NodeError> {
        let at = |this: &Self| {
            let core = this.core.clone();
            async move {
                core.db(move |c| {
                    let Some(g) = store::election(c, &eid)?.and_then(|r| r.genesis) else {
                        return Ok(false);
                    };
                    Ok(store::committed_count_and_head(c, &eid, &g)?
                        == (batch_count, manifest_head))
                })
                .await
            }
        };
        if at(self).await? {
            return Ok(());
        }
        self.catch_up(&eid).await?;
        if at(self).await? {
            return Ok(());
        }
        tracing::error!(election = %hex32(&eid), "local log does not match the final manifest");
        Err(NodeError::refused(
            ErrorCode::Conflict,
            "local log does not match the final manifest",
        ))
    }

    /// Opens every package still without a status, after the background opens are done.
    async fn open_all(&self, eid: ElectionId) -> Result<(), NodeError> {
        self.idle().await;
        let core = self.core.clone();
        blocking(move || core.open_unopened(&eid, None)).await
    }

    pub(crate) async fn on_tally_start(&self, m: &FinalManifest) -> Result<Outcome, NodeError> {
        let eid = m.election_id;
        let manifest = m.clone();
        let (row, binding) = self
            .core
            .db(move |c| {
                let Some(row) = store::election(c, &eid)? else {
                    return Ok(None);
                };
                if row.halted {
                    return Ok(Some((row, Binding::Conflict)));
                }
                // D7.8 rule 2: the first TallyStart binds the manifest.
                let b = store::bind_manifest(c, &manifest)?;
                if b != Binding::Conflict {
                    store::set_closing_seen(c, &eid)?;
                    if matches!(
                        row.hub_state,
                        ElectionState::KeyCeremony | ElectionState::Ready
                    ) {
                        store::set_hub_state(c, &eid, ElectionState::Closing)?;
                    }
                }
                Ok(Some((row, b)))
            })
            .await?
            .ok_or_else(|| NodeError::refused(ErrorCode::NotFound, "unknown election"))?;
        if binding == Binding::Conflict {
            return Err(conflicting(
                "manifest differs from the bound one; election halted",
            ));
        }
        if let Some(bytes) = self.core.db(move |c| store::stored_report(c, &eid)).await? {
            return Ok(Outcome::Reply(decode(&bytes)?));
        }
        self.ensure_at_manifest(eid, m.batch_count, m.manifest_head)
            .await?;
        self.open_all(eid).await?;
        let core = self.core.clone();
        let head = m.manifest_head;
        let index = row.my_index;
        let bytes = blocking(move || {
            let bad = core.with_db(|c| store::bad_digests(c, &eid))?;
            let r = ExclusionReport::create(eid, index, head, bad, &core.sk, &mut os_rng())?;
            let msg = encode(&WardenToHub::ExclusionReport(r))?;
            core.with_db(|c| store::store_report(c, &eid, &msg))
        })
        .await?;
        tracing::info!(election = %hex32(&eid), "exclusion report stored");
        Ok(Outcome::Reply(decode(&bytes)?))
    }

    pub(crate) async fn on_exclusion_set(&self, set: &ExclusionSet) -> Result<Outcome, NodeError> {
        let eid = set.election_id;
        let row = self
            .core
            .db(move |c| store::election(c, &eid))
            .await?
            .ok_or_else(|| NodeError::refused(ErrorCode::NotFound, "unknown election"))?;
        set.check()
            .map_err(|e| NodeError::refused(ErrorCode::BadRequest, e.to_string()))?;
        let s = set.clone();
        let bound = self
            .core
            .db(move |c| {
                // Preflight F9: without a bound manifest the set is refused and binds nothing.
                let Some(manifest) = store::bound_manifest(c, &eid)? else {
                    return Ok(None);
                };
                if store::is_halted(c, &eid)? {
                    return Ok(Some((manifest, Binding::Conflict)));
                }
                let b = store::bind_exclusion(c, &s)?;
                if b != Binding::Conflict && row.hub_state != ElectionState::Tallying {
                    store::set_hub_state(c, &eid, ElectionState::Tallying)?;
                }
                Ok(Some((manifest, b)))
            })
            .await?;
        let Some(((batch_count, _), binding)) = bound else {
            return Err(NodeError::refused(
                ErrorCode::InvalidState,
                "no manifest bound; exclusion set refused",
            ));
        };
        if binding == Binding::Conflict {
            return Err(conflicting(
                "exclusion set differs from the bound one; election halted",
            ));
        }
        if let Some(bytes) = self.core.db(move |c| store::stored_output(c, &eid)).await? {
            return Ok(Outcome::Reply(decode(&bytes)?));
        }
        let (manifest_head, exclusion_digest, excluded) = self
            .core
            .db(move |c| store::bound_tally_inputs(c, &eid))
            .await?
            .ok_or(NodeError::Store(StoreError::Corrupt("bound tally inputs")))?;
        self.ensure_at_manifest(eid, batch_count, manifest_head)
            .await?;
        self.open_all(eid).await?;

        let core = self.core.clone();
        let params = row.params.clone();
        let index = row.my_index;
        let bytes = blocking(move || {
            let t = Instant::now();
            let log = core.with_db(|c| store::logged_packages(c, &eid))?;
            let statuses: HashMap<(u32, u32), Option<Status>> = log
                .iter()
                .map(|(p, s)| ((p.batch_no, p.position), *s))
                .collect();
            let packages: Vec<LoggedPackage> = log.into_iter().map(|(p, _)| p).collect();
            let x: BTreeSet<Digest> = excluded.into_iter().collect();
            let counted = select_counted(&packages, &x);
            // D7.5 sit-out rule: any counted package not `ok` here (bad, unopened or missing).
            let all_ok = counted
                .iter()
                .all(|p| statuses.get(&(p.batch_no, p.position)) == Some(&Some(Status::Ok)));
            let sums = if all_ok {
                let sums = reopen_sum(&core, &eid, &params, index, &counted)?;
                if sums.is_none() {
                    tracing::error!(election = %hex32(&eid), "a counted ok package no longer opens; abstaining");
                }
                sums
            } else {
                None
            };
            let bytes = match sums {
                None => publish(&core, &eid, OutputKind::Abstain, || {
                    Abstain::create(
                        eid,
                        index,
                        manifest_head,
                        exclusion_digest,
                        &core.sk,
                        &mut os_rng(),
                    )
                    .map(WardenToHub::Abstain)
                    .map_err(|e| StoreError::Sign(e.to_string()))
                })?,
                #[allow(unused_mut)]
                Some(mut sums) => {
                    #[cfg(feature = "test-hooks")]
                    if core.hooks.tamper_partial
                        && let Some(s0) = sums.first_mut()
                    {
                        *s0 += Fp::from(1u8);
                    }
                    publish(&core, &eid, OutputKind::Partial, || {
                        PartialResult::create(
                            eid,
                            index,
                            manifest_head,
                            exclusion_digest,
                            &sums,
                            &core.sk,
                            &mut os_rng(),
                        )
                        .map(WardenToHub::PartialResult)
                        .map_err(|e| StoreError::Sign(e.to_string()))
                    })?
                }
            };
            core.metrics.tallied(t.elapsed());
            Ok(bytes)
        })
        .await?;
        #[cfg(feature = "test-hooks")]
        if self
            .core
            .crash_at(crate::hooks::NodeCrashPoint::AfterOutputCommit)
        {
            return Ok(Outcome::Silent);
        }
        tracing::info!(election = %hex32(&eid), "tally output published");
        Ok(Outcome::Reply(decode(&bytes)?))
    }
}
