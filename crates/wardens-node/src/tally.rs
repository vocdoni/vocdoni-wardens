//! D7.2 exclusion report, D7.5 sit-out rule and partial sums, D7.8 publish-once, and the
//! verified-mode Ready with its complaints, freeze ack and proven partial (README "Verified
//! tally").
//!
//! [`publish`] holds the crate's single call of `store::publish_once`: the signed output is
//! committed before the caller gets the bytes, and the stored bytes are what is sent, unchanged,
//! on every later request, reconnect or restart.
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Arc;
use std::time::Instant;

use futures_util::StreamExt;
use wardens_crypto::{Digest, Fp, KemDecapsKey, SharedKey, os_rng};
use wardens_protocol::ElectionId;
use wardens_protocol::complaint::{Ready, ReadyEntry, ReadyProgress, check_entry};
use wardens_protocol::freeze::{
    Freeze, FreezeAck, FreezeCertificate, FreezeContext, FreezeRequest, counted_set_digest,
};
use wardens_protocol::package::{open_share_keyed, parse_package};
use wardens_protocol::state::ElectionState;
use wardens_protocol::tally::{
    Abstain, ExclusionReport, ExclusionSet, FinalManifest, LoggedPackage, PartialResult,
    accumulate, final_digests, select_counted,
};
use wardens_protocol::tally_proof::{TallyEntry, TallyProver};
use wardens_protocol::wire::{
    ErrorCode, FreezeSummary, MAX_TALLY_PROOF_BYTES, WardenToHub, decode, encode, hex32,
};
use zeroize::Zeroizing;

use crate::budget::TALLY_PROOF_WEIGHT;
use crate::error::NodeError;
use crate::hub_api::HubApi;
use crate::store::{self, Binding, ElectionRow, OutputKind, Status, StoreError};
use crate::{Core, Node, Outcome, blocking, locked, now_secs};

/// Complaint proofs fetched and checked at once while checking a freeze request.
const COMPLAINT_CHECKS: usize = 4;

/// Seconds a warden's clock may run behind the hub's: without the organizer's signature it
/// accepts a close from `params.end - CLOSE_SKEW` on, so the hub can close at most this early.
pub const CLOSE_SKEW: u64 = 60;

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

/// Private and public inputs of a tally proof, one per counted package in order.
#[derive(Default)]
struct Witness {
    entries: Vec<TallyEntry>,
    keys: Vec<SharedKey>,
}

/// Re-opens every counted package (D8: shares are recomputed, never stored) and sums the
/// shares, filling `witness` if given. `None` if a package is missing or no longer opens: the
/// caller then abstains. The sums stay in zeroizing memory until the caller drops them.
fn reopen_sum(
    core: &Core,
    row: &ElectionRow,
    counted: &[LoggedPackage],
    mut witness: Option<&mut Witness>,
) -> Result<Option<Zeroizing<Vec<Fp>>>, NodeError> {
    let (eid, params, index) = (&row.election_id, &row.params, row.my_index);
    let seed = core
        .load_seed(row)?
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
        let Ok(pkg) = parse_package(params, &bytes) else {
            return Ok(None);
        };
        let Ok((shares, key)) = open_share_keyed(params, index, &dk, &pkg) else {
            return Ok(None);
        };
        accumulate(&mut sums, &shares);
        if let Some(w) = witness.as_deref_mut() {
            let Some(entry) = TallyEntry::from_package(params, index, &pkg) else {
                return Ok(None);
            };
            w.entries.push(entry);
            w.keys.push(key);
        }
    }
    Ok(Some(sums))
}

/// The tally inputs of one publication; `proving` is set in verified elections.
struct TallyInputs {
    manifest_head: Digest,
    exclusion_digest: Digest,
    excluded: Vec<Digest>,
    proving: Option<(Arc<dyn TallyProver>, Digest)>,
}

/// D7.5 over the counted set, then D7.8 publish-once: a partial sum (proven in a verified
/// election) if every counted package opens here, else an abstain. Runs on the blocking pool.
fn tally_and_publish(
    core: &Core,
    row: &ElectionRow,
    inputs: TallyInputs,
) -> Result<Vec<u8>, NodeError> {
    let (eid, index) = (row.election_id, row.my_index);
    let TallyInputs {
        manifest_head,
        exclusion_digest,
        excluded,
        proving,
    } = inputs;
    let t = Instant::now();
    let log = core.with_db(|c| store::logged_packages(c, &eid))?;
    let statuses: HashMap<(u32, u32), Option<Status>> = log
        .iter()
        .map(|(p, s)| ((p.batch_no, p.position), *s))
        .collect();
    let packages: Vec<LoggedPackage> = log.into_iter().map(|(p, _)| p).collect();
    let x: BTreeSet<Digest> = excluded.into_iter().collect();
    let counted = select_counted(&packages, &x);
    if let Some((_, acked)) = &proving
        && counted_set_digest(&eid, &counted) != *acked
    {
        return Err(NodeError::Verify(
            "local counted set differs from the acked freeze".into(),
        ));
    }
    // D7.5 sit-out rule: any counted package not `ok` here (bad, unopened or missing).
    let all_ok = counted
        .iter()
        .all(|p| statuses.get(&(p.batch_no, p.position)) == Some(&Some(Status::Ok)));
    let mut witness = proving.as_ref().map(|_| Witness::default());
    let sums = if all_ok {
        let sums = reopen_sum(core, row, &counted, witness.as_mut())?;
        if sums.is_none() {
            tracing::error!(election = %hex32(&eid), "a counted ok package no longer opens; abstaining");
        }
        sums
    } else {
        None
    };
    let bytes = match sums {
        None => publish(core, &eid, OutputKind::Abstain, || {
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
            match (proving, witness) {
                (Some((prover, csd)), Some(w)) => {
                    let slots = core.budget.acquire(TALLY_PROOF_WEIGHT);
                    let proof = prover
                        .prove(&row.params, index, &csd, &w.entries, &w.keys, &sums)
                        .map_err(|e| NodeError::refused(ErrorCode::Internal, e.to_string()))?;
                    drop(slots);
                    drop(w);
                    if proof.len() > MAX_TALLY_PROOF_BYTES {
                        return Err(NodeError::refused(
                            ErrorCode::Internal,
                            "tally proof over MAX_TALLY_PROOF_BYTES; publishing nothing",
                        ));
                    }
                    publish(core, &eid, OutputKind::Partial, || {
                        PartialResult::create_proven(
                            eid,
                            index,
                            manifest_head,
                            exclusion_digest,
                            csd,
                            &proof,
                            &sums,
                            &core.sk,
                            &mut os_rng(),
                        )
                        .map(|partial| WardenToHub::ProvenPartial {
                            partial,
                            proof: proof.clone(),
                        })
                        .map_err(|e| StoreError::Sign(e.to_string()))
                    })?
                }
                _ => publish(core, &eid, OutputKind::Partial, || {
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
                })?,
            }
        }
    };
    core.metrics.tallied(t.elapsed());
    Ok(bytes)
}

/// Verified close (spec C2): the warden's Ready over every final package of the manifest log it
/// cannot open, from the complaints proved in the background. While some are still missing it
/// returns a `Progress` instead and keeps the prover going. Superseded packages are never listed.
fn ready_or_progress(
    core: &Arc<Core>,
    row: &ElectionRow,
    manifest: &FinalManifest,
) -> Result<WardenToHub, NodeError> {
    let (eid, index) = (row.election_id, row.my_index);
    let log = core.with_db(|c| store::logged_packages(c, &eid))?;
    let packages: Vec<LoggedPackage> = log.iter().map(|(p, _)| *p).collect();
    let finals = final_digests(&packages);
    #[allow(unused_mut)]
    let mut unopenable: BTreeMap<Digest, LoggedPackage> = log
        .iter()
        .filter(|(p, s)| finals.contains(&p.digest) && *s == Some(Status::BadTransport))
        .map(|(p, _)| (p.digest, *p))
        .collect();
    #[cfg(feature = "test-hooks")]
    if core.hooks.list_openable
        && let Some((p, _)) = log.iter().find(|(p, _)| finals.contains(&p.digest))
    {
        unopenable.insert(p.digest, *p);
    }
    let rows: Vec<_> = unopenable
        .values()
        .map(|p| (p.batch_no, p.position, p.digest))
        .collect();
    core.with_db(|c| store::queue_complaints(c, &eid, &rows))?;
    let mut entries = Vec::with_capacity(unopenable.len());
    let mut missing = 0u32;
    for d in unopenable.keys() {
        // The stored digest: no proof is read or hashed here (it runs on every progress tick).
        match core.with_db(|c| store::complaint_proof_digest(c, &eid, d))? {
            Some(proof_digest) => entries.push(ReadyEntry {
                digest: *d,
                proof_digest,
            }),
            None => missing += 1,
        }
    }
    if missing > 0 {
        if core.complaint_prover.is_none() {
            return Err(NodeError::refused(
                ErrorCode::InvalidState,
                "no complaint prover configured; no Ready",
            ));
        }
        locked(&core.proving_at_close).insert(eid);
        core.kick_prover(eid);
        return Ok(WardenToHub::Progress(ReadyProgress {
            election_id: eid,
            index,
            manifest_head: manifest.manifest_head,
            remaining: missing,
        }));
    }
    // Kept in `proving_at_close` until the hub holds every listed complaint (`missing_uploads`).
    if entries.is_empty() {
        locked(&core.proving_at_close).remove(&eid);
    }
    let ready = Ready::create(manifest, index, entries, &core.sk, &mut os_rng())?;
    Ok(WardenToHub::Ready(ready))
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

    /// Accepts the close of `m`'s election once (D7.8 rule 2): only with the organizer's close
    /// signature or from `params.end - CLOSE_SKEW` on, and only for a manifest this warden's
    /// log reaches, so a refused request binds nothing. A later different manifest halts.
    async fn accept_close(
        &self,
        m: &FinalManifest,
        close_sig: Option<&[u8]>,
    ) -> Result<ElectionRow, NodeError> {
        let eid = m.election_id;
        let (row, bound) = self
            .core
            .db(move |c| {
                let Some(row) = store::election(c, &eid)? else {
                    return Ok(None);
                };
                Ok(Some((row, store::bound_manifest(c, &eid)?.is_some())))
            })
            .await?
            .ok_or_else(|| NodeError::refused(ErrorCode::NotFound, "unknown election"))?;
        if row.halted {
            return Err(conflicting(
                "manifest differs from the bound one; election halted",
            ));
        }
        if !bound {
            let (params, sig) = (row.params.clone(), close_sig.map(<[u8]>::to_vec));
            let signed =
                blocking(move || Ok(sig.is_some_and(|s| params.verify_close_sig(&s).is_ok())))
                    .await?;
            if !signed && now_secs().saturating_add(CLOSE_SKEW) < row.end_time {
                return Err(NodeError::refused(
                    ErrorCode::InvalidState,
                    "close before end without the organizer's signature; nothing bound",
                ));
            }
            self.ensure_at_manifest(eid, m.batch_count, m.manifest_head)
                .await?;
        }
        let (manifest, hub_state) = (m.clone(), row.hub_state);
        let binding = self
            .core
            .db(move |c| {
                // Rechecked under the DB lock, so no commit lands between the check and the bind.
                let at = store::election(c, &eid)?
                    .and_then(|r| r.genesis)
                    .map(|g| store::committed_count_and_head(c, &eid, &g))
                    .transpose()?;
                if store::bound_manifest(c, &eid)?.is_none()
                    && at != Some((manifest.batch_count, manifest.manifest_head))
                {
                    return Ok(None);
                }
                let b = store::bind_manifest(c, &manifest)?;
                if b != Binding::Conflict {
                    store::set_closing_seen(c, &eid)?;
                    if matches!(hub_state, ElectionState::KeyCeremony | ElectionState::Ready) {
                        store::set_hub_state(c, &eid, ElectionState::Closing)?;
                    }
                }
                Ok(Some(b))
            })
            .await?;
        match binding {
            None => Err(NodeError::refused(
                ErrorCode::Conflict,
                "local log does not match the final manifest; nothing bound",
            )),
            Some(Binding::Conflict) => Err(conflicting(
                "manifest differs from the bound one; election halted",
            )),
            Some(_) => Ok(row),
        }
    }

    pub(crate) async fn on_tally_start(
        &self,
        m: &FinalManifest,
        close_sig: Option<&[u8]>,
    ) -> Result<Outcome, NodeError> {
        let eid = m.election_id;
        let row = self.accept_close(m, close_sig).await?;
        if let Some(bytes) = self.core.db(move |c| store::stored_report(c, &eid)).await? {
            return Ok(Outcome::Reply(decode(&bytes)?));
        }
        self.ensure_at_manifest(eid, m.batch_count, m.manifest_head)
            .await?;
        self.open_all(eid).await?;
        let core = self.core.clone();
        let manifest = m.clone();
        let msg = blocking(move || {
            let msg = if row.params.verified() {
                ready_or_progress(&core, &row, &manifest)?
            } else {
                let bad = core.with_db(|c| store::bad_digests(c, &eid))?;
                let (head, index) = (manifest.manifest_head, row.my_index);
                let r = ExclusionReport::create(eid, index, head, bad, &core.sk, &mut os_rng())?;
                WardenToHub::ExclusionReport(r)
            };
            // Progress is not stored: the next call reports the count then.
            if matches!(msg, WardenToHub::Progress(_)) {
                return Ok(msg);
            }
            let bytes = core.with_db(|c| store::store_report(c, &eid, &encode(&msg)?))?;
            tracing::info!(election = %hex32(&eid), "Ready or exclusion report stored");
            Ok(decode(&bytes)?)
        })
        .await?;
        Ok(Outcome::Reply(msg))
    }

    pub(crate) async fn on_exclusion_set(&self, set: &ExclusionSet) -> Result<Outcome, NodeError> {
        let eid = set.election_id;
        let row = self
            .core
            .db(move |c| store::election(c, &eid))
            .await?
            .ok_or_else(|| NodeError::refused(ErrorCode::NotFound, "unknown election"))?;
        if row.params.verified() {
            return Err(NodeError::refused(
                ErrorCode::InvalidState,
                "a verified election tallies only under a freeze certificate",
            ));
        }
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
        let inputs = TallyInputs {
            manifest_head,
            exclusion_digest,
            excluded,
            proving: None,
        };
        let bytes = blocking(move || tally_and_publish(&core, &row, inputs)).await?;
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

    async fn verified_row(&self, eid: ElectionId) -> Result<ElectionRow, NodeError> {
        let row = self
            .core
            .db(move |c| store::election(c, &eid))
            .await?
            .ok_or_else(|| NodeError::refused(ErrorCode::NotFound, "unknown election"))?;
        if !row.params.verified() {
            return Err(NodeError::refused(
                ErrorCode::InvalidState,
                "not a verified election",
            ));
        }
        Ok(row)
    }

    /// The committee's `ek`s from the hub's key set, verified against the trusted list and
    /// bound to this warden's genesis.
    async fn verified_eks(&self, row: &ElectionRow) -> Result<Vec<Vec<u8>>, NodeError> {
        let info = self.api.election(&row.election_id).await?;
        let ks = info
            .key_set
            .ok_or_else(|| NodeError::Verify("hub serves no key set".into()))?;
        let (core, row) = (self.core.clone(), row.clone());
        blocking(move || {
            let vks = ks
                .verify(&core.trusted, None)
                .map_err(|e| NodeError::Verify(format!("key set: {e}")))?;
            if ks.params != row.params || Some(vks.genesis) != row.genesis {
                return Err(NodeError::Verify(
                    "hub key set differs from this warden's election".into(),
                ));
            }
            Ok(ks.keys.into_iter().map(|k| k.ek).collect())
        })
        .await
    }

    /// Verified elections: the complaints this warden's stored Ready lists that the hub does not
    /// hold yet (all of them while the hub has no Ready of this warden).
    pub(crate) async fn missing_uploads(&self, eid: &ElectionId) -> Result<Vec<Digest>, NodeError> {
        let id = *eid;
        let Some(bytes) = self.core.db(move |c| store::stored_report(c, &id)).await? else {
            return Ok(Vec::new());
        };
        let WardenToHub::Ready(ready) = decode(&bytes)? else {
            return Ok(Vec::new());
        };
        if ready.unopenable.is_empty() {
            return Ok(Vec::new());
        }
        let status = self.api.ready_status(eid, ready.index).await?;
        if status.complete {
            locked(&self.core.proving_at_close).remove(eid);
            return Ok(Vec::new());
        }
        locked(&self.core.proving_at_close).insert(*eid);
        Ok(if status.stored {
            status.missing
        } else {
            ready.digests().copied().collect()
        })
    }

    /// Proved complaints the hub has not accepted yet, uploaded during voting too.
    pub(crate) async fn unsent_complaints(
        &self,
        eid: &ElectionId,
        limit: u32,
    ) -> Result<Vec<Digest>, NodeError> {
        let id = *eid;
        self.core
            .db(move |c| store::pending_uploads(c, &id, limit))
            .await
    }

    /// The hub accepted this complaint, or (`obsolete`) does not need it.
    pub(crate) async fn complaint_uploaded(
        &self,
        eid: &ElectionId,
        digest: Digest,
        obsolete: bool,
    ) -> Result<(), NodeError> {
        let id = *eid;
        self.core
            .db(move |c| store::mark_uploaded(c, &id, &digest, obsolete))
            .await
    }

    /// The upload of this warden's stored complaint against `digest`.
    pub(crate) async fn complaint_message(
        &self,
        eid: &ElectionId,
        digest: Digest,
    ) -> Result<Option<WardenToHub>, NodeError> {
        let id = *eid;
        let found = self
            .core
            .db(move |c| {
                let index = store::election(c, &id)?.map(|r| r.my_index);
                Ok((index, store::complaint_proof(c, &id, &digest)?))
            })
            .await?;
        Ok(match found {
            (Some(index), Some(proof)) => Some(WardenToHub::Complaint {
                election_id: id,
                index,
                digest,
                proof,
            }),
            _ => None,
        })
    }

    /// The hub's freeze request: its summary and each Ready fetched on its own.
    pub(crate) async fn fetch_freeze_request(
        &self,
        eid: &ElectionId,
        summary: FreezeSummary,
    ) -> Result<FreezeRequest, NodeError> {
        let mut readys = Vec::with_capacity(summary.ready_indices.len());
        for &i in &summary.ready_indices {
            readys.push(self.api.ready(eid, i).await?.ready);
        }
        summary
            .with_readys(readys)
            .ok_or_else(|| NodeError::Verify("hub served Ready messages of other indices".into()))
    }

    /// Checks `req` against this warden's own log (already at the manifest) and the verified
    /// key set, then every complaint: fetched from the hub, checked and dropped one at a time, a
    /// few in parallel (already checked ones are skipped). Returns the freeze and whether every
    /// counted package opens here.
    async fn check_freeze_request(
        &self,
        row: &ElectionRow,
        req: &FreezeRequest,
    ) -> Result<(Freeze, bool), NodeError> {
        let eid = row.election_id;
        let eks = Arc::new(self.verified_eks(row).await?);
        let core = self.core.clone();
        let (r, params) = (req.clone(), row.params.clone());
        let (freeze, opens) = blocking(move || {
            let log = core.with_db(|c| store::logged_packages(c, &eid))?;
            let packages: Vec<LoggedPackage> = log.iter().map(|(p, _)| *p).collect();
            let cx = FreezeContext {
                params: &params,
                trusted: &core.trusted,
                log: &packages,
            };
            let freeze = r.check_lists(&cx).map_err(|e| {
                NodeError::refused(ErrorCode::BadRequest, format!("freeze request: {e}"))
            })?;
            let statuses: HashMap<(u32, u32), Option<Status>> = log
                .iter()
                .map(|(p, s)| ((p.batch_no, p.position), *s))
                .collect();
            let opens = select_counted(&packages, &r.set.as_set())
                .iter()
                .all(|p| statuses.get(&(p.batch_no, p.position)) == Some(&Some(Status::Ok)));
            Ok((freeze, opens))
        })
        .await?;
        // One valid complaint per excluded package is enough (the hub checked every one and
        // refused any warden with a bad one); this warden's own listings need none.
        let own: BTreeSet<Digest> = req
            .readys
            .iter()
            .filter(|r| r.index == row.my_index)
            .flat_map(|r| r.digests().copied())
            .collect();
        let todo: Vec<(Digest, Vec<(u8, ReadyEntry)>)> = req
            .set
            .excluded
            .iter()
            .filter(|d| !own.contains(*d))
            .map(|d| {
                let listings = req
                    .readys
                    .iter()
                    .filter_map(|r| r.entry(d).map(|e| (r.index, *e)))
                    .collect();
                (*d, listings)
            })
            .collect();
        let mut checks = futures_util::stream::iter(todo)
            .map(|(d, listings)| {
                let (eks, params) = (eks.clone(), row.params.clone());
                async move {
                    let mut last = None;
                    for (i, e) in listings {
                        let key = (eid, i, e.digest, e.proof_digest);
                        if locked(&self.core.checked_complaints).contains(&key) {
                            return Ok(());
                        }
                        let proof = match self.api.complaint(&eid, i, &e.digest).await {
                            Ok(p) => p,
                            Err(err) => {
                                last = Some(err.to_string());
                                continue;
                            }
                        };
                        let (core, eks, params) = (self.core.clone(), eks.clone(), params.clone());
                        let r = blocking(move || {
                            let bytes = core
                                .with_db(|c| {
                                    store::committed_package_by_digest(c, &eid, &e.digest)
                                })?
                                .ok_or_else(|| NodeError::Verify("not in this log".into()))?;
                            let pkg = parse_package(&params, &bytes)
                                .map_err(|x| NodeError::Verify(x.to_string()))?;
                            let ek = usize::from(i)
                                .checked_sub(1)
                                .and_then(|k| eks.get(k))
                                .ok_or_else(|| NodeError::Verify("index".into()))?;
                            let verifier = core.complaint_verifier.as_deref();
                            check_entry(&params, i, &e, ek, &pkg, &proof, verifier)
                                .map_err(|x| NodeError::Verify(x.to_string()))?;
                            locked(&core.checked_complaints).insert(key);
                            Ok(())
                        })
                        .await;
                        match r {
                            Ok(()) => return Ok(()),
                            Err(err) => last = Some(err.to_string()),
                        }
                    }
                    Err(NodeError::refused(
                        ErrorCode::BadRequest,
                        format!(
                            "freeze request: no valid complaint for excluded package {}: {}",
                            hex32(&d),
                            last.unwrap_or_else(|| "none listed".into())
                        ),
                    ))
                }
            })
            .buffer_unordered(COMPLAINT_CHECKS);
        while let Some(r) = checks.next().await {
            r?;
        }
        Ok((freeze, opens))
    }

    /// `TallyStart` before a freeze check. A refused close or a manifest conflict stops; a failed
    /// Ready (no prover, a proving error) does not: this warden can still check, ack or abstain.
    async fn tally_start_for_freeze(&self, m: &FinalManifest) -> Result<(), NodeError> {
        self.accept_close(m, None).await?;
        match self.on_tally_start(m, None).await {
            Ok(_) => Ok(()),
            Err(NodeError::Stopped) => Err(NodeError::Stopped),
            Err(e) if e.code() == ErrorCode::ConflictingTallyInput => Err(e),
            Err(e) => {
                tracing::warn!(election = %hex32(&m.election_id), error = %e, "no Ready sent; checking the freeze anyway");
                Ok(())
            }
        }
    }

    /// Binds the exclusion set of a checked freeze; a different one halts the election.
    async fn bind_verified_exclusion(&self, set: &ExclusionSet) -> Result<(), NodeError> {
        let (eid, set) = (set.election_id, set.clone());
        let binding = self
            .core
            .db(move |c| {
                let b = store::bind_exclusion(c, &set)?;
                if b != Binding::Conflict {
                    store::set_hub_state(c, &eid, ElectionState::Tallying)?;
                }
                Ok(b)
            })
            .await?;
        if binding == Binding::Conflict {
            return Err(conflicting(
                "exclusion set differs from the bound one; election halted",
            ));
        }
        Ok(())
    }

    /// Checks the freeze (Ready quorum, complaints, union, counted set) against this warden's
    /// own log and keys, then acks it once, and only if every counted package opens here. A
    /// different freeze later halts the election (`ConflictingTallyInput`).
    pub(crate) async fn on_freeze_request(
        &self,
        req: &FreezeRequest,
    ) -> Result<Outcome, NodeError> {
        let m = &req.manifest;
        let eid = m.election_id;
        let row = self.verified_row(eid).await?;
        // Binds the manifest as `TallyStart` does (a different one halts) and stores our Ready.
        self.tally_start_for_freeze(m).await?;
        self.ensure_at_manifest(eid, m.batch_count, m.manifest_head)
            .await?;
        self.open_all(eid).await?;
        let (freeze, opens) = self.check_freeze_request(&row, req).await?;
        // Every certificate signer can then sum, so r acks give r sums (spec C2).
        if !opens {
            return Err(NodeError::refused(
                ErrorCode::InvalidState,
                "a counted package does not open here; no ack (the certificate gets an abstain)",
            ));
        }
        #[cfg(feature = "test-hooks")]
        if self.core.hooks.withhold_freeze_ack {
            return Ok(Outcome::Silent);
        }
        self.bind_verified_exclusion(&req.set).await?;
        let core = self.core.clone();
        let index = row.my_index;
        let (binding, bytes) = blocking(move || {
            core.with_db(|c| {
                store::bind_freeze(c, &freeze, || {
                    FreezeAck::create(freeze.clone(), index, &core.sk, &mut os_rng())
                        .map(WardenToHub::FreezeAck)
                        .map_err(|e| StoreError::Sign(e.to_string()))
                })
            })
        })
        .await?;
        if binding == Binding::Conflict {
            return Err(conflicting(
                "freeze differs from the acked one; election halted",
            ));
        }
        if binding == Binding::Fresh {
            tracing::info!(election = %hex32(&eid), "freeze acked");
        }
        Ok(Outcome::Reply(decode(&bytes)?))
    }

    /// Publishes the proven partial sum or abstain only under a quorum certificate over the
    /// freeze this warden acked, or, without an ack, over the hub's freeze request once this
    /// warden has checked it. Without a tally prover nothing is published; with an empty
    /// counted set nothing is needed.
    pub(crate) async fn on_freeze_certificate(
        &self,
        cert: &FreezeCertificate,
    ) -> Result<Outcome, NodeError> {
        let eid = cert.freeze.election_id;
        let row = self.verified_row(eid).await?;
        if row.halted {
            return Err(conflicting("election halted; publishing nothing"));
        }
        let core = self.core.clone();
        let (c2, params) = (cert.clone(), row.params.clone());
        blocking(move || {
            c2.verify(&params, &core.trusted).map_err(|e| {
                NodeError::refused(ErrorCode::BadRequest, format!("freeze certificate: {e}"))
            })
        })
        .await?;
        let acked = self.core.db(move |c| store::acked_freeze(c, &eid)).await?;
        match acked {
            Some(a) if a != cert.freeze => {
                return Err(conflicting("certificate is over another freeze"));
            }
            Some(_) => {}
            None => {
                let summary = self.api.freeze(&eid).await?.summary.ok_or_else(|| {
                    NodeError::refused(ErrorCode::InvalidState, "no freeze request to check")
                })?;
                if summary.counted_set_digest != cert.freeze.counted_set_digest
                    || summary.set.exclusion_digest != cert.freeze.exclusion_digest
                {
                    return Err(NodeError::refused(
                        ErrorCode::BadRequest,
                        "certificate is not over the hub's freeze request",
                    ));
                }
                let req = self.fetch_freeze_request(&eid, summary).await?;
                if req.freeze() != cert.freeze {
                    return Err(NodeError::refused(
                        ErrorCode::BadRequest,
                        "certificate is not over the hub's freeze request",
                    ));
                }
                let m = &req.manifest;
                self.tally_start_for_freeze(m).await?;
                self.ensure_at_manifest(eid, m.batch_count, m.manifest_head)
                    .await?;
                self.open_all(eid).await?;
                self.check_freeze_request(&row, &req).await?;
                self.bind_verified_exclusion(&req.set).await?;
            }
        }
        if let Some(bytes) = self.core.db(move |c| store::stored_output(c, &eid)).await? {
            return Ok(Outcome::Reply(decode(&bytes)?));
        }
        let freeze = &cert.freeze;
        if freeze.counted_set_digest == counted_set_digest(&eid, &[]) {
            return Ok(Outcome::Silent);
        }
        let prover = self.core.tally_prover.clone().ok_or_else(|| {
            tracing::error!(election = %hex32(&eid), "no tally prover configured; publishing nothing");
            NodeError::refused(
                ErrorCode::InvalidState,
                "no tally prover configured; publishing nothing",
            )
        })?;
        self.ensure_at_manifest(eid, freeze.batch_count, freeze.manifest_head)
            .await?;
        self.open_all(eid).await?;
        let (manifest_head, exclusion_digest, excluded) = self
            .core
            .db(move |c| store::bound_tally_inputs(c, &eid))
            .await?
            .ok_or(NodeError::Store(StoreError::Corrupt("bound tally inputs")))?;
        if (manifest_head, exclusion_digest) != (freeze.manifest_head, freeze.exclusion_digest) {
            return Err(NodeError::Store(StoreError::Corrupt(
                "certified freeze and bound inputs",
            )));
        }
        let core = self.core.clone();
        let inputs = TallyInputs {
            manifest_head,
            exclusion_digest,
            excluded,
            proving: Some((prover, freeze.counted_set_digest)),
        };
        let bytes = blocking(move || tally_and_publish(&core, &row, inputs)).await?;
        tracing::info!(election = %hex32(&eid), "proven tally output published");
        Ok(Outcome::Reply(decode(&bytes)?))
    }
}
