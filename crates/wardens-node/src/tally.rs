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
use wardens_crypto::{Digest, Fp, KemDecapsKey, SharedKey, flag_pad, os_rng};
use wardens_protocol::complaint::{Ready, ReadyEntry, ReadyProgress, check_entry};
use wardens_protocol::freeze::{
    Freeze, FreezeAck, FreezeCertificate, FreezeContext, FreezeRequest,
};
use wardens_protocol::package::{open_share_keyed, parse_package};
use wardens_protocol::selection::{
    SelectionEntry, SelectionOutput, SelectionStatement, flag_data_digest,
};
use wardens_protocol::state::ElectionState;
use wardens_protocol::tally::{
    Abstain, ExclusionReport, ExclusionSet, FinalManifest, LoggedPackage, PartialResult,
    accumulate, listable_digests, select_counted,
};
use wardens_protocol::tally_proof::{
    FlaggedEntry, TallyEntry, TallyProver, TallyStatement, ZeroEntry,
};
use wardens_protocol::wire::{
    ErrorCode, FreezeSummary, MAX_TALLY_PROOF_BYTES, WardenToHub, decode, encode, hex32,
};
use wardens_protocol::zero::zero_set_digest;
use wardens_protocol::{ElectionId, VoterId};
use zeroize::Zeroizing;

use crate::error::NodeError;
use crate::hub_api::HubApi;
use crate::store::{self, Binding, ElectionRow, OutputKind, Status, StoreError};
use crate::{Core, Node, Outcome, blocking, locked};

/// Complaint proofs fetched and checked at once while checking a freeze request.
const COMPLAINT_CHECKS: usize = 4;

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
/// shares. `None` if a package is missing or no longer opens: the caller then abstains. The
/// sums stay in zeroizing memory until the caller drops them.
fn reopen_sum(
    core: &Core,
    row: &ElectionRow,
    counted: &[LoggedPackage],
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
        let Ok((shares, _)) = open_share_keyed(params, index, &dk, &pkg) else {
            return Ok(None);
        };
        accumulate(&mut sums, &shares);
    }
    Ok(Some(sums))
}

/// The tally inputs of one plain publication.
struct TallyInputs {
    manifest_head: Digest,
    exclusion_digest: Digest,
    excluded: Vec<Digest>,
}

fn publish_abstain(
    core: &Core,
    row: &ElectionRow,
    manifest_head: Digest,
    exclusion_digest: Digest,
) -> Result<Vec<u8>, NodeError> {
    let (eid, index) = (row.election_id, row.my_index);
    publish(core, &eid, OutputKind::Abstain, || {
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
    })
}

/// D7.5 over the counted set, then D7.8 publish-once: a partial sum if every counted package
/// opens here, else an abstain. Runs on the blocking pool.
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
    // D7.5 sit-out rule: any counted package not `ok` here (bad, unopened or missing).
    let all_ok = counted
        .iter()
        .all(|p| statuses.get(&(p.batch_no, p.position)) == Some(&Some(Status::Ok)));
    let sums = if all_ok {
        let sums = reopen_sum(core, row, &counted)?;
        if sums.is_none() {
            tracing::error!(election = %hex32(&eid), "a counted ok package no longer opens; abstaining");
        }
        sums
    } else {
        None
    };
    let bytes = match sums {
        None => publish_abstain(core, row, manifest_head, exclusion_digest)?,
        #[allow(unused_mut)]
        Some(mut sums) => {
            #[cfg(feature = "test-hooks")]
            if core.hooks.tamper_partial
                && let Some(s0) = sums.first_mut()
            {
                *s0 += Fp::from(1u8);
            }
            publish(core, &eid, OutputKind::Partial, || {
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
}

/// The inputs of a verified tally (v2): the certified freeze, `X`, the published flags (checked
/// against the freeze) and the valid zero packages.
struct VerifiedInputs {
    freeze: Freeze,
    excluded: BTreeSet<Digest>,
    flags: SelectionOutput,
    zero_set: Vec<(u8, Digest)>,
    prover: Arc<dyn TallyProver>,
}

/// Private and public inputs of a tally proof v2.
struct VerifiedWitness {
    entries: Vec<FlaggedEntry>,
    keys: Vec<SharedKey>,
    zero_entries: Vec<ZeroEntry>,
    zero_keys: Vec<SharedKey>,
    flag_key: Zeroizing<Digest>,
    flag_tag: Digest,
}

/// Sums and witness of a verified tally, or `None` (abstain).
type VerifiedSums = Option<(Zeroizing<Vec<Fp>>, VerifiedWitness)>;

/// `S_i = sum over logged entries k outside X of (f~_{k,i} - pad_i(k)) * share_k`, plus the share
/// of every valid zero package, re-opened here (D8). `None` (abstain) if one does not open.
fn verified_sums(
    core: &Core,
    row: &ElectionRow,
    inputs: &VerifiedInputs,
) -> Result<VerifiedSums, NodeError> {
    let (eid, params, index) = (row.election_id, &row.params, row.my_index);
    let log = core.with_db(|c| store::logged_packages(c, &eid))?;
    let seed = core
        .load_seed(row)?
        .ok_or_else(|| NodeError::refused(ErrorCode::InvalidState, "seed already destroyed"))?;
    let (ct, flag_tag, _) = core
        .with_db(|c| store::flag_key(c, &eid))?
        .ok_or_else(|| NodeError::refused(ErrorCode::InvalidState, "no flag key stored"))?;
    let flag_key = wardens_protocol::ceremony::open_flag_key(params, index, &seed, &ct, &flag_tag)
        .ok_or_else(|| NodeError::Verify("stored flag key does not open".into()))?;
    let dk = KemDecapsKey::from_seed(&seed);
    drop(seed);
    let mut sums = Zeroizing::new(vec![Fp::ZERO; usize::from(params.num_fields)]);
    let mut w = VerifiedWitness {
        entries: Vec::new(),
        keys: Vec::new(),
        zero_entries: Vec::new(),
        zero_keys: Vec::new(),
        flag_key,
        flag_tag,
    };
    let open = |bytes: Option<Vec<u8>>| {
        let pkg = parse_package(params, &bytes?).ok()?;
        let (shares, key) = open_share_keyed(params, index, &dk, &pkg).ok()?;
        Some((
            TallyEntry::from_package(params, index, &pkg)?,
            pkg.nonce,
            shares,
            key,
        ))
    };
    for (k, (p, status)) in log.iter().enumerate() {
        if inputs.excluded.contains(&p.digest) {
            continue;
        }
        if *status != Some(Status::Ok) {
            return Ok(None);
        }
        let bytes = core.with_db(|c| store::package_bytes(c, &eid, p.batch_no, p.position))?;
        let Some((entry, _, shares, key)) = open(bytes) else {
            return Ok(None);
        };
        let flag = inputs
            .flags
            .flag(params.nu, k, index)
            .ok_or_else(|| NodeError::Verify("a flag is missing".into()))?;
        let weight = flag - flag_pad(index, &w.flag_key, k as u64);
        for (s, x) in sums.iter_mut().zip(shares.iter()) {
            *s += weight * *x;
        }
        let k = u32::try_from(k).map_err(|_| NodeError::Verify("log too long".into()))?;
        w.entries.push(FlaggedEntry { k, entry, flag });
        w.keys.push(key);
    }
    for (dealer, d) in &inputs.zero_set {
        let bytes = core.with_db(|c| store::zero_package_bytes(c, &eid, d))?;
        let Some((entry, nonce, shares, key)) = open(bytes) else {
            return Ok(None);
        };
        accumulate(&mut sums, &shares);
        w.zero_entries.push(ZeroEntry {
            dealer: *dealer,
            nonce,
            entry,
        });
        w.zero_keys.push(key);
    }
    Ok(Some((sums, w)))
}

/// Tally v2 then D7.8 publish-once: the proven partial sum, or an abstain if an entry outside
/// `X` or a valid zero package does not open here. Runs on the blocking pool.
fn verified_tally_and_publish(
    core: &Core,
    row: &ElectionRow,
    inputs: VerifiedInputs,
) -> Result<Vec<u8>, NodeError> {
    let (eid, index) = (row.election_id, row.my_index);
    let t = Instant::now();
    let f = &inputs.freeze;
    let bytes = match verified_sums(core, row, &inputs)? {
        None => publish_abstain(core, row, f.manifest_head, f.exclusion_digest)?,
        #[allow(unused_mut)]
        Some((mut sums, w)) => {
            #[cfg(feature = "test-hooks")]
            if core.hooks.tamper_partial
                && let Some(s0) = sums.first_mut()
            {
                *s0 += Fp::from(1u8);
            }
            let fd = f.digest();
            let st = TallyStatement {
                params: &row.params,
                index,
                freeze_digest: &fd,
                entries: &w.entries,
                zero_entries: &w.zero_entries,
                flag_tag: &w.flag_tag,
            };
            let proof = inputs
                .prover
                .prove(&st, &w.keys, &w.zero_keys, &w.flag_key, &sums)
                .map_err(|e| NodeError::refused(ErrorCode::Internal, e.to_string()))?;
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
                    f.manifest_head,
                    f.exclusion_digest,
                    fd,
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
    };
    core.metrics.tallied(t.elapsed());
    Ok(bytes)
}

/// Verified close (spec C2): the warden's Ready over every package of the manifest log it cannot
/// open, from the complaints proved in the background. While some are still missing it returns
/// a `Progress` instead and keeps the prover going.
fn ready_or_progress(
    core: &Arc<Core>,
    row: &ElectionRow,
    manifest: &FinalManifest,
) -> Result<WardenToHub, NodeError> {
    let (eid, index) = (row.election_id, row.my_index);
    let log = core.with_db(|c| store::logged_packages(c, &eid))?;
    let packages: Vec<LoggedPackage> = log.iter().map(|(p, _)| *p).collect();
    let finals = listable_digests(&packages);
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
    // Zero packages that do not open here are listed too (their complaints queued at the open).
    let mut listed: BTreeSet<Digest> = unopenable.keys().copied().collect();
    for (_, d, s) in core.with_db(|c| store::zero_rows(c, &eid))? {
        if s == Some(Status::BadTransport) {
            listed.insert(d);
        }
    }
    let mut entries = Vec::with_capacity(listed.len());
    let mut missing = 0u32;
    for d in &listed {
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
        if row.params.verified() {
            self.sync_zero_packages(&row).await?;
        }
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

    /// Verified close: the committee's zero packages, one per dealer, signed and zero-proved, this
    /// warden's slot the one it dealt; stored once (a changed copy is refused) and opened here,
    /// one that does not open getting a complaint.
    pub(crate) async fn sync_zero_packages(&self, row: &ElectionRow) -> Result<(), NodeError> {
        let eid = row.election_id;
        let nu = usize::from(row.params.nu);
        let have = self.core.db(move |c| store::zero_rows(c, &eid)).await?;
        if have.len() < nu || have.iter().any(|(_, _, s)| s.is_none()) {
            let mut fetched = Vec::with_capacity(nu);
            for dealer in 1..=row.params.nu {
                fetched.push(self.api.zero_package(&eid, dealer).await?);
            }
            let eks = self.verified_eks(row).await?;
            let (core, row) = (self.core.clone(), row.clone());
            blocking(move || store_zero_packages(&core, &row, &fetched, &eks)).await?;
        }
        Ok(())
    }

    /// The census and dummy lists (checked against the params' roots) and every warden's
    /// flag-key tag (from its signed ack, index order): the selection statement's lists.
    async fn selection_context(
        &self,
        row: &ElectionRow,
    ) -> Result<(Vec<VoterId>, Vec<VoterId>, Vec<Digest>), NodeError> {
        let eid = row.election_id;
        let rolls = self.api.census(&eid).await?;
        let info = self.api.election(&eid).await?;
        let (core, params) = (self.core.clone(), row.params.clone());
        blocking(move || {
            let bad = |e: String| {
                NodeError::refused(ErrorCode::BadRequest, format!("freeze request: {e}"))
            };
            // Roots and disjointness (RH6): an id in both lists would make the statement ambiguous.
            params
                .check_rolls(&rolls.census, &rolls.dummies)
                .map_err(|e| bad(format!("census and dummy lists: {e}")))?;
            if info.flag_keys.len() > usize::from(params.nu) {
                return Err(bad("more flag-key acks than wardens".into()));
            }
            let mut tags = vec![None; usize::from(params.nu)];
            for a in &info.flag_keys {
                a.verify(&params, &core.trusted)
                    .map_err(|e| bad(format!("flag-key ack: {e}")))?;
                let slot = usize::from(a.index)
                    .checked_sub(1)
                    .and_then(|i| tags.get_mut(i))
                    .ok_or_else(|| bad("flag-key ack index".into()))?;
                if slot.is_some_and(|t| t != a.tag) {
                    return Err(bad("two flag-key tags for one index".into()));
                }
                *slot = Some(a.tag);
            }
            let tags = tags
                .into_iter()
                .collect::<Option<Vec<Digest>>>()
                .ok_or_else(|| bad("a flag-key ack is missing".into()))?;
            Ok((rolls.census, rolls.dummies, tags))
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
        let verifier = self.core.selection_verifier.clone().ok_or_else(|| {
            NodeError::refused(
                ErrorCode::InvalidState,
                "no selection verifier configured; no freeze ack",
            )
        })?;
        self.sync_zero_packages(row).await?;
        let (census, dummies, tags) = self.selection_context(row).await?;
        let output = self.api.selection(&eid).await?;
        let core = self.core.clone();
        let (r, params) = (req.clone(), row.params.clone());
        let (freeze, opens) = blocking(move || {
            let refused = |e: String| {
                NodeError::refused(ErrorCode::BadRequest, format!("freeze request: {e}"))
            };
            let log = core.with_db(|c| store::logged_packages(c, &eid))?;
            let packages: Vec<LoggedPackage> = log.iter().map(|(p, _)| *p).collect();
            let zeros = core.with_db(|c| store::zero_rows(c, &eid))?;
            let zero: Vec<(u8, Digest)> = zeros.iter().map(|(d, p, _)| (*d, *p)).collect();
            let cx = FreezeContext {
                params: &params,
                trusted: &core.trusted,
                log: &packages,
                zero: &zero,
            };
            let freeze = r.check_lists(&cx).map_err(|e| refused(e.to_string()))?;
            // RC2: the selection is proved over this warden's own log and the request's X.
            let x = r.set.as_set();
            let entries: Vec<SelectionEntry> = packages
                .iter()
                .map(|p| SelectionEntry {
                    handle: p.voter_id,
                    excluded: x.contains(&p.digest),
                })
                .collect();
            let st = SelectionStatement {
                params: &params,
                entries: &entries,
                census: &census,
                dummies: &dummies,
                flag_tags: &tags,
            };
            r.check_selection(&st, &output, verifier.as_ref())
                .map_err(|e| refused(e.to_string()))?;
            // Every entry outside X and every valid zero package is in this warden's sum.
            let zero_ok: BTreeSet<Digest> = zeros
                .iter()
                .filter(|(_, _, s)| *s == Some(Status::Ok))
                .map(|(_, d, _)| *d)
                .collect();
            let opens = log
                .iter()
                .all(|(p, s)| x.contains(&p.digest) || *s == Some(Status::Ok))
                && r.zero_set.iter().all(|(_, d)| zero_ok.contains(d));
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
                                    match store::committed_package_by_digest(c, &eid, &e.digest)? {
                                        Some(b) => Ok(Some(b)),
                                        None => store::zero_package_bytes(c, &eid, &e.digest),
                                    }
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

    /// `TallyStart` before a freeze check. A manifest conflict stops; a failed Ready (no
    /// prover, a proving error) does not: this warden can still check, ack or abstain.
    async fn tally_start_for_freeze(&self, m: &FinalManifest) -> Result<(), NodeError> {
        match self.on_tally_start(m).await {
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
        // The flags the certificate names, and the zero set it names, from this warden's copies.
        let flags = self.api.selection(&eid).await?;
        if flag_data_digest(&eid, row.params.nu, &flags.flags) != freeze.flag_digest {
            return Err(NodeError::refused(
                ErrorCode::BadRequest,
                "served flags are not the certified ones",
            ));
        }
        let excluded: BTreeSet<Digest> = excluded.into_iter().collect();
        let zero_set: Vec<(u8, Digest)> = self
            .core
            .db(move |c| store::zero_rows(c, &eid))
            .await?
            .into_iter()
            .filter(|(_, d, _)| !excluded.contains(d))
            .map(|(dealer, d, _)| (dealer, d))
            .collect();
        if zero_set_digest(&eid, &zero_set) != freeze.zero_set_digest {
            return Err(NodeError::Store(StoreError::Corrupt(
                "certified zero set and stored zero packages",
            )));
        }
        let core = self.core.clone();
        let inputs = VerifiedInputs {
            freeze: freeze.clone(),
            excluded,
            flags,
            zero_set,
            prover,
        };
        let bytes = blocking(move || verified_tally_and_publish(&core, &row, inputs)).await?;
        tracing::info!(election = %hex32(&eid), "proven tally output published");
        Ok(Outcome::Reply(decode(&bytes)?))
    }
}

/// [`Node::sync_zero_packages`] past the fetch, on the blocking pool.
fn store_zero_packages(
    core: &Arc<Core>,
    row: &ElectionRow,
    fetched: &[wardens_protocol::zero::ZeroPackage],
    eks: &[Vec<u8>],
) -> Result<(), NodeError> {
    let (eid, params, index) = (row.election_id, &row.params, row.my_index);
    let bad =
        |why: String| NodeError::refused(ErrorCode::BadRequest, format!("zero packages: {why}"));
    let verifier = core.zero_verifier.clone().ok_or_else(|| {
        NodeError::refused(ErrorCode::InvalidState, "no zero verifier configured")
    })?;
    let mut dealers = BTreeSet::new();
    for z in fetched {
        if z.election_id != eid || !dealers.insert(z.dealer) {
            return Err(bad("not one per dealer of this election".into()));
        }
        z.check(params, &core.trusted)
            .map_err(|e| bad(e.to_string()))?;
        verifier
            .verify(params, z.dealer, eks, &z.package, &z.proof)
            .map_err(|e| bad(e.to_string()))?;
    }
    if dealers.len() != usize::from(params.nu) {
        return Err(bad("one is missing".into()));
    }
    let dealt = core.with_db(|c| store::dealt_zero(c, &eid))?.is_some();
    for z in fetched {
        if z.dealer == index && !dealt {
            return Err(bad("one in this warden's name it did not deal".into()));
        }
        let stored = core.with_db(|c| store::insert_zero(c, z))?;
        if stored != z.digest() {
            return Err(bad(format!(
                "dealer {}'s differs from the stored one",
                z.dealer
            )));
        }
    }
    let Some(seed) = core.load_seed(row)? else {
        return Ok(());
    };
    let dk = KemDecapsKey::from_seed(&seed);
    drop(seed);
    let mut queued = false;
    for (dealer, d, status) in core.with_db(|c| store::zero_rows(c, &eid))? {
        if status.is_some() {
            continue;
        }
        let bytes = core.with_db(|c| store::zero_package_bytes(c, &eid, &d))?;
        let ok = bytes.is_some_and(|b| crate::open_one(params, index, &dk, &b).is_some());
        let s = if ok { Status::Ok } else { Status::BadTransport };
        core.with_db(|c| store::set_zero_status(c, &eid, dealer, &d, s))?;
        queued |= !ok;
    }
    if queued {
        core.kick_prover(eid);
    }
    Ok(())
}
