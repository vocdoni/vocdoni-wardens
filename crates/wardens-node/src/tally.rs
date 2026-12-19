//! D7.2 exclusion report, D7.5 sit-out rule and aggregate openings, D7.8 publish-once, and the
//! verified-mode Ready with its complaints and freeze ack (SPEC.md "Verified tally").
//!
//! [`publish`] holds the crate's single call of `store::publish_once`: the signed output is
//! committed before the caller gets the bytes, and the stored bytes are what is sent, unchanged,
//! on every later request, reconnect or restart.
use std::collections::{BTreeSet, HashMap};
use std::sync::Arc;
use std::sync::mpsc::sync_channel;
use std::time::Instant;

use futures_util::StreamExt;
#[cfg(feature = "test-hooks")]
use wardens_crypto::Fp;
#[cfg(feature = "test-hooks")]
use wardens_crypto::lattice::Opening;
use wardens_crypto::lattice::{LatticeError, Matrix, OpeningSum};
use wardens_crypto::{Digest, KemDecapsKey, os_rng};
use wardens_protocol::ElectionId;
use wardens_protocol::complaint::{Ready, ReadyEntry, ReadyProgress, check_entry, sign_upload};
use wardens_protocol::error::OpenError;
use wardens_protocol::freeze::{
    Freeze, FreezeAck, FreezeCertificate, FreezeContext, FreezeRequest, counted_set_digest,
};
use wardens_protocol::package::kem_ct_digest;
use wardens_protocol::params::SignedClose;
use wardens_protocol::state::ElectionState;
use wardens_protocol::tally::{
    Abstain, CommitmentSums, ExclusionReport, ExclusionSet, FinalManifest, LoggedPackage,
    PartialResult, counted_set, final_digests,
};
use wardens_protocol::validator::MAX_PROOF_THREADS;
use wardens_protocol::wire::{ErrorCode, FreezeSummary, WardenToHub, decode, encode, hex32};
#[cfg(feature = "test-hooks")]
use zeroize::Zeroizing;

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

/// A stored package's `(batch_no, position)`, with its public bytes and this warden's own
/// ciphertext if it holds both.
type Stored = ((u32, u32), Option<(Vec<u8>, Vec<u8>)>);

/// What one thread's part of a chunk gives at the tally.
enum Reopened {
    Sum(OpeningSum),
    /// A package is missing or no longer opens: the caller abstains.
    Unopened,
    /// The own ciphertexts at these `(batch_no, position)` no longer bind to their `cd_i`.
    Unbound(Vec<(u32, u32)>),
}

/// Refuses, so the caller retries after a repair, while this warden lacks the own ciphertext of
/// a counted package: unavailability is never an abstain or a smaller sum (SPEC.md "Custody").
fn require_own_cts(
    core: &Core,
    row: &ElectionRow,
    counted: &[LoggedPackage],
) -> Result<(), NodeError> {
    let eid = row.election_id;
    let missing = core.with_db(|c| store::missing_own_cts(c, &eid, counted))?;
    if missing > 0 {
        // Destruction deletes them too: say so rather than ask for a repair.
        core.check_seed_live(row)?;
        return Err(NodeError::refused(
            ErrorCode::InvalidState,
            format!("{missing} own ciphertexts of the counted set are missing here"),
        ));
    }
    Ok(())
}

/// Counted packages read and opened per round at the tally: bounds the openings held at once.
pub const REOPEN_CHUNK: usize = 256;

/// Re-opens every counted package from this warden's slot (R3), pipelined, each thread summing
/// its own part; all zeroize on drop. `None` if a package is missing or does not open (abstain);
/// an own ciphertext that no longer binds is dropped and the tally refused (SPEC.md "Custody").
fn reopen_sum(
    core: &Core,
    row: &ElectionRow,
    matrix: &Matrix,
    counted: &[LoggedPackage],
) -> Result<Option<OpeningSum>, NodeError> {
    let (eid, params, index) = (&row.election_id, &row.params, row.my_index);
    let seed = core.load_seed(row)?;
    let dk = KemDecapsKey::from_seed(&seed);
    drop(seed);
    let threads = wardens_protocol::parallel::threads(MAX_PROOF_THREADS);
    let lanes = usize::from(params.num_fields);
    let summing =
        |e: LatticeError| NodeError::refused(ErrorCode::Internal, format!("opening sum: {e}"));
    std::thread::scope(|s| {
        // One chunk ahead at most, so at most three chunks are held at once.
        let (bytes_tx, bytes_rx) = sync_channel::<Result<Vec<Stored>, NodeError>>(1);
        s.spawn(move || {
            for chunk in counted.chunks(REOPEN_CHUNK) {
                let read = core.check_seed_live(row).and_then(|()| {
                    core.with_db(|c| {
                        chunk
                            .iter()
                            .map(|p| {
                                let bytes = store::package_bytes(c, eid, p.batch_no, p.position)?;
                                let ct = store::own_ct(c, eid, p.batch_no, p.position)?;
                                Ok(((p.batch_no, p.position), bytes.zip(ct)))
                            })
                            .collect::<Result<Vec<_>, _>>()
                    })
                });
                #[cfg(feature = "test-hooks")]
                if let Some(hook) = &core.hooks.reopen_chunk_read {
                    hook(*eid);
                }
                let stop = read.is_err();
                if bytes_tx.send(read).is_err() || stop {
                    return;
                }
            }
        });
        // A sum over a strict prefix of `C` must not linger (D7.8): it is dropped on every exit,
        // which also stops the reader.
        let mut sum = OpeningSum::new(lanes);
        for read in bytes_rx {
            let bytes = read?;
            // A chunk already started may finish, none starts after expiry or destruction, a
            // prefetched one included (SPEC.md "Secret lifecycle").
            core.check_seed_live(row)?;
            let parts: Vec<_> = bytes.chunks(bytes.len().div_ceil(threads).max(1)).collect();
            let sums = wardens_protocol::parallel::map(&parts, threads, |part| {
                let mut sum = OpeningSum::new(lanes);
                // Goes on past a fault, so one attempt finds every unbound row of the part.
                let (mut unbound, mut unopened) = (Vec::new(), false);
                for (at, b) in part.iter() {
                    let opened = match b {
                        Some((b, ct)) => crate::open_own_slot(params, matrix, index, &dk, b, ct),
                        None => Ok(None),
                    };
                    match opened {
                        Ok(Some(opening)) => sum.add(&opening)?,
                        Err(OpenError::CtMismatch) => unbound.push(*at),
                        Ok(None) | Err(_) => unopened = true,
                    }
                }
                Ok(if !unbound.is_empty() {
                    Reopened::Unbound(unbound)
                } else if unopened {
                    Reopened::Unopened
                } else {
                    Reopened::Sum(sum)
                })
            });
            let mut outcomes = Vec::with_capacity(sums.len());
            for part in sums {
                outcomes.push(part.map_err(summing)?);
            }
            // A binding fault is repairable, so it goes before an abstain, which is final.
            let unbound: Vec<(u32, u32)> = (outcomes.iter())
                .flat_map(|p| match p {
                    Reopened::Unbound(at) => at.as_slice(),
                    _ => &[],
                })
                .copied()
                .collect();
            if !unbound.is_empty() {
                core.with_db(|c| {
                    (unbound.iter()).try_for_each(|(n, pos)| store::drop_own_ct(c, eid, *n, *pos))
                })?;
                tracing::warn!(election = %hex32(eid), rows = unbound.len(), "own ciphertexts no longer bind; dropped for a repair");
                return Err(NodeError::refused(
                    ErrorCode::InvalidState,
                    "an own ciphertext of the counted set no longer binds here",
                ));
            }
            for part in outcomes {
                let Reopened::Sum(part) = part else {
                    return Ok(None);
                };
                sum.merge(&part).map_err(summing)?;
            }
        }
        Ok(Some(sum))
    })
}

/// The commitment sums of `counted` from this warden's copies of the packages, which its freeze
/// ack signs (SPEC.md "Light receipt check"), on the blocking pool. An own ciphertext that no
/// longer binds refuses the ack and is dropped for a repair (SPEC.md "Custody").
fn commitment_sums(
    core: &Core,
    row: &ElectionRow,
    counted: &[LoggedPackage],
) -> Result<CommitmentSums, NodeError> {
    let (eid, params) = (&row.election_id, &row.params);
    let slot = usize::from(row.my_index).checked_sub(1);
    let threads = wardens_protocol::parallel::threads(MAX_PROOF_THREADS);
    let mut sums = CommitmentSums::new(params);
    let mut unbound = Vec::new();
    for chunk in counted.chunks(REOPEN_CHUNK) {
        let rows = core.with_db(|c| {
            chunk
                .iter()
                .map(|p| {
                    let bytes = store::package_bytes(c, eid, p.batch_no, p.position)?;
                    Ok((bytes, store::own_ct(c, eid, p.batch_no, p.position)?))
                })
                .collect::<Result<Vec<_>, StoreError>>()
        })?;
        let parsed = wardens_protocol::parallel::map(&rows, threads, |(b, ct)| {
            b.as_deref().map(|b| {
                crate::parse_stored(params, b).map(|pkg| {
                    let ct = ct.as_deref().map(wardens_crypto::Ciphertext::from_slice);
                    let cd = slot.and_then(|i| pkg.cds.get(i));
                    let bound =
                        matches!((ct, cd), (Some(Ok(ct)), Some(cd)) if kem_ct_digest(&ct) == *cd);
                    (pkg, bound || core.ct_check_off())
                })
            })
        });
        for (pkg, p) in parsed.into_iter().zip(chunk) {
            let (pkg, bound) = pkg
                .ok_or_else(|| NodeError::Verify("a counted package is missing here".into()))?
                .map_err(|e| NodeError::Verify(format!("counted package: {e}")))?;
            if !bound {
                unbound.push((p.batch_no, p.position));
            }
            sums.add(&pkg)
                .map_err(|e| NodeError::Verify(format!("commitment sums: {e}")))?;
        }
    }
    if !unbound.is_empty() {
        core.with_db(|c| {
            (unbound.iter()).try_for_each(|(n, pos)| store::drop_own_ct(c, eid, *n, *pos))
        })?;
        tracing::warn!(election = %hex32(eid), rows = unbound.len(), "own ciphertexts no longer bind; dropped for a repair, no freeze ack");
        return Err(NodeError::refused(
            ErrorCode::InvalidState,
            "an own ciphertext of the counted set no longer binds here",
        ));
    }
    Ok(sums)
}

/// Test hook: adds an opening of `S[0] = 1` (`tamper_partial`) or `R[0] = 1`
/// (`tamper_partial_r`) to the sum before it is signed.
#[cfg(feature = "test-hooks")]
fn tamper(core: &Core, sum: &mut OpeningSum, lanes: usize) -> Result<(), NodeError> {
    let (s, r) = (core.hooks.tamper_partial, core.hooks.tamper_partial_r);
    if !s && !r {
        return Ok(());
    }
    let mut delta = Opening {
        s: Zeroizing::new(vec![Fp::ZERO; lanes]),
        r: Zeroizing::new(vec![0; wardens_crypto::lattice::R_LEN]),
    };
    if let (true, Some(x)) = (s, delta.s.first_mut()) {
        *x = Fp::from(1u8);
    }
    if let (true, Some(x)) = (r, delta.r.first_mut()) {
        *x = 1;
    }
    sum.add(&delta)
        .map_err(|e| NodeError::refused(ErrorCode::Internal, e.to_string()))
}

/// The tally inputs of one publication; in a verified election, the counted set of the acked
/// freeze.
struct TallyInputs {
    manifest_head: Digest,
    exclusion_digest: Digest,
    excluded: Vec<Digest>,
    acked_counted_set: Option<Digest>,
}

/// D7.5 over the counted set, then D7.8 publish-once: the aggregate opening of the counted set
/// if every counted package opens here, else an abstain. Runs on the blocking pool.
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
        acked_counted_set,
    } = inputs;
    let t = Instant::now();
    let log = core.with_db(|c| store::logged_packages(c, &eid))?;
    let statuses: HashMap<(u32, u32), Option<Status>> = log
        .iter()
        .map(|(p, s)| ((p.batch_no, p.position), *s))
        .collect();
    let packages: Vec<LoggedPackage> = log.into_iter().map(|(p, _)| p).collect();
    let x: BTreeSet<Digest> = excluded.into_iter().collect();
    // Over the voter cap this warden signs no partial and no abstain (SPEC.md "Voter cap").
    let counted = counted_set(&row.params, &packages, &x)
        .map_err(|e| NodeError::Verify(format!("counted set: {e}")))?;
    let counted_set = counted_set_digest(&eid, &counted);
    if acked_counted_set.is_some_and(|acked| acked != counted_set) {
        return Err(NodeError::Verify(
            "local counted set differs from the acked freeze".into(),
        ));
    }
    require_own_cts(core, row, &counted)?;
    // D7.5 sit-out rule: any counted package not `ok` here (bad, unopened or missing).
    let all_ok = counted
        .iter()
        .all(|p| statuses.get(&(p.batch_no, p.position)) == Some(&Some(Status::Ok)));
    let sum = if all_ok {
        let matrix = core.matrix(&row.params)?;
        let sum = reopen_sum(core, row, &matrix, &counted)?;
        if sum.is_none() {
            tracing::error!(election = %hex32(&eid), "a counted ok package no longer opens; abstaining");
        }
        sum
    } else {
        None
    };
    let bytes = match sum {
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
        Some(mut sum) => {
            #[cfg(feature = "test-hooks")]
            tamper(core, &mut sum, usize::from(row.params.num_fields))?;
            publish(core, &eid, OutputKind::Partial, || {
                PartialResult::create(
                    eid,
                    index,
                    manifest_head,
                    exclusion_digest,
                    counted_set,
                    &sum,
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

/// The final packages of the log that do not open here (`bad_transport`).
fn unopenable_finals(core: &Core, row: &ElectionRow) -> Result<crate::UnopenableFinals, NodeError> {
    let eid = row.election_id;
    let log = core.with_db(|c| store::logged_packages(c, &eid))?;
    let packages: Vec<LoggedPackage> = log.iter().map(|(p, _)| *p).collect();
    // Over the voter cap this warden signs no Ready.
    let finals = final_digests(&row.params, &packages)
        .map_err(|e| NodeError::Verify(format!("counted set: {e}")))?;
    #[allow(unused_mut)]
    let mut unopenable: crate::UnopenableFinals = log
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
    Ok(unopenable)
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
    let head = manifest.manifest_head;
    let cached = locked(&core.unopenable_finals)
        .get(&eid)
        .filter(|(h, _)| *h == head)
        .map(|(_, u)| u.clone());
    let unopenable = match cached {
        Some(u) => u,
        None => {
            let u = Arc::new(unopenable_finals(core, row)?);
            locked(&core.unopenable_finals).insert(eid, (head, u.clone()));
            u
        }
    };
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
            // Refused by the prover (it opens): not listed, and this warden abstains.
            None if core.with_db(|c| store::complaint_skipped(c, &eid, d))? => {}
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
        let at = u64::try_from(crate::now_ms()).unwrap_or(0);
        let p = ReadyProgress::create(manifest, index, missing, at, &core.sk, &mut os_rng())?;
        return Ok(WardenToHub::Progress(p));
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
        // A destroyed election's log is purged: it is at no manifest (SPEC.md "Retention").
        if self
            .core
            .db(move |c| store::secrets_destroyed(c, &eid))
            .await?
        {
            return Err(NodeError::refused(
                ErrorCode::InvalidState,
                "the election's seed is destroyed; its log is not kept",
            ));
        }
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

    /// Opens every package still without a status, after this election's background opens are
    /// done.
    async fn open_all(&self, eid: ElectionId) -> Result<(), NodeError> {
        self.idle_for(&eid).await;
        let core = self.core.clone();
        blocking(move || core.open_unopened(&eid, None)).await
    }

    /// Accepts the close of `m`'s election once (D7.8 rule 2): only with the organizer's close,
    /// issued from `start` on (SPEC.md "Close"), or from `params.end - CLOSE_SKEW` on, and only
    /// for a manifest this warden's log reaches, so a refused request binds nothing. A later
    /// different manifest halts.
    async fn accept_close(
        &self,
        m: &FinalManifest,
        close_sig: Option<&SignedClose>,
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
            let (params, sig, now) = (row.params.clone(), close_sig.cloned(), now_secs());
            let signed = blocking(move || {
                Ok(sig.is_some_and(|s| params.verify_close(&s, Some(now)).is_ok()))
            })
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
                    .filter(|r| !r.secrets_destroyed)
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
        close_sig: Option<&SignedClose>,
    ) -> Result<Outcome, NodeError> {
        let eid = m.election_id;
        let row = self.accept_close(m, close_sig).await?;
        if let Some(bytes) = self.core.db(move |c| store::stored_report(c, &eid)).await? {
            return Ok(Outcome::Reply(decode(&bytes)?));
        }
        self.ensure_at_manifest(eid, m.batch_count, m.manifest_head)
            .await?;
        self.open_all(eid).await?;
        // SPEC.md "Custody": the report is signed once, so not over packages left unopened for
        // want of their own ciphertext; the next poll repairs the row first, then retries.
        let (core, row2) = (self.core.clone(), row.clone());
        blocking(move || {
            let log = core.with_db(|c| store::logged_packages(c, &eid))?;
            let unopened: Vec<LoggedPackage> =
                (log.into_iter().filter(|(_, s)| s.is_none()).map(|(p, _)| p)).collect();
            require_own_cts(&core, &row2, &unopened)
        })
        .await?;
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
            acked_counted_set: None,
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
    /// hold yet (all of them while the hub has no Ready of this warden). The hub's list is only a
    /// hint: each digest is kept once, and only if the stored Ready lists it.
    pub async fn missing_uploads(&self, eid: &ElectionId) -> Result<Vec<Digest>, NodeError> {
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
        let listed: BTreeSet<Digest> = ready.digests().copied().collect();
        Ok(if status.stored {
            let mut seen = BTreeSet::new();
            status
                .missing
                .into_iter()
                .filter(|d| listed.contains(d) && seen.insert(*d))
                .collect()
        } else {
            listed.into_iter().collect()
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
        let (Some(index), Some(proof)) = found else {
            return Ok(None);
        };
        // Signed, so the hub refuses this warden only on its own word (ADV-05).
        let core = self.core.clone();
        blocking(move || {
            let sig = sign_upload(&id, index, &digest, &proof, &core.sk, &mut os_rng())?;
            Ok(Some(WardenToHub::Complaint {
                election_id: id,
                index,
                digest,
                proof,
                sig,
            }))
        })
        .await
    }

    /// The hub's freeze request: its summary and each Ready fetched on its own, once the
    /// indices are a possible quorum: `r <= len <= nu`, distinct committee positions.
    pub(crate) async fn fetch_freeze_request(
        &self,
        eid: &ElectionId,
        summary: FreezeSummary,
    ) -> Result<FreezeRequest, NodeError> {
        let id = *eid;
        let params = self
            .core
            .db(move |c| store::election(c, &id))
            .await?
            .ok_or_else(|| NodeError::refused(ErrorCode::NotFound, "unknown election"))?
            .params;
        let (need, nu) = (params.freeze_quorum(), usize::from(params.nu));
        let idx = &summary.ready_indices;
        let distinct: BTreeSet<u8> = idx.iter().copied().collect();
        if idx.len() < need
            || idx.len() > nu
            || distinct.len() != idx.len()
            || distinct.iter().any(|&i| i == 0 || usize::from(i) > nu)
        {
            return Err(NodeError::refused(
                ErrorCode::BadRequest,
                "freeze summary: Ready indices are not distinct committee positions of a quorum",
            ));
        }
        let mut readys = Vec::with_capacity(summary.ready_indices.len());
        for &i in &summary.ready_indices {
            readys.push(self.api.ready(eid, i).await?.ready);
        }
        summary
            .with_readys(readys)
            .ok_or_else(|| NodeError::Verify("hub served Ready messages of other indices".into()))
    }

    /// Checks `req` against this warden's own log (at the manifest), key set and commitment
    /// sums, then every complaint, fetched, checked and dropped a few at a time (checked ones
    /// skipped). Returns the freeze and whether every counted package opens here.
    async fn check_freeze_request(
        &self,
        row: &ElectionRow,
        req: &FreezeRequest,
    ) -> Result<(Freeze, bool), NodeError> {
        let eid = row.election_id;
        let eks = Arc::new(self.verified_eks(row).await?);
        let core = self.core.clone();
        let (r, params, row2) = (req.clone(), row.params.clone(), row.clone());
        let (freeze, opens, matrix) = blocking(move || {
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
            let counted = counted_set(&params, &packages, &r.set.as_set())
                .map_err(|e| NodeError::Verify(format!("counted set: {e}")))?;
            let opens = counted
                .iter()
                .all(|p| statuses.get(&(p.batch_no, p.position)) == Some(&Some(Status::Ok)));
            require_own_cts(&core, &row2, &counted)?;
            // r acks then vouch for the sums a light check uses (SPEC.md "Light receipt check").
            freeze
                .check_sums(&commitment_sums(&core, &row2, &counted)?)
                .map_err(|e| {
                    NodeError::refused(ErrorCode::BadRequest, format!("freeze request: {e}"))
                })?;
            Ok((freeze, opens, core.matrix(&params)?))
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
                let (eks, params, matrix) = (eks.clone(), row.params.clone(), matrix.clone());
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
                        let (core, eks, params, matrix) = (
                            self.core.clone(),
                            eks.clone(),
                            params.clone(),
                            matrix.clone(),
                        );
                        let r = blocking(move || {
                            let bytes = core
                                .with_db(|c| {
                                    store::committed_package_by_digest(c, &eid, &e.digest)
                                })?
                                .ok_or_else(|| NodeError::Verify("not in this log".into()))?;
                            let pkg = crate::parse_stored(&params, &bytes)
                                .map_err(|x| NodeError::Verify(x.to_string()))?;
                            let ek = usize::from(i)
                                .checked_sub(1)
                                .and_then(|k| eks.get(k))
                                .ok_or_else(|| NodeError::Verify("index".into()))?;
                            let verifier = core.complaint_verifier.as_deref();
                            check_entry(&params, &matrix, i, &e, ek, &pkg, &proof, verifier)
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
        // The freeze this warden acked already: the stored ack again, without reading the log
        // or the packages; it vouches for nothing new.
        let f = req.freeze();
        if let Some(bytes) = self.core.db(move |c| store::freeze_ack_of(c, &f)).await? {
            return Ok(Outcome::Reply(decode(&bytes)?));
        }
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
            // A new ack promises a sum under the certificate: refused without a usable seed.
            if core.with_db(|c| store::acked_freeze(c, &eid))?.is_none() {
                drop(core.load_seed(&row)?);
            }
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

    /// Publishes the aggregate opening or abstain only under a quorum certificate over the
    /// freeze this warden acked, or, without an ack, over the hub's freeze request once this
    /// warden has checked it. With an empty counted set nothing is needed.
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
            // A verified quorum certificate over another freeze: halted durably, so neither a
            // retry nor a restart publishes under the acked one (SPEC.md "Verified tally").
            Some(a) if a != cert.freeze => {
                self.core.db(move |c| store::halt(c, &eid)).await?;
                return Err(conflicting(
                    "certificate is over another freeze; election halted",
                ));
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
            acked_counted_set: Some(freeze.counted_set_digest),
        };
        let bytes = blocking(move || tally_and_publish(&core, &row, inputs)).await?;
        tracing::info!(election = %hex32(&eid), "verified tally output published");
        Ok(Outcome::Reply(decode(&bytes)?))
    }
}
