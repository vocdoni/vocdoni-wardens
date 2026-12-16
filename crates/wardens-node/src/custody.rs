//! D6.5 custody intake in the order store -> ack -> open, and D6.7 `BatchCommitted`.
use std::time::Instant;

use std::collections::HashSet;
use std::sync::Arc;
use wardens_crypto::{Digest, os_rng};

use wardens_crypto::KemDecapsKey;
use wardens_crypto::hash::HashStream;
use wardens_protocol::admission::{BatchCheckError, check_batch_known, check_cast_at};
use wardens_protocol::batch::{CustodyAck, CustodyNack, batch_digest, log_head_next};
use wardens_protocol::package::{
    BallotEnvelope, PackageForm, PackageLayout, header_cast_at, kem_ct_digest, pkg_digest_of,
    public_form,
};
use wardens_protocol::params::ElectionParams;
use wardens_protocol::tags;
use wardens_protocol::validator::MAX_PROOF_THREADS;
use wardens_protocol::wire::{
    ErrorCode, HubToWarden, MAX_BATCH_BYTES, MAX_BATCH_PACKAGES, WardenToHub, batch_bytes, hex32,
};
use wardens_protocol::{ElectionId, VoterId};

use crate::error::NodeError;
use crate::hub_api::HubApi;
use crate::store::{self, ElectionRow, PackageRow};
use crate::tally::CLOSE_SKEW;
use crate::{After, Core, Handled, Node, Outcome, blocking, check_one, locked, now_secs};

/// `voter_id` from the CanonicalPackage header (bytes 33..65). A package too short to hold one
/// is stored with a zero id; it cannot parse, so it is `bad_transport` at every warden.
pub(crate) fn voter_id_of(bytes: &[u8]) -> VoterId {
    bytes
        .get(33..65)
        .and_then(|s| <[u8; 32]>::try_from(s).ok())
        .unwrap_or([0; 32])
}

/// `nonce` from the CanonicalPackage header (bytes 65..97), if the bytes hold one.
fn nonce_of(bytes: &[u8]) -> Option<[u8; 32]> {
    bytes.get(65..97).and_then(|s| <[u8; 32]>::try_from(s).ok())
}

/// `pkgDigest` of each package of an offer or a caught-up batch, recomputed from its bytes;
/// `None` if one does not parse.
pub(crate) fn offered_digests(
    params: &ElectionParams,
    envelopes: &[BallotEnvelope],
) -> Option<Vec<Digest>> {
    (envelopes.iter())
        .map(|e| pkg_digest_of(params, crate::OFFER_FORM, &e.package).ok())
        .collect()
}

/// `cd_i` of warden `index`'s slot of offered package `bytes`; `None` if the bytes are not a
/// package of that form.
pub(crate) fn offered_cd(params: &ElectionParams, bytes: &[u8], index: u8) -> Option<Digest> {
    let layout = PackageLayout::new(params);
    if bytes.len() != layout.len_of(crate::OFFER_FORM) {
        return None;
    }
    match crate::OFFER_FORM {
        PackageForm::Public => bytes.get(layout.cd_range(index)?)?.try_into().ok(),
        PackageForm::Full => {
            let ct = wardens_crypto::Ciphertext::from_slice(bytes.get(layout.ct_range(index)?)?);
            ct.ok().map(|ct| kem_ct_digest(&ct))
        }
    }
}

/// `cd_i` of warden `index`'s slot of a stored (public-form) package.
pub(crate) fn stored_cd(params: &ElectionParams, bytes: &[u8], index: u8) -> Option<Digest> {
    let layout = PackageLayout::new(params);
    if bytes.len() != layout.public_len() {
        return None;
    }
    bytes.get(layout.cd_range(index)?)?.try_into().ok()
}

/// `pkgDigest` of each offered or caught-up package; `None` if one does not parse.
pub(crate) fn offered_package_digests(
    params: &ElectionParams,
    packages: &[Vec<u8>],
) -> Option<Vec<Digest>> {
    (packages.iter())
        .map(|p| pkg_digest_of(params, crate::OFFER_FORM, p).ok())
        .collect()
}

/// The offer's own ciphertexts, checked before any other work on it (SPEC.md "Custody"): one per
/// envelope, 1,088 bytes each, each hashing to `cd_i` of this warden's slot. A failure is the
/// hub's: the whole offer is refused, with no ack, NACK, complaint or `bad_transport`.
pub(crate) fn check_offered_cts(
    core: &Core,
    params: &ElectionParams,
    index: u8,
    envelopes: &[BallotEnvelope],
    cts: &[Vec<u8>],
) -> Result<(), NodeError> {
    if core.ct_check_off() {
        return Ok(());
    }
    let bound = cts.len() == envelopes.len()
        && envelopes.iter().zip(cts).all(|(e, ct)| {
            let ct = wardens_crypto::Ciphertext::from_slice(ct);
            ct.is_ok_and(|ct| offered_cd(params, &e.package, index) == Some(kem_ct_digest(&ct)))
        });
    if !bound {
        return Err(refused(
            ErrorCode::BadRequest,
            "own ciphertexts missing or not bound to the packages (hub fault)",
        ));
    }
    Ok(())
}

/// Package rows with `pkgDigest` recomputed from the bytes, stored in their public form with
/// this warden's own ciphertext `cts[k]` each; `None` if one does not parse.
pub(crate) fn package_rows(
    params: &ElectionParams,
    packages: Vec<Vec<u8>>,
    cts: Vec<Vec<u8>>,
) -> Option<(Vec<Digest>, Vec<PackageRow>)> {
    if packages.len() != cts.len() {
        return None;
    }
    let digests = (packages.iter())
        .map(|p| pkg_digest_of(params, crate::OFFER_FORM, p).ok())
        .collect::<Option<Vec<Digest>>>()?;
    let mut rows = Vec::with_capacity(packages.len());
    for ((bytes, d), own_ct) in packages.into_iter().zip(&digests).zip(cts) {
        let bytes = match crate::OFFER_FORM {
            PackageForm::Public => bytes,
            PackageForm::Full => public_form(params, &bytes).ok()?,
        };
        rows.push(PackageRow {
            digest: *d,
            voter_id: voter_id_of(&bytes),
            nonce: nonce_of(&bytes),
            cast_at: header_cast_at(&bytes).unwrap_or(0),
            bytes,
            own_ct,
        });
    }
    Some((digests, rows))
}

/// What the last offer of an election's pending batch `(batch_no, prev_head)` passed, so a
/// re-offer of that batch after a NACK checks and opens only what changed (SPEC.md "Custody").
/// Both sets hold the last offer's entries only, so a hub cannot grow them.
#[derive(Default)]
pub(crate) struct CheckedOffer {
    batch: (u32, Digest),
    /// [`envelope_key`]s of the last offer that passed `check_batch` and its `D_b`.
    envelopes: HashSet<Digest>,
    /// Package digests of the last opened offer that opened here.
    opened: HashSet<Digest>,
}

impl CheckedOffer {
    /// Entries held, for the bound's test.
    #[cfg(feature = "test-hooks")]
    pub(crate) fn len(&self) -> usize {
        self.envelopes.len() + self.opened.len()
    }
}

impl CheckedOffer {
    fn of(&mut self, n: u32, prev_head: Digest) -> &mut CheckedOffer {
        if self.batch != (n, prev_head) {
            *self = CheckedOffer {
                batch: (n, prev_head),
                ..CheckedOffer::default()
            };
        }
        self
    }
}

/// Binds every byte of an envelope: a check remembered under it covers that envelope only.
fn envelope_key(env: &BallotEnvelope) -> Digest {
    let mut h = HashStream::new(tags::hash::OFFER_CHECK);
    h.update(&[env.version]);
    let parts = [
        Some(&env.package),
        Some(&env.voter_pk),
        Some(&env.voter_sig),
        env.validity_proof.as_ref(),
        env.csp_sig.as_ref(),
    ];
    for part in parts {
        match part {
            Some(b) => h
                .update(&[1])
                .update(&(b.len() as u64).to_le_bytes())
                .update(b),
            None => h.update(&[0]),
        };
    }
    h.finalize()
}

/// What the custody open found.
enum Opened {
    /// Every package opens: their statuses are `ok` already.
    All,
    /// Not opened here (test hook only): the background open sets the statuses.
    #[cfg_attr(not(feature = "test-hooks"), allow(dead_code))]
    Unchecked,
    Nack(CustodyNack),
}

/// Verified custody (SPEC.md "Admission-time complaints"): opens every offered package, in
/// parallel. If some do not open, keeps them to prove their complaints in the background and
/// returns the signed NACK listing them. Without a usable seed the offer is refused: no ack.
fn nack_unopenable(
    core: &Arc<Core>,
    row: &ElectionRow,
    n: u32,
    prev_head: Digest,
    d_b: Digest,
    rows: &[PackageRow],
) -> Result<Opened, NodeError> {
    #[cfg(feature = "test-hooks")]
    if core.hooks.skip_custody_open {
        return Ok(Opened::Unchecked);
    }
    let seed = core.load_seed(row)?;
    let dk = KemDecapsKey::from_seed(&seed);
    drop(seed);
    let (params, index) = (&row.params, row.my_index);
    let matrix = core.matrix(params)?;
    let threads = wardens_protocol::parallel::threads(MAX_PROOF_THREADS);
    let eid = row.election_id;
    let opened: HashSet<Digest> = locked(&core.checked_offers)
        .get_mut(&eid)
        .map(|c| c.of(n, prev_head).opened.clone())
        .unwrap_or_default();
    let opens = wardens_protocol::parallel::map(rows, threads, |r| {
        if opened.contains(&r.digest) {
            return Some(true);
        }
        check_one(
            params,
            &matrix,
            index,
            &dk,
            &r.bytes,
            &r.own_ct,
            core.ct_check_off(),
        )
    });
    // Checked on arrival: a ciphertext that does not bind here is still the hub's fault.
    #[allow(unused_mut)]
    let mut opens: Vec<bool> = opens.into_iter().collect::<Option<_>>().ok_or_else(|| {
        refused(
            ErrorCode::BadRequest,
            "own ciphertext not bound to its package (hub fault)",
        )
    })?;
    if let Some(c) = locked(&core.checked_offers).get_mut(&eid) {
        let ok = rows.iter().zip(&opens).filter(|(_, ok)| **ok);
        c.of(n, prev_head).opened = ok.map(|(r, _)| r.digest).collect();
    }
    // The lying warden lies once, about the first package of its first offer.
    #[cfg(feature = "test-hooks")]
    if core.hooks.nack_openable
        && !core.lied.swap(true, std::sync::atomic::Ordering::SeqCst)
        && let Some(first) = opens.first_mut()
    {
        *first = false;
    }
    let bad: Vec<store::Quarantined> = rows
        .iter()
        .zip(&opens)
        .filter(|(_, ok)| !**ok)
        .map(|(r, _)| (r.digest, r.bytes.clone(), r.own_ct.clone()))
        .collect();
    if bad.is_empty() {
        return Ok(Opened::All);
    }
    core.with_db(|c| store::quarantine_packages(c, &eid, &bad))?;
    core.kick_prover(eid);
    let digests = bad.into_iter().map(|(d, ..)| d).collect();
    let nack = CustodyNack::create(
        eid,
        n,
        prev_head,
        d_b,
        index,
        digests,
        &core.sk,
        &mut os_rng(),
    )?;
    tracing::info!(election = %hex32(&eid), batch = n, bad = nack.bad.len(), "custody NACK: packages do not open here");
    Ok(Opened::Nack(nack))
}

/// No offered package dated more than `CLOCK_SKEW` ahead of this warden's clock (SPEC.md
/// "Ballot order"); caught-up batches skip it, as their clock bound was checked at custody.
fn cast_at_not_ahead(envelopes: &[BallotEnvelope], now: u64) -> Result<(), BatchCheckError> {
    for (position, e) in envelopes.iter().enumerate() {
        let cast_at = header_cast_at(&e.package).unwrap_or(u64::MAX);
        check_cast_at(cast_at, now)
            .map_err(|error| BatchCheckError::Refused { position, error })?;
    }
    Ok(())
}

/// The size limits of a batch (SPEC.md "Limits"), checked before anything else is done with
/// it: at most `MAX_BATCH_PACKAGES` packages and `MAX_BATCH_BYTES` bytes.
pub(crate) fn check_batch_size(envelopes: &[BallotEnvelope]) -> Result<(), NodeError> {
    if envelopes.len() > MAX_BATCH_PACKAGES as usize {
        return Err(refused(
            ErrorCode::BadRequest,
            "batch has more than MAX_BATCH_PACKAGES packages",
        ));
    }
    if batch_bytes(envelopes) > MAX_BATCH_BYTES {
        return Err(refused(
            ErrorCode::BadRequest,
            "batch is over MAX_BATCH_BYTES",
        ));
    }
    Ok(())
}

/// The session's early refusal of an oversized custody offer, before it is queued.
pub(crate) fn oversized_offer(msg: &HubToWarden) -> Option<NodeError> {
    match msg {
        HubToWarden::CustodyOffer { envelopes, .. } => check_batch_size(envelopes).err(),
        _ => None,
    }
}

fn refused(code: ErrorCode, detail: &str) -> NodeError {
    NodeError::refused(code, detail)
}

impl<A: HubApi> Node<A> {
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn on_custody_offer(
        &self,
        eid: ElectionId,
        n: u32,
        prev_head: Digest,
        d_b: Digest,
        envelopes: Vec<BallotEnvelope>,
        cts: Vec<Vec<u8>>,
        received: u64,
    ) -> Handled {
        let row = self
            .core
            .db(move |c| store::election(c, &eid))
            .await?
            .ok_or_else(|| refused(ErrorCode::NotFound, "unknown election"))?;
        // SPEC.md "Custody": the own ciphertexts first, before any other work on the offer
        // (the size limits bound this check).
        check_batch_size(&envelopes)?;
        check_offered_cts(&self.core, &row.params, row.my_index, &envelopes, &cts)?;
        if row.halted || row.closing_seen || row.hub_state.is_terminal() || row.secrets_destroyed {
            return Err(refused(
                ErrorCode::InvalidState,
                "offers are refused once the election is closing",
            ));
        }
        // SPEC.md "Custody": no ack outside the signed voting window, give or take the clock
        // skew allowed for the close, so a hub cannot extend voting past `end`. An offer read
        // after it is acked only as a re-admission of packages validated here in time.
        let now = now_secs();
        if now.saturating_add(CLOSE_SKEW) < row.params.start {
            return Err(refused(
                ErrorCode::InvalidState,
                "offer outside the voting window [start, end]",
            ));
        }
        let late = received > row.end_time.saturating_add(CLOSE_SKEW);
        let k = u32::try_from(envelopes.len())
            .ok()
            .filter(|k| *k >= 1)
            .ok_or_else(|| refused(ErrorCode::BadRequest, "empty batch"))?;
        let envelopes = if late {
            let p = row.params.clone();
            let (envelopes, digests) = blocking(move || {
                let digests = offered_digests(&p, &envelopes)
                    .ok_or_else(|| refused(ErrorCode::BadRequest, "malformed package"))?;
                Ok((envelopes, digests))
            })
            .await?;
            if !self
                .core
                .db(move |c| store::all_validated(c, &eid, &digests))
                .await?
            {
                return Err(refused(
                    ErrorCode::InvalidState,
                    "after end + CLOSE_SKEW only packages validated here before it are acked",
                ));
            }
            envelopes
        } else {
            envelopes
        };
        // Preflight F13: without a genesis head, catch up first (it verifies the key set).
        let genesis = match row.genesis {
            Some(g) => g,
            None => {
                self.catch_up(&eid).await?;
                self.core
                    .db(move |c| store::election(c, &eid))
                    .await?
                    .and_then(|r| r.genesis)
                    .ok_or_else(|| refused(ErrorCode::InvalidState, "key set not available"))?
            }
        };
        let (mut count, mut head) = self
            .core
            .db(move |c| store::committed_count_and_head(c, &eid, &genesis))
            .await?;
        // D6.5.5.1: ahead of us, or our head differs: catch up first.
        if n > count || (n == count && head != prev_head) {
            if let Some((c, h)) = self.catch_up(&eid).await? {
                (count, head) = (c, h);
            }
            if n > count || (n == count && head != prev_head) {
                return Err(refused(
                    ErrorCode::Conflict,
                    "offer does not extend the verified log",
                ));
            }
        }
        // D6.5.5.2: already committed locally.
        if n < count {
            let (committed_d_b, _) = self
                .core
                .db(move |c| store::committed_entry(c, &eid, n))
                .await?
                .ok_or(NodeError::Store(store::StoreError::Corrupt(
                    "committed entry",
                )))?;
            if committed_d_b != d_b {
                return Err(refused(
                    ErrorCode::Conflict,
                    "batch is committed with a different D_b",
                ));
            }
            return match self
                .core
                .db(move |c| store::ack_for(c, &eid, n, &d_b))
                .await?
            {
                Some(ack) => Ok((Outcome::Reply(WardenToHub::CustodyAck(ack)), None)),
                None => Err(refused(
                    ErrorCode::InvalidState,
                    "batch already committed (learned by catch-up; no late ack)",
                )),
            };
        }
        // Exact retransmission of the stored pending offer this warden acked (preflight F13):
        // same `(n, prev_head, D_b, K)` and the same package bytes, recomputed here, so the
        // stored ack is re-sent without admission, proof checks or opening again.
        let stored = self
            .core
            .db(move |c| match store::pending(c, &eid, n)? {
                Some(p) if p == (prev_head, d_b) => store::ack_for(c, &eid, n, &d_b),
                _ => Ok(None),
            })
            .await?
            .filter(|a| (a.prev_head, a.k) == (prev_head, k));
        let envelopes = match stored {
            Some(ack) => {
                let p = row.params.clone();
                let (same, envelopes) = blocking(move || {
                    let same = offered_digests(&p, &envelopes)
                        .is_some_and(|d| batch_digest(&eid, &d) == d_b);
                    Ok((same, envelopes))
                })
                .await?;
                if same {
                    let after = Some(After { eid, batch: n });
                    return Ok((Outcome::Reply(WardenToHub::CustodyAck(ack)), after));
                }
                envelopes
            }
            None => envelopes,
        };
        // D6.5.5.3: check every envelope as the hub's admission does (census or credential,
        // voter signature and, in a verified election, the ballot proof), so the hub is not
        // trusted for any of it; then recompute every pkgDigest and D_b from the bytes.
        let core = self.core.clone();
        let params = self.core.with_csp_key(row.params.clone());
        let rows = blocking(move || {
            let census = core.batch_census(&params, &envelopes)?;
            let threads = wardens_protocol::parallel::threads(MAX_PROOF_THREADS);
            let keys = wardens_protocol::parallel::map(&envelopes, threads, envelope_key);
            let known: Vec<bool> = match locked(&core.checked_offers).get(&eid) {
                Some(c) if c.batch == (n, prev_head) => {
                    keys.iter().map(|k| c.envelopes.contains(k)).collect()
                }
                _ => Vec::new(),
            };
            check_batch_known(
                &params,
                census.as_ref(),
                core.validator.as_deref(),
                &envelopes,
                crate::OFFER_FORM,
                &known,
            )
            .and_then(|()| cast_at_not_ahead(&envelopes, now))
            .map_err(|e| {
                core.metrics.batch_refused();
                refused(ErrorCode::BatchRejected, &e.to_string())
            })?;
            let packages = envelopes.into_iter().map(|e| e.package).collect();
            let (digests, rows) = package_rows(&params, packages, cts)
                .ok_or_else(|| refused(ErrorCode::BadRequest, "malformed package"))?;
            if batch_digest(&eid, &digests) != d_b {
                return Err(refused(
                    ErrorCode::BadRequest,
                    "D_b does not recompute from the packages",
                ));
            }
            // Only this offer's envelopes, once bound to its D_b: a re-offer is a subset of it.
            locked(&core.checked_offers)
                .entry(eid)
                .or_default()
                .of(n, prev_head)
                .envelopes = keys.into_iter().collect();
            Ok(rows)
        })
        .await?;
        // A replay of a stored package is refused before anything is opened, NACKed or queued
        // for a complaint (SPEC.md "Admission-time complaints").
        let rows2 = rows.clone();
        let cap = store::validated_cap(row.params.voter_cap());
        self.core
            .db(move |c| {
                let tx = c.transaction()?;
                store::check_offer_replay(&tx, &eid, n, &rows2)?;
                if !late {
                    let validated: Vec<store::ValidatedIn> = rows2
                        .iter()
                        .map(|r| (r.digest, r.voter_id, r.cast_at))
                        .collect();
                    store::record_validated(&tx, &eid, &validated, cap)?;
                }
                tx.commit()?;
                Ok(())
            })
            .await
            .inspect_err(|e| self.core.count_refusal(e))?;
        // Verified elections: every package must open here before anything is acked; the ones
        // that do not are NACKed, kept to prove their complaint, and nothing is stored.
        let opened = if row.params.verified() {
            let (core, r2, rows2) = (self.core.clone(), row.clone(), rows.clone());
            match blocking(move || nack_unopenable(&core, &r2, n, prev_head, d_b, &rows2)).await? {
                Opened::Nack(nack) => {
                    return Ok((Outcome::Reply(WardenToHub::CustodyNack(nack)), None));
                }
                Opened::All => true,
                Opened::Unchecked => false,
            }
        } else {
            // A custodian acks only what it can open later (SPEC.md "Custody"): no usable
            // seed, no ack.
            let (core, r2) = (self.core.clone(), row.clone());
            blocking(move || core.load_seed(&r2).map(drop)).await?;
            false
        };
        // D6.5.5.4: durable store (one transaction, synchronous=FULL) before any ack; the voter
        // cap is checked in that transaction.
        let cap = row.params.voter_cap();
        self.core
            .db(move |c| {
                if store::pending(c, &eid, n)? != Some((prev_head, d_b)) {
                    let statuses: Vec<_> = rows
                        .iter()
                        .enumerate()
                        .map(|(pos, r)| (n, pos as u32, r.digest, store::Status::Ok))
                        .collect();
                    store::store_pending(c, &eid, n, &prev_head, &d_b, &rows, cap)?;
                    // Already opened above: the background open has nothing left to do.
                    if opened {
                        store::set_statuses(c, &eid, &statuses)?;
                    }
                }
                Ok(())
            })
            .await
            .inspect_err(|e| self.core.count_refusal(e))?;
        #[cfg(feature = "test-hooks")]
        if self
            .core
            .crash_at(crate::hooks::NodeCrashPoint::AfterPackagesStored)
        {
            return Ok((Outcome::Silent, None));
        }
        let after = Some(After { eid, batch: n });
        // Preflight F13: a repeated offer re-sends the stored ack; no new signature.
        if let Some(ack) = self
            .core
            .db(move |c| store::ack_for(c, &eid, n, &d_b))
            .await?
        {
            return Ok((Outcome::Reply(WardenToHub::CustodyAck(ack)), after));
        }
        // D6.5.5.5: sign and store the ack; the reply is sent by the caller, then we open.
        let core = self.core.clone();
        let index = row.my_index;
        let ack = blocking(move || {
            let t = Instant::now();
            let ack =
                CustodyAck::create(eid, n, prev_head, d_b, k, index, &core.sk, &mut os_rng())?;
            core.metrics.ack_signed(t.elapsed());
            core.with_db(|c| store::store_ack(c, &ack))?;
            Ok(ack)
        })
        .await?;
        tracing::debug!(election = %hex32(&eid), batch = n, k, "custody ack");
        Ok((Outcome::Reply(WardenToHub::CustodyAck(ack)), after))
    }

    pub(crate) async fn on_batch_committed(
        &self,
        eid: ElectionId,
        n: u32,
        d_b: Digest,
        log_head: Digest,
    ) -> Result<Outcome, NodeError> {
        locked(&self.core.checked_offers).remove(&eid);
        let row = self
            .core
            .db(move |c| store::election(c, &eid))
            .await?
            .ok_or_else(|| refused(ErrorCode::NotFound, "unknown election"))?;
        let Some(genesis) = row.genesis else {
            self.catch_up(&eid).await?;
            return Ok(Outcome::Reply(WardenToHub::Ok));
        };
        let marked = self
            .core
            .db(move |c| {
                if let Some(entry) = store::committed_entry(c, &eid, n)? {
                    return Ok(entry == (d_b, log_head));
                }
                let (count, head) = store::committed_count_and_head(c, &eid, &genesis)?;
                // The head is recomputed locally from our own pending entry: nothing from the
                // push is trusted beyond "this pending entry was committed".
                if n == count
                    && store::pending(c, &eid, n)? == Some((head, d_b))
                    && log_head_next(&head, n, &d_b) == log_head
                {
                    return store::mark_committed(c, &eid, n, &d_b, &log_head);
                }
                Ok(false)
            })
            .await?;
        if !marked {
            self.catch_up(&eid).await?;
        }
        // Complaints are proved once their package is committed: start them now, during voting.
        if row.params.verified() {
            self.core.kick_prover(eid);
        }
        Ok(Outcome::Reply(WardenToHub::Ok))
    }
}
