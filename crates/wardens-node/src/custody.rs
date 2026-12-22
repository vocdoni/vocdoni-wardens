//! D6.5 custody intake in the order store -> ack -> open, and D6.7 `BatchCommitted`. A
//! protocol 14 offer names each package by digest and body address; it is acked only from bodies
//! this warden verified (the verified set, `record.rs`), fetched on the offer when missing.
use std::time::Instant;

use std::collections::HashSet;
use std::sync::Arc;
use wardens_crypto::{Digest, USER_PK_LEN, USER_SIG_LEN, os_rng};

use wardens_crypto::KemDecapsKey;
use wardens_protocol::admission::{BatchCheckError, check_batch_known, check_cast_at};
use wardens_protocol::batch::{CustodyAck, CustodyNack, batch_digest, log_head_next};
use wardens_protocol::package::{
    BallotEnvelope, ENVELOPE_VERSION, PackageLayout, header_cast_at, kem_ct_digest, pkg_digest,
};
use wardens_protocol::params::{ElectionParams, Eligibility};
use wardens_protocol::validator::MAX_PROOF_THREADS;
use wardens_protocol::wire::{
    AdmissionError, BATCH_FRAMING_BYTES, ErrorCode, HubToWarden, MAX_BATCH_BYTES,
    MAX_BATCH_PACKAGES, OFFER_FETCH_WAIT, WardenToHub, batch_public_bytes, hex32,
    public_envelope_bytes,
};
use wardens_protocol::{ElectionId, VoterId};

use crate::bodies::{ANY_LEN, Item};
use crate::error::NodeError;
use crate::hub_api::HubApi;
use crate::record;
use crate::store::{self, ElectionRow, HeldBody, PackageRow};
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

/// `cd_i` of warden `index`'s slot of public-form package `bytes` (offered, caught up or
/// stored); `None` if the bytes are not a package of that length.
pub(crate) fn cd_of(params: &ElectionParams, bytes: &[u8], index: u8) -> Option<Digest> {
    let layout = PackageLayout::new(params);
    if bytes.len() != layout.public_len() {
        return None;
    }
    bytes.get(layout.cd_range(index)?)?.try_into().ok()
}

/// `pkgDigest` of each offered or caught-up package, recomputed from its public-form bytes.
pub(crate) fn offered_package_digests(packages: &[Vec<u8>]) -> Vec<Digest> {
    packages.iter().map(|p| pkg_digest(p)).collect()
}

/// The offer's own ciphertexts of the packages held (SPEC.md "Custody", step 3): 1,088 bytes
/// each, hashing to `cd_i` of this warden's slot. A failure is the hub's: the whole offer is
/// refused, with no ack, NACK, complaint or `bad_transport`, before `BodiesMissing`.
pub(crate) fn check_held_cts(
    core: &Core,
    params: &ElectionParams,
    index: u8,
    held: &[Option<HeldBody>],
    cts: &[Vec<u8>],
) -> Result<(), NodeError> {
    if core.ct_check_off() {
        return Ok(());
    }
    let bound = cts.len() == held.len()
        && held.iter().zip(cts).all(|(h, ct)| {
            let Some(h) = h else { return true };
            let ct = wardens_crypto::Ciphertext::from_slice(ct);
            ct.is_ok_and(|ct| cd_of(params, &h.package, index) == Some(kem_ct_digest(&ct)))
        });
    if !bound {
        return Err(refused(
            ErrorCode::BadRequest,
            "own ciphertexts missing or not bound to the packages (hub fault)",
        ));
    }
    Ok(())
}

/// `batch_public_bytes` of an offer of these public-form packages: each envelope holds a voter
/// key and signature, and a credential signature in a CSP election (SPEC.md "Limits", P6).
fn offer_public_bytes(params: &ElectionParams, packages: &[Vec<u8>]) -> usize {
    let csp = matches!(params.eligibility, Eligibility::Csp { .. });
    let stub = BallotEnvelope {
        version: ENVELOPE_VERSION,
        package: Vec::new(),
        voter_pk: vec![0; USER_PK_LEN],
        voter_sig: vec![0; USER_SIG_LEN],
        validity_proof: None,
        csp_sig: csp.then(|| vec![0; USER_SIG_LEN]),
    };
    let per = public_envelope_bytes(&stub);
    (packages.iter()).fold(BATCH_FRAMING_BYTES, |acc, p| {
        acc.saturating_add(per.saturating_add(p.len()))
    })
}

/// Package rows with `pkgDigest` recomputed from the public-form bytes, stored with this
/// warden's own ciphertext `cts[k]` and body address `body_hashes[k]` each; `None` if the counts
/// differ.
pub(crate) fn package_rows(
    packages: Vec<Vec<u8>>,
    cts: Vec<Vec<u8>>,
    body_hashes: &[Digest],
) -> Option<(Vec<Digest>, Vec<PackageRow>)> {
    if packages.len() != cts.len() || packages.len() != body_hashes.len() {
        return None;
    }
    let digests = offered_package_digests(&packages);
    let mut rows = Vec::with_capacity(packages.len());
    for (((bytes, d), own_ct), h) in packages.into_iter().zip(&digests).zip(cts).zip(body_hashes) {
        rows.push(PackageRow {
            digest: *d,
            voter_id: voter_id_of(&bytes),
            nonce: nonce_of(&bytes),
            cast_at: header_cast_at(&bytes).unwrap_or(0),
            bytes,
            own_ct,
            body_hash: Some(*h),
        });
    }
    Some((digests, rows))
}

/// The lists of a custody offer, in position order.
pub(crate) struct Offered {
    pub(crate) digests: Vec<Digest>,
    pub(crate) body_hashes: Vec<Digest>,
    pub(crate) cts: Vec<Vec<u8>>,
}

/// An offer's counts (SPEC.md "Custody", step 1): its three lists of equal length, from 1 to
/// `MAX_BATCH_PACKAGES`; otherwise `BadRequest` before anything else is done with it.
pub(crate) fn check_offer_counts(
    digests: usize,
    body_hashes: usize,
    cts: usize,
) -> Result<u32, NodeError> {
    if digests != body_hashes || digests != cts {
        return Err(refused(
            ErrorCode::BadRequest,
            "offer lists of unequal length (digests, body hashes, ciphertexts)",
        ));
    }
    if digests > MAX_BATCH_PACKAGES as usize {
        return Err(refused(
            ErrorCode::BadRequest,
            "batch has more than MAX_BATCH_PACKAGES packages",
        ));
    }
    u32::try_from(digests)
        .ok()
        .filter(|k| *k >= 1)
        .ok_or_else(|| refused(ErrorCode::BadRequest, "empty batch"))
}

/// Per election: what the last offer of its pending batch `(batch_no, prev_head)` opened, so a
/// re-offer of that batch after a NACK opens only what changed (SPEC.md "Custody"), and the
/// verified set's signal and recent failures (`record.rs`).
#[derive(Default)]
pub(crate) struct CheckedOffer {
    batch: (u32, Digest),
    /// Package digests of the last opened offer that opened here: its entries only, so a hub
    /// cannot grow it.
    opened: HashSet<Digest>,
    pub(crate) set: record::SetState,
}

impl CheckedOffer {
    /// Entries of the re-offer cache, for the bound's test.
    #[cfg(feature = "test-hooks")]
    pub(crate) fn len(&self) -> usize {
        self.opened.len()
    }
}

impl CheckedOffer {
    fn of(&mut self, n: u32, prev_head: Digest) -> &mut CheckedOffer {
        if self.batch != (n, prev_head) {
            self.batch = (n, prev_head);
            self.opened.clear();
        }
        self
    }

    /// Forgets the offer once its batch is committed; the set's state stays.
    pub(crate) fn committed(&mut self) {
        self.batch = Default::default();
        self.opened.clear();
    }
}

/// The bodies an offer or a caught-up batch names, by position: held in the verified set (or a
/// pending batch), or `None`; and the first position whose body fails its check here.
pub(crate) struct Bodies {
    pub(crate) held: Vec<Option<HeldBody>>,
    /// The first body rejected here: its position, code and admission reason.
    pub(crate) rejected: Option<(usize, ErrorCode, Option<AdmissionError>)>,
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
        .entry(eid)
        .or_default()
        .of(n, prev_head)
        .opened
        .clone();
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

/// The size limits of a caught-up batch (SPEC.md "Limits"), checked before anything else is
/// done with it: at most `MAX_BATCH_PACKAGES` packages and `MAX_BATCH_BYTES` public bytes.
pub(crate) fn check_batch_size(envelopes: &[BallotEnvelope]) -> Result<(), NodeError> {
    if envelopes.len() > MAX_BATCH_PACKAGES as usize {
        return Err(refused(
            ErrorCode::BadRequest,
            "batch has more than MAX_BATCH_PACKAGES packages",
        ));
    }
    if batch_public_bytes(envelopes) > MAX_BATCH_BYTES {
        return Err(refused(
            ErrorCode::BadRequest,
            "batch is over MAX_BATCH_BYTES",
        ));
    }
    Ok(())
}

/// The session's early refusal of a custody offer with bad counts, before it is queued.
pub(crate) fn oversized_offer(msg: &HubToWarden) -> Option<NodeError> {
    match msg {
        HubToWarden::CustodyOffer {
            digests,
            body_hashes,
            cts,
            ..
        } => check_offer_counts(digests.len(), body_hashes.len(), cts.len()).err(),
        _ => None,
    }
}

/// The refusal detail of a body rejected here: the admission reason, as `check_batch` names it.
pub(crate) fn rejected_detail(pos: usize, code: ErrorCode, why: Option<AdmissionError>) -> String {
    let head = format!("package {pos}: its body fails its check here ({code:?})");
    match why {
        Some(why) => format!("{head}: {why:?}"),
        None => head,
    }
}

fn refused(code: ErrorCode, detail: &str) -> NodeError {
    NodeError::refused(code, detail)
}

impl<A: HubApi> Node<A> {
    /// The bodies `items` (`(pkg_digest, body_hash)`) name: from the set (or, if `logged`, the
    /// log), the others fetched first unless `!fetch` and awaited until recorded or failed, at
    /// most `OFFER_FETCH_WAIT`. A body rejected here fails from every source.
    pub(crate) async fn bodies_of(
        &self,
        row: &ElectionRow,
        items: Vec<(Digest, Digest)>,
        fetch: bool,
        logged: bool,
    ) -> Result<Bodies, NodeError> {
        let eid = row.election_id;
        let deadline = tokio::time::Instant::now() + OFFER_FETCH_WAIT;
        let core = &self.core;
        let lookup = |want: Vec<(Digest, Digest)>| {
            core.db(move |c| store::held_bodies(c, &eid, &want, logged))
        };
        // Final from the first check; `InvalidState` (clock) only from this offer's own fetch.
        let rejected = |held: &[Option<HeldBody>], since: Option<Instant>| {
            (items.iter().zip(held).enumerate())
                .filter(|(_, (_, h))| h.is_none())
                .find_map(|(pos, ((_, body), _))| {
                    let f = record::failure(core, eid, body)?;
                    let fresh = since.is_some_and(|s| f.at >= s);
                    let rejects =
                        matches!(f.code, ErrorCode::BadSignature | ErrorCode::BatchRejected)
                            || (fresh && f.code == ErrorCode::InvalidState);
                    rejects.then_some((pos, f.code, f.why))
                })
        };
        let mut held = lookup(items.clone()).await?;
        if let Some(r) = rejected(&held, None) {
            return Ok(Bodies {
                held,
                rejected: Some(r),
            });
        }
        let missing = |held: &[Option<HeldBody>]| -> Vec<(Digest, Digest)> {
            (items.iter().zip(held))
                .filter(|(_, h)| h.is_none())
                .map(|(i, _)| *i)
                .collect()
        };
        let todo = missing(&held);
        if todo.is_empty() || !fetch {
            return Ok(Bodies {
                held,
                rejected: None,
            });
        }
        let changes = record::changes(core, eid);
        let asked = Instant::now();
        let urgent = (todo.iter())
            .map(|&(pkg_digest, body_hash)| Item {
                pkg_digest,
                body_hash,
                len: ANY_LEN,
                seq: None,
            })
            .collect();
        let fetcher = self.fetcher().clone();
        blocking(move || {
            fetcher.urgent(eid, urgent);
            Ok(())
        })
        .await?;
        loop {
            let woken = changes.notified();
            tokio::pin!(woken);
            woken.as_mut().enable();
            let todo = missing(&held);
            if todo.is_empty() {
                break;
            }
            let mut got = lookup(todo).await?.into_iter();
            for h in held.iter_mut().filter(|h| h.is_none()) {
                *h = got.next().flatten();
            }
            if let Some(r) = rejected(&held, Some(asked)) {
                return Ok(Bodies {
                    held,
                    rejected: Some(r),
                });
            }
            // Settled once each missing body failed after it was asked for.
            let open = (missing(&held).into_iter())
                .any(|(_, b)| record::failure(core, eid, &b).is_none_or(|f| f.at < asked));
            if !open {
                break;
            }
            tokio::select! {
                _ = woken => {}
                _ = tokio::time::sleep_until(deadline) => break,
                _ = tokio::time::sleep(std::time::Duration::from_millis(500)) => {}
            }
        }
        Ok(Bodies {
            held,
            rejected: None,
        })
    }

    /// An offer of stored batch `n` (pending or committed, same `D_b`) must name the bodies
    /// stored with it; otherwise `Conflict`, and no stored ack goes back (SPEC.md "Custody").
    async fn check_same_bodies(
        &self,
        eid: ElectionId,
        n: u32,
        body_hashes: &[Digest],
    ) -> Result<(), NodeError> {
        let stored = self
            .core
            .db(move |c| store::batch_body_hashes(c, &eid, n))
            .await?;
        let same = stored.len() == body_hashes.len()
            && (stored.iter().zip(body_hashes)).all(|(s, h)| s.is_none_or(|s| s == *h));
        if !same {
            return Err(refused(
                ErrorCode::Conflict,
                "batch is stored with other body addresses",
            ));
        }
        Ok(())
    }

    /// The shortcuts that re-send a stored ack (a committed batch, an exact retransmission)
    /// check the offered ciphertexts against the stored packages of batch `n`, as the full
    /// path checks them against the held bodies (SPEC.md "Custody").
    async fn check_stored_cts(
        &self,
        row: &ElectionRow,
        n: u32,
        digests: &[Digest],
        cts: Vec<Vec<u8>>,
    ) -> Result<(), NodeError> {
        if self.core.ct_check_off() {
            return Ok(());
        }
        let eid = row.election_id;
        let stored = self
            .core
            .db(move |c| store::batch_packages(c, &eid, n))
            .await?;
        let (p, index, digests) = (row.params.clone(), row.my_index, digests.to_vec());
        blocking(move || {
            let bound = stored.len() == digests.len()
                && stored.len() == cts.len()
                && (stored.iter().zip(&digests).zip(&cts)).all(|(((_, d, bytes), want), ct)| {
                    let ct = wardens_crypto::Ciphertext::from_slice(ct);
                    d == want
                        && ct.is_ok_and(|ct| cd_of(&p, bytes, index) == Some(kem_ct_digest(&ct)))
                });
            if !bound {
                return Err(refused(
                    ErrorCode::BadRequest,
                    "own ciphertexts missing or not bound to the packages (hub fault)",
                ));
            }
            Ok(())
        })
        .await
    }

    /// SPEC.md "Custody": counts and stored bodies, the verified set (fetching what it lacks),
    /// own ciphertexts, `BodiesMissing`, the late rule, then the order-dependent checks on the
    /// stored bytes, open, store and ack. When the offer was read does not matter.
    pub(crate) async fn on_custody_offer(
        &self,
        eid: ElectionId,
        n: u32,
        prev_head: Digest,
        d_b: Digest,
        offer: Offered,
    ) -> Handled {
        let row = self
            .core
            .db(move |c| store::election(c, &eid))
            .await?
            .ok_or_else(|| refused(ErrorCode::NotFound, "unknown election"))?;
        // SPEC.md "Custody", step 1: the counts, before any other work on the offer.
        let k = check_offer_counts(
            offer.digests.len(),
            offer.body_hashes.len(),
            offer.cts.len(),
        )?;
        let Offered {
            digests,
            body_hashes,
            cts,
        } = offer;
        if row.halted || row.closing_seen || row.hub_state.is_terminal() || row.secrets_destroyed {
            return Err(refused(
                ErrorCode::InvalidState,
                "offers are refused once the election is closing",
            ));
        }
        // SPEC.md "Custody": no ack outside the signed voting window, give or take the clock
        // skew allowed for the close, so a hub cannot extend voting past `end`. After it, only
        // packages whose bodies were verified here before it are acked (the late rule).
        let now = now_secs();
        if now.saturating_add(CLOSE_SKEW) < row.params.start {
            return Err(refused(
                ErrorCode::InvalidState,
                "offer outside the voting window [start, end]",
            ));
        }
        let deadline = row.end_time.saturating_add(CLOSE_SKEW);
        // An election without a stored census acks nothing (its bodies cannot verify).
        let (core, p) = (self.core.clone(), row.params.clone());
        blocking(move || core.batch_census(&p, &[]).map(drop)).await?;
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
            // Only an offer whose digests bind its `D_b` is an offer of the stored batch.
            if batch_digest(&eid, &digests) == d_b {
                self.check_same_bodies(eid, n, &body_hashes).await?;
            }
            self.check_stored_cts(&row, n, &digests, cts).await?;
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
        // The stored pending batch offered again: its bodies must be the stored ones. An exact
        // retransmission of what this warden acked (preflight F13), same `(n, prev_head, D_b,
        // K)` with `D_b` binding the digests, gets the stored ack without any other work.
        let pending_same = batch_digest(&eid, &digests) == d_b
            && self
                .core
                .db(move |c| Ok(store::pending(c, &eid, n)? == Some((prev_head, d_b))))
                .await?;
        if pending_same {
            self.check_same_bodies(eid, n, &body_hashes).await?;
            let stored = self
                .core
                .db(move |c| store::ack_for(c, &eid, n, &d_b))
                .await?
                .filter(|a| (a.prev_head, a.k) == (prev_head, k));
            if let Some(ack) = stored {
                self.check_stored_cts(&row, n, &digests, cts).await?;
                let after = Some(After { eid, batch: n });
                return Ok((Outcome::Reply(WardenToHub::CustodyAck(ack)), after));
            }
        }
        // Step 2: every body from the verified set, the rest fetched now; none is fetched past
        // the deadline, as it could not be verified in time.
        let past = now > deadline;
        let items = digests
            .iter()
            .copied()
            .zip(body_hashes.iter().copied())
            .collect();
        let Bodies { held, rejected } = self.bodies_of(&row, items, !past, false).await?;
        if let Some((pos, code, why)) = rejected {
            self.core.metrics.batch_refused();
            return Err(refused(
                ErrorCode::BatchRejected,
                &rejected_detail(pos, code, why),
            ));
        }
        // Step 3: the own ciphertexts of the packages held; a failure wins over what is missing.
        let (core, p, index) = (self.core.clone(), row.params.clone(), row.my_index);
        let (held, cts) = blocking(move || {
            check_held_cts(&core, &p, index, &held, &cts)?;
            Ok((held, cts))
        })
        .await?;
        // The late rule: a package is acked only if its body was verified by end + CLOSE_SKEW.
        if (held.iter().flatten()).any(|h| h.verified_at.is_some_and(|t| t > deadline)) {
            return Err(refused(
                ErrorCode::InvalidState,
                "a body was verified here after end + CLOSE_SKEW",
            ));
        }
        // Step 4: what is still missing; the fetches go on and their bodies stay in the set.
        let missing: Vec<Digest> = (digests.iter().zip(&held))
            .filter(|(_, h)| h.is_none())
            .map(|(d, _)| *d)
            .collect();
        if !missing.is_empty() {
            if past {
                return Err(refused(
                    ErrorCode::InvalidState,
                    "after end + CLOSE_SKEW only bodies verified here before it are acked",
                ));
            }
            tracing::info!(election = %hex32(&eid), batch = n, missing = missing.len(),
                "custody offer: bodies missing");
            return Ok((
                Outcome::Reply(WardenToHub::BodiesMissing {
                    election_id: eid,
                    batch_no: n,
                    d_b,
                    digests: missing,
                }),
                None,
            ));
        }
        let packages: Vec<Vec<u8>> = held.into_iter().flatten().map(|h| h.package).collect();
        // Step 5, on the stored bytes: size (P6), in-batch repeats, clock, then every pkgDigest
        // and D_b recomputed. Eligibility, signature and proof were checked when each body was.
        let core = self.core.clone();
        let params = row.params.clone();
        let rows = blocking(move || {
            if offer_public_bytes(&params, &packages) > MAX_BATCH_BYTES {
                return Err(refused(
                    ErrorCode::BadRequest,
                    "batch is over MAX_BATCH_BYTES",
                ));
            }
            let envelopes: Vec<BallotEnvelope> = (packages.into_iter())
                .map(|package| BallotEnvelope {
                    version: ENVELOPE_VERSION,
                    package,
                    voter_pk: Vec::new(),
                    voter_sig: Vec::new(),
                    validity_proof: None,
                    csp_sig: None,
                })
                .collect();
            let known = vec![true; envelopes.len()];
            check_batch_known(&params, None, None, &envelopes, crate::OFFER_FORM, &known)
                .and_then(|()| cast_at_not_ahead(&envelopes, now))
                .map_err(|e| {
                    core.metrics.batch_refused();
                    refused(ErrorCode::BatchRejected, &e.to_string())
                })?;
            let packages = envelopes.into_iter().map(|e| e.package).collect();
            let (recomputed, rows) =
                package_rows(packages, cts, &body_hashes).ok_or_else(|| {
                    refused(
                        ErrorCode::BadRequest,
                        "own ciphertexts do not match the packages",
                    )
                })?;
            if recomputed != digests {
                return Err(refused(
                    ErrorCode::BadRequest,
                    "a body's package is not the digest the offer names",
                ));
            }
            if batch_digest(&eid, &recomputed) != d_b {
                return Err(refused(
                    ErrorCode::BadRequest,
                    "D_b does not recompute from the packages",
                ));
            }
            Ok(Arc::new(rows))
        })
        .await?;
        // A replay of a stored package is refused before anything is opened, NACKed or queued
        // for a complaint (SPEC.md "Admission-time complaints").
        let r = rows.clone();
        let stored = self
            .core
            .db(move |c| {
                store::check_offer_replay(c, &eid, n, &r)?;
                store::ack_for(c, &eid, n, &d_b)
            })
            .await
            .inspect_err(|e| self.core.count_refusal(e))?;
        // D6.5.5.5: with no ack stored for `(n, D_b)` (a stored one is re-sent, F13), it is signed
        // while the packages open and sent only after the store below commits it; a NACK or a
        // refusal drops it unsent.
        let signing = stored.is_none().then(|| {
            let (core, index) = (self.core.clone(), row.my_index);
            tokio::task::spawn_blocking(move || {
                let t = Instant::now();
                let ack =
                    CustodyAck::create(eid, n, prev_head, d_b, k, index, &core.sk, &mut os_rng());
                core.metrics.ack_signed(t.elapsed());
                ack
            })
        });
        // Every package must open here before anything is acked; the ones that do not are
        // NACKed, kept to prove their complaint, and nothing is stored.
        let (core, r2, rows2) = (self.core.clone(), row.clone(), rows.clone());
        let opened =
            match blocking(move || nack_unopenable(&core, &r2, n, prev_head, d_b, &rows2)).await? {
                Opened::Nack(nack) => {
                    return Ok((Outcome::Reply(WardenToHub::CustodyNack(nack)), None));
                }
                Opened::All => true,
                Opened::Unchecked => false,
            };
        let ack = match signing {
            Some(s) => Some(s.await.map_err(|e| NodeError::Join(e.to_string()))??),
            None => None,
        };
        #[cfg(feature = "test-hooks")]
        if ack.is_some()
            && self
                .core
                .crash_at(crate::hooks::NodeCrashPoint::AfterAckSigned)
        {
            return Ok((Outcome::Silent, None));
        }
        // D6.5.5.4: one durable transaction (synchronous=FULL) stores the packages, their
        // statuses and the ack before any ack is sent; the voter cap is checked in it.
        let cap = row.params.voter_cap();
        let ack = self
            .core
            .db(move |c| {
                store::store_custody(
                    c,
                    &eid,
                    n,
                    &prev_head,
                    &d_b,
                    &rows,
                    cap,
                    opened,
                    ack.as_ref(),
                )
            })
            .await
            .inspect_err(|e| self.core.count_refusal(e))?
            .ok_or(NodeError::Store(store::StoreError::Corrupt("custody ack")))?;
        #[cfg(feature = "test-hooks")]
        if self
            .core
            .crash_at(crate::hooks::NodeCrashPoint::AfterPackagesStored)
        {
            return Ok((Outcome::Silent, None));
        }
        tracing::debug!(election = %hex32(&eid), batch = n, k, "custody ack");
        Ok((
            Outcome::Reply(WardenToHub::CustodyAck(ack)),
            Some(After { eid, batch: n }),
        ))
    }

    pub(crate) async fn on_batch_committed(
        &self,
        eid: ElectionId,
        n: u32,
        d_b: Digest,
        log_head: Digest,
    ) -> Result<Outcome, NodeError> {
        if let Some(c) = locked(&self.core.checked_offers).get_mut(&eid) {
            c.committed();
        }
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
        self.core.kick_prover(eid);
        Ok(Outcome::Reply(WardenToHub::Ok))
    }
}
