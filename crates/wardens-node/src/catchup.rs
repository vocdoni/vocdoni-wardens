//! D6.8 catch-up over HTTP, and this warden's own ciphertexts of each caught-up batch over its
//! authenticated session (SPEC.md "Custody"). Everything the hub serves is checked against this
//! warden's own `TrustedWardens` and its own ceremony data before anything is stored: the key set
//! (and that it holds this warden's stored key over the stored params), the log head chain with
//! every certificate, and `D_b`/`K` recomputed from each batch's bytes. No ack is sent. The local
//! committed log is already verified, so only the entries after it are verified (chained from the
//! local head), and nothing is fetched when the hub reports the local `(count, head)`. Every
//! envelope is checked as for a custody offer, from the body its batch names (read from the hub):
//! census, voter signature and proof. A batch is stored only with a bound own ciphertext for
//! each of its packages, in one transaction, and committed packages that lack theirs are
//! repaired even when the public log is in sync.
use wardens_crypto::Digest;
use wardens_protocol::ElectionId;
use wardens_protocol::admission::check_batch;
use wardens_protocol::batch::{batch_digest, verify_log_from};
use wardens_protocol::ceremony::WardenElectionKey;
use wardens_protocol::package::{BallotEnvelope, kem_ct_digest};
use wardens_protocol::wire::{ErrorCode, decode, hex32};

use crate::custody::{cd_of, package_rows};
use crate::error::NodeError;
use crate::hub_api::HubApi;
use crate::store::ElectionRow;
use crate::{Node, blocking, store};

/// Tries of one ciphertext fetch whose session ended, timed out or was busy; the next poll
/// starts over (SPEC.md "Custody").
pub const FETCH_TRIES: u32 = 3;

fn verify_err(what: impl Into<String>) -> NodeError {
    NodeError::Verify(what.into())
}

impl<A: HubApi> Node<A> {
    /// Brings the local committed log up to the hub's verified log. Returns the local
    /// `(count, head)` afterwards, or `None` while the hub has no key set (not `Ready` yet).
    pub(crate) async fn catch_up(
        &self,
        eid: &ElectionId,
    ) -> Result<Option<(u32, Digest)>, NodeError> {
        let eid = *eid;
        let row = self
            .core
            .db(move |c| store::election(c, &eid))
            .await?
            .ok_or_else(|| NodeError::refused(ErrorCode::NotFound, "unknown election"))?;
        let info = self.api.election(&eid).await?;
        if info.params != row.params {
            return Err(verify_err("hub serves different params for this election"));
        }
        // A terminal election's ciphertexts are gone at the hub, a destroyed or expired one's
        // here: nothing is fetched or stored.
        let terminal = info.state.is_terminal();
        let Some(key_set) = info.key_set else {
            return Ok(None);
        };
        let core = self.core.clone();
        let params = row.params.clone();
        let index = row.my_index;
        let my_key = row.election_key.clone();
        let genesis = blocking(move || {
            let vks = key_set
                .verify(&core.trusted, None)
                .map_err(|e| verify_err(format!("key set: {e}")))?;
            // Preflight F13: the key set is over the stored params and holds our stored key.
            if vks.params_digest != params.digest() {
                return Err(verify_err(
                    "key set params_digest differs from the stored params",
                ));
            }
            let mine = decode::<WardenElectionKey>(&my_key)?;
            let listed = usize::from(index)
                .checked_sub(1)
                .and_then(|i| key_set.keys.get(i));
            if listed != Some(&mine) {
                return Err(verify_err(
                    "key set does not hold this warden's election key",
                ));
            }
            Ok(vks.genesis)
        })
        .await?;
        if !self
            .core
            .db(move |c| store::set_genesis(c, &eid, &genesis))
            .await?
        {
            return Err(verify_err("genesis differs from the stored one"));
        }

        let (count, local_head) = self
            .core
            .db(move |c| store::committed_count_and_head(c, &eid, &genesis))
            .await?;
        if terminal || row.secrets_destroyed || self.core.seed_expired(&row) {
            return Ok(Some((count, local_head)));
        }
        // Checked apart from the public log, whose sync a failed repair does not hold up: own
        // ciphertexts missing here are fetched again, and the next poll retries what failed.
        if let Err(e) = self.repair_own_cts(&row).await {
            self.core
                .hub_failed(&eid, &e, "own ciphertext repair failed");
        }
        // Nothing new: the hub's log is where the local verified log already is (no GET /log).
        if (info.batch_count, info.log_head) == (count, Some(local_head)) {
            return Ok(Some((count, local_head)));
        }

        if info.batch_count < count {
            return Err(verify_err("hub log is shorter than the local log"));
        }
        // Only the entries after the local log are asked for. A hub that ignores `from` sends
        // the whole log: its prefix must then be the local log as stored.
        let mut entries = self.api.log(&eid, count).await?.entries;
        let (count, local_head) = if entries.first().is_some_and(|e| e.batch_no < count) {
            let len = u32::try_from(entries.len()).map_err(|_| verify_err("log too long"))?;
            let local: Vec<(Digest, Digest)> =
                entries.iter().map(|e| (e.d_b, e.log_head)).collect();
            let at = self
                .core
                .db(move |c| {
                    let (count, head) = store::committed_count_and_head(c, &eid, &genesis)?;
                    if count > len {
                        return Ok(Err("hub log is shorter than the local log"));
                    }
                    let stored = store::committed_entries(c, &eid)?;
                    if stored.len() != count as usize
                        || local.get(..stored.len()) != Some(&stored[..])
                    {
                        return Ok(Err("hub log diverges from the local log"));
                    }
                    Ok(Ok((count, head)))
                })
                .await?
                .map_err(verify_err)?;
            entries.drain(..at.0 as usize);
            at
        } else {
            (count, local_head)
        };
        // Only the new entries are verified, chained from the local head (positions, head links
        // and every certificate, once): a suffix that does not start there is refused.
        let core = self.core.clone();
        let params = row.params.clone();
        let (entries, head) = blocking(move || {
            let head = verify_log_from(&params, &core.trusted, count, &local_head, &entries)
                .map_err(|e| verify_err(format!("log: {e}")))?;
            Ok((entries, head))
        })
        .await?;
        let len = u32::try_from(entries.len())
            .ok()
            .and_then(|k| count.checked_add(k))
            .ok_or_else(|| verify_err("log too long"))?;
        let mut entries = entries.into_iter().peekable();
        // A batch held pending here with the logged `D_b` is committed from the local bytes,
        // under the entry verified above: no `GET /batches/{n}` (SPEC.md "Custody").
        let mut count = count;
        if let Some(first) = entries.peek() {
            let (n, d_b, log_head) = (count, first.d_b, first.log_head);
            let mine = self
                .core
                .db(move |c| {
                    if store::pending(c, &eid, n)? != Some((local_head, d_b)) {
                        return Ok(false);
                    }
                    store::mark_committed(c, &eid, n, &d_b, &log_head)
                })
                .await?;
            if mine {
                crate::locked(&self.core.checked_offers).remove(&eid);
                entries.next();
                count += 1;
                tracing::info!(election = %hex32(&eid), batch = n, "pending batch committed from the log");
            }
        }

        // Batch n + 1 is fetched while batch n is checked; at most two are held.
        let mut next = match count < len {
            true => Some(self.api.batch(&eid, count).await),
            false => None,
        };
        for (n, entry) in (count..len).zip(entries) {
            let b = next
                .take()
                .ok_or_else(|| verify_err(format!("batch {n} not fetched")))??;
            if b.entry != entry {
                return Err(verify_err(format!(
                    "batch {n} does not match its log entry"
                )));
            }
            crate::custody::check_batch_size(&b.envelopes)
                .map_err(|e| verify_err(format!("batch {n}: {e}")))?;
            if b.body_hashes.len() != b.envelopes.len() {
                return Err(verify_err(format!(
                    "batch {n}: not one body address per package"
                )));
            }
            // Each proof is in the body the batch names; its envelope must be the one served.
            let bodies = self.fetch_bodies(&row, &b.body_hashes, None).await;
            let mut envelopes = Vec::with_capacity(bodies.len());
            for (body, public) in bodies.into_iter().zip(&b.envelopes) {
                let body =
                    body.ok_or_else(|| verify_err(format!("batch {n}: a body is missing")))?;
                let same = BallotEnvelope {
                    validity_proof: None,
                    ..body.clone()
                } == *public;
                if !same || public.validity_proof.is_some() {
                    return Err(verify_err(format!(
                        "batch {n}: a body is not the envelope served"
                    )));
                }
                envelopes.push(body);
            }
            let body_hashes = b.body_hashes;
            let core = self.core.clone();
            let params = self.core.with_csp_key(row.params.clone());
            let check = blocking(move || {
                let census = core.batch_census(&params, &envelopes)?;
                check_batch(
                    &params,
                    census.as_ref(),
                    Some(&*core.validator),
                    &envelopes,
                    crate::OFFER_FORM,
                )
                .map_err(|e| {
                    core.metrics.batch_refused();
                    verify_err(format!("batch {n}: {e}"))
                })?;
                let packages: Vec<Vec<u8>> = envelopes.into_iter().map(|e| e.package).collect();
                // The certificate was verified with the log entry it equals: only `K` and `D_b`
                // are left to recompute from the bytes.
                let digests = crate::custody::offered_package_digests(&packages);
                if u32::try_from(digests.len()).ok() != Some(b.entry.k)
                    || batch_digest(&eid, &digests) != b.entry.d_b
                {
                    return Err(verify_err(format!(
                        "batch {n}: K or D_b does not recompute from the packages"
                    )));
                }
                let cds = (packages.iter())
                    .map(|p| cd_of(&params, p, index))
                    .collect::<Option<Vec<_>>>()
                    .ok_or_else(|| verify_err(format!("batch {n}: malformed package")))?;
                Ok((packages, digests, cds))
            });
            let fetch = async {
                match n.checked_add(1).filter(|m| *m < len) {
                    Some(m) => Some(self.api.batch(&eid, m).await),
                    None => None,
                }
            };
            let (checked, fetched) = tokio::join!(check, fetch);
            let (packages, digests, cds) = checked?;
            next = fetched;
            let cts = self
                .fetch_own_cts(&row, n, &entry.d_b, &digests, &cds)
                .await?;
            let rows = blocking(move || {
                Ok(package_rows(packages, cts, &body_hashes).map(|(_, rows)| rows))
            })
            .await?
            .ok_or_else(|| verify_err(format!("batch {n}: own ciphertexts miscounted")))?;
            let cap = row.params.voter_cap();
            self.core
                .db(move |c| store::store_committed(c, &eid, &entry, &rows, cap))
                .await
                .inspect_err(|e| self.core.count_refusal(e))?;
            self.core.spawn_open(eid, Some(n));
            tracing::info!(election = %hex32(&eid), batch = n, "caught up batch");
        }
        Ok(Some((len, head)))
    }

    /// This warden's own ciphertexts of logged batch `n`, fetched over its session and checked
    /// against the verified public batch (SPEC.md "Custody"). Any mismatch is a hub fault:
    /// nothing of the batch is stored and the next poll tries again.
    pub(crate) async fn fetch_own_cts(
        &self,
        row: &ElectionRow,
        n: u32,
        d_b: &Digest,
        digests: &[Digest],
        cds: &[Digest],
    ) -> Result<Vec<Vec<u8>>, NodeError> {
        let eid = row.election_id;
        let mut tries = 0;
        let fetched = loop {
            tries += 1;
            match self.api.ciphertexts(&eid, n, d_b).await {
                Ok(f) => break f,
                Err(
                    NodeError::Http(_)
                    | NodeError::Unreachable(_)
                    | NodeError::Hub {
                        code: ErrorCode::Busy,
                        ..
                    },
                ) if tries < FETCH_TRIES => {}
                Err(e) => return Err(e),
            }
        };
        let bad =
            move |why: &str| verify_err(format!("batch {n}: own ciphertexts: {why} (hub fault)"));
        if (
            fetched.election_id,
            fetched.batch_no,
            fetched.d_b,
            fetched.index,
        ) != (eid, n, *d_b, row.my_index)
        {
            return Err(bad("answer for another election, batch or index"));
        }
        if self.core.ct_check_off() {
            return Ok(fetched.cts.into_iter().map(|(_, ct)| ct).collect());
        }
        let (digests, cds) = (digests.to_vec(), cds.to_vec());
        // A batch of hashes, off the executor.
        blocking(move || {
            if fetched.cts.len() != digests.len() || cds.len() != digests.len() {
                return Err(bad("not one per package"));
            }
            let mut cts = Vec::with_capacity(digests.len());
            for (((d, ct), want), cd) in fetched.cts.into_iter().zip(&digests).zip(&cds) {
                let bound = wardens_crypto::Ciphertext::from_slice(&ct)
                    .is_ok_and(|c| kem_ct_digest(&c) == *cd);
                if d != *want || !bound {
                    return Err(bad("not bound to the packages"));
                }
                cts.push(ct);
            }
            Ok(cts)
        })
        .await
    }

    /// Fetches again the own ciphertexts that committed packages lack here, batch by batch,
    /// checked as at catch-up (SPEC.md "Custody"), and opens what they complete.
    pub(crate) async fn repair_own_cts(&self, row: &ElectionRow) -> Result<(), NodeError> {
        let eid = row.election_id;
        let todo = self
            .core
            .db(move |c| store::batches_missing_own_cts(c, &eid))
            .await?;
        for (n, d_b) in todo {
            let stored = self
                .core
                .db(move |c| store::batch_packages(c, &eid, n))
                .await?;
            let (params, index) = (row.params.clone(), row.my_index);
            let cds = (stored.iter())
                .map(|(_, _, bytes)| cd_of(&params, bytes, index))
                .collect::<Option<Vec<_>>>()
                .ok_or_else(|| verify_err(format!("batch {n}: stored package malformed")))?;
            let digests: Vec<Digest> = stored.iter().map(|(_, d, _)| *d).collect();
            let cts = self.fetch_own_cts(row, n, &d_b, &digests, &cds).await?;
            let rows: Vec<(u32, Vec<u8>)> =
                (stored.iter().map(|(pos, ..)| *pos)).zip(cts).collect();
            self.core
                .db(move |c| store::repair_own_cts(c, &eid, n, &rows))
                .await?;
            self.core.spawn_open(eid, Some(n));
            tracing::info!(election = %hex32(&eid), batch = n, "own ciphertexts repaired");
        }
        Ok(())
    }
}
