//! D6.8 catch-up over HTTP. Everything the hub serves is checked against this warden's own
//! `TrustedWardens` and its own ceremony data before anything is stored: the key set (and that
//! it holds this warden's stored key over the stored params), the log head chain with every
//! certificate, and `D_b`/`K` recomputed from each batch's bytes. No ack is sent. The local
//! committed log is already verified, so only the entries after it are verified (chained from
//! the local head), and nothing is fetched when the hub reports the local `(count, head)`.
//! Every envelope is checked as for a custody offer: census, voter signature and proof.
use wardens_crypto::Digest;
use wardens_protocol::ElectionId;
use wardens_protocol::admission::check_batch;
use wardens_protocol::batch::{batch_digest, verify_log_from};
use wardens_protocol::ceremony::WardenElectionKey;
use wardens_protocol::wire::{ErrorCode, decode, hex32};

use crate::custody::package_rows;
use crate::error::NodeError;
use crate::hub_api::HubApi;
use crate::{Node, blocking, store};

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

        // Nothing new: the hub's log is where the local verified log already is (no GET /log).
        let (count, local_head) = self
            .core
            .db(move |c| store::committed_count_and_head(c, &eid, &genesis))
            .await?;
        if (info.batch_count, info.log_head) == (count, Some(local_head)) {
            return Ok(Some((count, local_head)));
        }

        let entries = self.api.log(&eid).await?.entries;
        let len = u32::try_from(entries.len()).map_err(|_| verify_err("log too long"))?;
        let local: Vec<(Digest, Digest)> = entries.iter().map(|e| (e.d_b, e.log_head)).collect();
        let (count, local_head) = self
            .core
            .db(move |c| {
                let (count, head) = store::committed_count_and_head(c, &eid, &genesis)?;
                if count > len {
                    return Ok(Err("hub log is shorter than the local log"));
                }
                let stored = store::committed_entries(c, &eid)?;
                if stored.len() != count as usize || local.get(..stored.len()) != Some(&stored[..])
                {
                    return Ok(Err("hub log diverges from the local log"));
                }
                Ok(Ok((count, head)))
            })
            .await?
            .map_err(verify_err)?;
        // The hub's prefix is the local, already verified log: verify only the new entries,
        // chained from the local head (positions, head links and every certificate, once).
        let core = self.core.clone();
        let params = row.params.clone();
        let (entries, head) = blocking(move || {
            let new = entries.get(count as usize..).unwrap_or_default();
            let head = verify_log_from(&params, &core.trusted, count, &local_head, new)
                .map_err(|e| verify_err(format!("log: {e}")))?;
            Ok((entries, head))
        })
        .await?;

        // Batch n + 1 is fetched while batch n is checked; at most two are held.
        let mut next = match count < len {
            true => Some(self.api.batch(&eid, count).await),
            false => None,
        };
        for (n, entry) in (count..len).zip(entries.into_iter().skip(count as usize)) {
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
            let core = self.core.clone();
            let params = self.core.with_csp_key(row.params.clone());
            let check = blocking(move || {
                let census = core.batch_census(&params, &b.envelopes)?;
                check_batch(
                    &params,
                    census.as_ref(),
                    core.validator.as_deref(),
                    &b.envelopes,
                    crate::OFFER_FORM,
                )
                .map_err(|e| {
                    core.metrics.batch_refused();
                    verify_err(format!("batch {n}: {e}"))
                })?;
                let packages: Vec<Vec<u8>> = b.envelopes.into_iter().map(|e| e.package).collect();
                // This warden's own ciphertext of each package, from the served full form.
                let layout = wardens_protocol::package::PackageLayout::new(&params);
                let cts = (packages.iter())
                    .map(|p| {
                        let r = layout.ct_range(index)?;
                        p.get(r).map(<[u8]>::to_vec)
                    })
                    .collect::<Option<Vec<_>>>()
                    .ok_or_else(|| verify_err(format!("batch {n}: malformed package")))?;
                // The certificate was verified with the log entry it equals: only `K` and `D_b`
                // are left to recompute from the bytes.
                let (digests, rows) = package_rows(&params, packages, cts)
                    .ok_or_else(|| verify_err(format!("batch {n}: malformed package")))?;
                if u32::try_from(rows.len()).ok() != Some(b.entry.k)
                    || batch_digest(&eid, &digests) != b.entry.d_b
                {
                    return Err(verify_err(format!(
                        "batch {n}: K or D_b does not recompute from the packages"
                    )));
                }
                Ok(rows)
            });
            let fetch = async {
                match n.checked_add(1).filter(|m| *m < len) {
                    Some(m) => Some(self.api.batch(&eid, m).await),
                    None => None,
                }
            };
            let (rows, fetched) = tokio::join!(check, fetch);
            let rows = rows?;
            next = fetched;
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
}
