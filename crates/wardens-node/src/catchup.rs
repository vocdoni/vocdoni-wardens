//! D6.8 catch-up over HTTP. Everything the hub serves is checked against this warden's own
//! `TrustedWardens` and its own ceremony data before anything is stored: the key set (and that
//! it holds this warden's stored key over the stored params), the log head chain from genesis
//! with every certificate, and `D_b`/`K` recomputed from each batch's bytes. No ack is sent.
use wardens_crypto::Digest;
use wardens_protocol::ElectionId;
use wardens_protocol::batch::verify_log;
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

        let entries = self.api.log(&eid).await?.entries;
        let core = self.core.clone();
        let params = row.params.clone();
        let (entries, head) = blocking(move || {
            let head = verify_log(&params, &core.trusted, &genesis, &entries)
                .map_err(|e| verify_err(format!("log: {e}")))?;
            Ok((entries, head))
        })
        .await?;
        let len = u32::try_from(entries.len()).map_err(|_| verify_err("log too long"))?;
        let local: Vec<(Digest, Digest)> = entries.iter().map(|e| (e.d_b, e.log_head)).collect();
        let count = self
            .core
            .db(move |c| {
                let (count, _) = store::committed_count_and_head(c, &eid, &genesis)?;
                if count > len {
                    return Ok(Err("hub log is shorter than the local log"));
                }
                for (n, want) in (0..count).zip(&local) {
                    if store::committed_entry(c, &eid, n)?.as_ref() != Some(want) {
                        return Ok(Err("hub log diverges from the local log"));
                    }
                }
                Ok(Ok(count))
            })
            .await?
            .map_err(verify_err)?;

        for (n, entry) in (count..len).zip(entries.into_iter().skip(count as usize)) {
            let b = self.api.batch(&eid, n).await?;
            if b.entry != entry {
                return Err(verify_err(format!(
                    "batch {n} does not match its log entry"
                )));
            }
            let core = self.core.clone();
            let params = row.params.clone();
            let rows = blocking(move || {
                b.entry
                    .cert
                    .verify_with_packages(&params, &core.trusted, &b.packages)
                    .map_err(|e| verify_err(format!("batch {n}: {e}")))?;
                Ok(package_rows(b.packages).1)
            })
            .await?;
            self.core
                .db(move |c| store::store_committed(c, &eid, &entry, &rows))
                .await?;
            self.core.spawn_open(eid, Some(n));
            tracing::info!(election = %hex32(&eid), batch = n, "caught up batch");
        }
        Ok(Some((len, head)))
    }
}
