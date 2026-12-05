//! D6.5 custody intake in the order store -> ack -> open, and D6.7 `BatchCommitted`.
use std::time::Instant;

use wardens_crypto::{Digest, os_rng};
use wardens_protocol::batch::{CustodyAck, batch_digest, log_head_next, package_digests};
use wardens_protocol::validator::check_verified_batch;
use wardens_protocol::wire::{ErrorCode, MAX_BATCH_PACKAGES, WardenToHub, hex32};
use wardens_protocol::{ElectionId, VoterId};

use crate::error::NodeError;
use crate::hub_api::HubApi;
use crate::store::{self, PackageRow};
use crate::{After, Handled, Node, Outcome, blocking};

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

/// Package rows with `pkgDigest` recomputed from the bytes.
pub(crate) fn package_rows(packages: Vec<Vec<u8>>) -> (Vec<Digest>, Vec<PackageRow>) {
    let digests = package_digests(&packages);
    let rows = packages
        .into_iter()
        .zip(&digests)
        .map(|(bytes, d)| PackageRow {
            digest: *d,
            voter_id: voter_id_of(&bytes),
            nonce: nonce_of(&bytes),
            bytes,
        })
        .collect();
    (digests, rows)
}

fn refused(code: ErrorCode, detail: &str) -> NodeError {
    NodeError::refused(code, detail)
}

impl<A: HubApi> Node<A> {
    pub(crate) async fn on_custody_offer(
        &self,
        eid: ElectionId,
        n: u32,
        prev_head: Digest,
        d_b: Digest,
        packages: Vec<Vec<u8>>,
        proofs: Vec<Vec<u8>>,
    ) -> Handled {
        let row = self
            .core
            .db(move |c| store::election(c, &eid))
            .await?
            .ok_or_else(|| refused(ErrorCode::NotFound, "unknown election"))?;
        if row.halted || row.closing_seen || row.hub_state.is_terminal() || row.secrets_destroyed {
            return Err(refused(
                ErrorCode::InvalidState,
                "offers are refused once the election is closing",
            ));
        }
        let k = u32::try_from(packages.len())
            .ok()
            .filter(|k| *k >= 1)
            .ok_or_else(|| refused(ErrorCode::BadRequest, "empty batch"))?;
        if k > MAX_BATCH_PACKAGES {
            return Err(refused(
                ErrorCode::BadRequest,
                "batch has more than MAX_BATCH_PACKAGES packages",
            ));
        }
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
        // D6.5.5.3: recompute every pkgDigest and D_b from the bytes; in a verified election
        // also check every ballot proof, so an altered or unproven package is never acked.
        let core = self.core.clone();
        let params = row.params.clone();
        let rows = blocking(move || {
            if params.verified() {
                check_verified_batch(&params, core.validator.as_deref(), &packages, &proofs)
                    .map_err(|e| {
                        core.metrics.batch_refused();
                        refused(ErrorCode::BatchRejected, &e.to_string())
                    })?;
            }
            let (digests, rows) = package_rows(packages);
            if batch_digest(&eid, &digests) != d_b {
                return Err(refused(
                    ErrorCode::BadRequest,
                    "D_b does not recompute from the packages",
                ));
            }
            Ok(rows)
        })
        .await?;
        // D6.5.5.4: durable store (one transaction, synchronous=FULL) before any ack.
        self.core
            .db(move |c| {
                if store::pending(c, &eid, n)? != Some((prev_head, d_b)) {
                    store::store_pending(c, &eid, n, &prev_head, &d_b, &rows)?;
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
