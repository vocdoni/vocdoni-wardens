//! D5.3 key ceremony: validate against the local `TrustedWardens`, durably write `rho_i`
//! (file and directory fsynced) **before** the key is returned, sign `WardenElectionKey`.
use wardens_crypto::Digest;
use wardens_crypto::{KemSeed, os_rng};
use wardens_protocol::ElectionId;
use wardens_protocol::ceremony::{ElectionKeySet, FlagKeyAck, WardenElectionKey, open_flag_key};
use wardens_protocol::params::ElectionParams;
use wardens_protocol::wire::{ErrorCode, WardenToHub, decode, encode, hex32};
use wardens_protocol::zero::ZeroPackage;

use crate::error::NodeError;
use crate::hub_api::HubApi;
use crate::{Node, Outcome, blocking, now_secs, store};

impl<A: HubApi> Node<A> {
    pub(crate) async fn on_key_ceremony(
        &self,
        params: ElectionParams,
        organizer_sig: Vec<u8>,
    ) -> Result<Outcome, NodeError> {
        #[cfg(feature = "test-hooks")]
        if self.core.hooks.ignore_ceremony {
            return Ok(Outcome::Silent);
        }
        let core = self.core.clone();
        let key = blocking(move || {
            let now = now_secs();
            params
                .validate(&core.trusted, Some(now))
                .map_err(|e| NodeError::refused(ErrorCode::InvalidParams, e.to_string()))?;
            params
                .verify_create_sig(&organizer_sig)
                .map_err(|e| NodeError::refused(ErrorCode::BadSignature, e.to_string()))?;
            let index = params.index_of(&core.warden_id).ok_or_else(|| {
                NodeError::refused(
                    ErrorCode::InvalidParams,
                    "this warden is not in the committee",
                )
            })?;
            let eid = params.election_id;
            // A repeated request returns the stored key, never a new one (D5.3).
            if let Some(row) = core.with_db(|c| store::election(c, &eid))? {
                if row.params != params {
                    return Err(NodeError::refused(
                        ErrorCode::Conflict,
                        "a different ceremony is stored for this election id",
                    ));
                }
                return Ok(decode::<WardenElectionKey>(&row.election_key)?);
            }
            if core.is_dead() {
                return Err(NodeError::Stopped);
            }
            // The row is inserted only after the seed is durable, and the reply only after the
            // row: a seed without a row is an orphan destroyed at start-up (preflight F10).
            let seed = match core.secrets.read_seed(&eid)? {
                Some(s) => s,
                None => {
                    let s = KemSeed::generate(&mut os_rng());
                    core.secrets.write_seed(&eid, &s)?;
                    s
                }
            };
            #[cfg(feature = "test-hooks")]
            if let Some(f) = &core.hooks.on_seed_written {
                f(eid, *seed.as_bytes());
            }
            let key = WardenElectionKey::create(&params, index, &seed, &core.sk, &mut os_rng())
                .map_err(|e| NodeError::refused(ErrorCode::Internal, e.to_string()))?;
            drop(seed);
            let key_bytes = encode(&key)?;
            let inserted = core.with_db(|c| {
                store::insert_election(c, &params, &organizer_sig, index, &key_bytes, now)
            });
            match inserted {
                Ok(()) => {}
                // A dead node stores and deletes nothing; the orphan goes at start-up.
                Err(NodeError::Stopped) => return Err(NodeError::Stopped),
                Err(e) => {
                    // No row references this seed and no key was sent: destroy it now (D8)
                    // rather than leave an orphan until the next start-up. Never touch the
                    // seed of an election whose row does exist.
                    if !core.with_db(|c| store::has_election(c, &eid))? {
                        core.secrets.destroy(&eid)?;
                        tracing::warn!(election = %hex32(&eid), error = %e,
                            "key ceremony: storing the election failed; seed destroyed");
                    }
                    return Err(e);
                }
            }
            tracing::info!(election = %hex32(&eid), index, "key ceremony: election key created");
            Ok(key)
        })
        .await?;
        Ok(Outcome::Reply(WardenToHub::ElectionKey(key)))
    }

    /// Verified elections: the hub's flag-key encapsulation for this warden. The tag must open
    /// from this election's seed (constant time); the ack is signed once and re-sent unchanged.
    /// `Kf_i` is not stored: it decapsulates again from the seed, and goes with it.
    pub(crate) async fn on_flag_key(
        &self,
        eid: ElectionId,
        index: u8,
        ct: Vec<u8>,
        tag: Digest,
    ) -> Result<Outcome, NodeError> {
        let core = self.core.clone();
        let ack = blocking(move || {
            let row = core
                .with_db(|c| store::election(c, &eid))?
                .ok_or_else(|| NodeError::refused(ErrorCode::NotFound, "unknown election"))?;
            if !row.params.verified() || index != row.my_index {
                return Err(NodeError::refused(
                    ErrorCode::BadRequest,
                    "flag key outside a verified election or for another index",
                ));
            }
            if let Some((ct0, tag0, ack)) = core.with_db(|c| store::flag_key(c, &eid))? {
                if (ct0, tag0) != (ct, tag) {
                    return Err(NodeError::refused(
                        ErrorCode::Conflict,
                        "a different flag key is stored for this election",
                    ));
                }
                return Ok(ack);
            }
            let seed = core.load_seed(&row)?.ok_or_else(|| {
                NodeError::refused(ErrorCode::InvalidState, "election seed destroyed")
            })?;
            if open_flag_key(&row.params, index, &seed, &ct, &tag).is_none() {
                return Err(NodeError::refused(
                    ErrorCode::BadRequest,
                    "flag-key tag does not match the decapsulated key",
                ));
            }
            drop(seed);
            let ack = FlagKeyAck::create(&row.params, index, tag, &core.sk, &mut os_rng())
                .map_err(|e| NodeError::refused(ErrorCode::Internal, e.to_string()))?;
            let msg = WardenToHub::FlagKeyAck(ack);
            core.with_db(|c| store::store_flag_key(c, &eid, &ct, &tag, &msg))?;
            tracing::info!(election = %hex32(&eid), index, "flag key accepted");
            Ok(msg)
        })
        .await?;
        Ok(Outcome::Reply(ack))
    }
}

impl<A: HubApi> Node<A> {
    /// Verified elections, every key in: deals this warden's zero package once (RC1) for the
    /// verified key set, through the injected prover; the stored reply is re-sent unchanged.
    pub(crate) async fn on_zero_deal(&self, key_set: ElectionKeySet) -> Result<Outcome, NodeError> {
        let eid = key_set.params.election_id;
        let core = self.core.clone();
        let msg = blocking(move || {
            let row = core
                .with_db(|c| store::election(c, &eid))?
                .ok_or_else(|| NodeError::refused(ErrorCode::NotFound, "unknown election"))?;
            if !row.params.verified() {
                return Err(NodeError::refused(
                    ErrorCode::BadRequest,
                    "zero deal outside a verified election",
                ));
            }
            if let Some(bytes) = core.with_db(|c| store::dealt_zero(c, &eid))? {
                return Ok(decode::<WardenToHub>(&bytes)?);
            }
            if key_set.params != row.params {
                return Err(NodeError::refused(
                    ErrorCode::Conflict,
                    "key set of another election",
                ));
            }
            let mine = decode::<WardenElectionKey>(&row.election_key)?;
            let at = usize::from(row.my_index).saturating_sub(1);
            if key_set.keys.get(at) != Some(&mine) {
                return Err(NodeError::refused(
                    ErrorCode::BadRequest,
                    "key set does not hold this warden's key",
                ));
            }
            let vks = key_set
                .verify(&core.trusted, None)
                .map_err(|e| NodeError::refused(ErrorCode::BadRequest, e.to_string()))?;
            let prover = core.zero_prover.clone().ok_or_else(|| {
                NodeError::refused(ErrorCode::InvalidState, "no zero prover configured")
            })?;
            let (package, proof) = prover
                .deal(&row.params, row.my_index, &vks.eks)
                .map_err(|e| NodeError::refused(ErrorCode::Internal, e.to_string()))?;
            let z = ZeroPackage::create(
                &row.params,
                row.my_index,
                package,
                proof,
                &core.sk,
                &mut os_rng(),
            )
            .map_err(|e| NodeError::refused(ErrorCode::Internal, e.to_string()))?;
            let msg = WardenToHub::ZeroPackage(z.clone());
            let bytes = core.with_db(|c| store::store_dealt_zero(c, &z, &encode(&msg)?))?;
            tracing::info!(election = %hex32(&eid), "zero package dealt");
            Ok(decode::<WardenToHub>(&bytes)?)
        })
        .await?;
        Ok(Outcome::Reply(msg))
    }
}
