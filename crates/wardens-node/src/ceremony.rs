//! D5.3 key ceremony: validate against the local `TrustedWardens`, fetch and check the ballot
//! policy and the census, durably write `rho_i` (file and directory fsynced) **before** the key
//! is returned, sign `WardenElectionKey`.
use wardens_ballot::validator::policy_of;
use wardens_crypto::{KemSeed, os_rng};
use wardens_protocol::ceremony::WardenElectionKey;
use wardens_protocol::params::{CensusEntry, ElectionParams};
use wardens_protocol::wire::{ErrorCode, WardenToHub, decode, encode, hex32};

use crate::error::NodeError;
use crate::hub_api::HubApi;
use crate::{Core, Node, Outcome, blocking, now_secs, store};

/// D5.3 checks of a ceremony request, nothing fetched yet; returns this warden's committee index.
fn check_request(core: &Core, params: &ElectionParams, sig: &[u8]) -> Result<u8, NodeError> {
    params
        .validate(&core.trusted, Some(now_secs()))
        .map_err(|e| NodeError::refused(ErrorCode::InvalidParams, e.to_string()))?;
    params
        .verify_create_sig(sig)
        .map_err(|e| NodeError::refused(ErrorCode::BadSignature, e.to_string()))?;
    // No key for an election whose packages could never be checked.
    core.matrix(params)?;
    params.index_of(&core.warden_id).ok_or_else(|| {
        NodeError::refused(
            ErrorCode::InvalidParams,
            "this warden is not in the committee",
        )
    })
}

/// A repeated request returns the stored key, never a new one (D5.3).
fn stored_key(
    core: &Core,
    params: &ElectionParams,
) -> Result<Option<WardenElectionKey>, NodeError> {
    let Some(row) = core.with_db(|c| store::election(c, &params.election_id))? else {
        return Ok(None);
    };
    if row.params != *params {
        return Err(NodeError::refused(
            ErrorCode::Conflict,
            "a different ceremony is stored for this election id",
        ));
    }
    Ok(Some(decode::<WardenElectionKey>(&row.election_key)?))
}

/// The key of a ceremony whose policy is registered: the stored one, or a new seed made durable,
/// then the election row. Its caller unregisters the policy when this fails without a row.
fn store_key(
    core: &Core,
    params: &ElectionParams,
    organizer_sig: &[u8],
    index: u8,
    census: &[CensusEntry],
    policy_bytes: &[u8],
    now: u64,
) -> Result<WardenElectionKey, NodeError> {
    let eid = params.election_id;
    if let Some(key) = stored_key(core, params)? {
        return Ok(key);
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
    let key = WardenElectionKey::create(params, index, &seed, &core.sk, &mut os_rng())
        .map_err(|e| NodeError::refused(ErrorCode::Internal, e.to_string()))?;
    drop(seed);
    let key_bytes = encode(&key)?;
    let inserted = core.with_db(|c| {
        store::insert_election(
            c,
            params,
            organizer_sig,
            index,
            &key_bytes,
            census,
            policy_bytes,
            now,
        )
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
}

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
        let (p, sig) = (params.clone(), organizer_sig.clone());
        let (index, stored) = blocking(move || {
            let index = check_request(&core, &p, &sig)?;
            Ok((index, stored_key(&core, &p)?))
        })
        .await?;
        if let Some(key) = stored {
            return Ok(Outcome::Reply(WardenToHub::ElectionKey(key)));
        }
        // The policy comes from the hub, untrusted: only the one whose rules and wardens params
        // the organizer signed passes. A failure keys nothing; the hub's next request retries.
        let policy_bytes = self.api.policy(&params.election_id).await?;
        let p = params.clone();
        let policy = blocking(move || {
            policy_of(&p, &policy_bytes)
                .map(|policy| (policy, policy_bytes))
                .map_err(|e| NodeError::refused(ErrorCode::InvalidParams, format!("policy: {e}")))
        })
        .await?;
        // In census mode every ballot is checked against this census: it is fetched and checked
        // against the signed census root and the policy's weight bounds before any key exists.
        // A CSP election has none: its ballots carry credentials.
        let census = match params.csp_key() {
            Some(_) => Vec::new(),
            None => self.api.census(&params.election_id).await?,
        };
        let core = self.core.clone();
        let eid = params.election_id;
        let key = blocking(move || {
            let now = now_secs();
            let (policy, policy_bytes) = policy;
            params
                .check_creation_census(&census, Some(policy.max_weight))
                .map_err(|e| NodeError::refused(ErrorCode::CensusMismatch, e.to_string()))?;
            if params.csp_key().is_none() {
                policy
                    .check_census(&census)
                    .map_err(|e| NodeError::refused(ErrorCode::CensusMismatch, e.to_string()))?;
            }
            core.validator
                .register(&policy)
                .map_err(|e| NodeError::refused(ErrorCode::InvalidParams, e.to_string()))?;
            let eid = params.election_id;
            let keyed = store_key(
                &core,
                &params,
                &organizer_sig,
                index,
                &census,
                &policy_bytes,
                now,
            );
            // Whatever failed after the registration, a policy without its row would stay
            // registered until a restart.
            if keyed.is_err() && matches!(core.with_db(|c| store::has_election(c, &eid)), Ok(false))
            {
                core.validator.unregister(&eid);
            }
            keyed
        })
        .await?;
        self.core.gate.hold(eid);
        Ok(Outcome::Reply(WardenToHub::ElectionKey(key)))
    }
}
