//! Organizer side: fill the params, sign, create, close and follow an election.
use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use wardens_crypto::{UserSigningKey, os_rng, random_bytes};
use wardens_protocol::ElectionId;
use wardens_protocol::WardenId;
use wardens_protocol::ceremony::VerifiedKeySet;
use wardens_protocol::credential::CspPublicKey;
use wardens_protocol::params::{
    CensusEntry, ElectionParams, Eligibility, FLAG_ALLOW_THETA_ONE, FLAG_VERIFIED, PARAMS_VERSION,
    TrustedWardens, census_root, compute_election_id, sign_close, sign_create, sign_extend,
};
use wardens_protocol::state::ElectionState;
use wardens_protocol::wire::{CloseElection, CreateElection, ExtendTallyDeadline, ResultResponse};

use crate::client::HubClient;
use crate::error::{SdkError, VerifyError};

const POLL: Duration = Duration::from_millis(200);

#[derive(Clone, Debug)]
pub struct ElectionSpec {
    pub nu: u8,
    pub theta: u8,
    pub quorum_q: u8,
    pub num_fields: u8,
    pub max_value: u64,
    pub start: u64,
    pub end: u64,
    pub allow_theta_one: bool,
    /// Verified mode (`FLAG_VERIFIED`): every ballot needs a validity proof that the hub and
    /// every warden check.
    pub verified: bool,
    /// `ElectionParams::ballot_rules`: the digest of the rules the ballot validator enforces.
    pub ballot_rules: wardens_protocol::Digest,
    /// `None`: the connected trusted wardens in ascending `WardenId` order, first `nu`.
    pub committee: Option<Vec<WardenId>>,
}

pub struct Organizer {
    sk: UserSigningKey,
    client: HubClient,
    created: Mutex<HashMap<ElectionId, ElectionParams>>,
}

impl Organizer {
    pub fn new(sk: UserSigningKey, client: HubClient) -> Self {
        Organizer {
            sk,
            client,
            created: Mutex::new(HashMap::new()),
        }
    }

    /// Fills, validates, signs and POSTs the params, the census sorted by id without repeats.
    /// Weights must be 1 in an unverified election and within the ballot policy's `max_weight`
    /// in a verified one, or those voters cannot vote.
    pub async fn create_election(
        &self,
        spec: ElectionSpec,
        census: Vec<CensusEntry>,
        trusted: &TrustedWardens,
    ) -> Result<ElectionParams, SdkError> {
        let census = sorted_census(census)?;
        let params = self
            .prepare(spec, census_eligibility(&census)?, trusted)
            .await?;
        self.submit(&params, census).await?;
        Ok(params)
    }

    /// A CSP election (SPEC.md "Census and CSP modes"): no census; a voter is eligible with a
    /// credential of `csp_pk`, and at most `max_voters` distinct voters can vote. A verified
    /// election's `ballot_rules` must be derived with `max_voters` as its voter cap.
    pub async fn create_csp_election(
        &self,
        spec: ElectionSpec,
        csp_pk: CspPublicKey,
        max_voters: u32,
        trusted: &TrustedWardens,
    ) -> Result<ElectionParams, SdkError> {
        let eligibility = Eligibility::Csp { csp_pk, max_voters };
        let params = self.prepare(spec, eligibility, trusted).await?;
        self.submit(&params, Vec::new()).await?;
        Ok(params)
    }

    /// The params of a new election, validated against `trusted` and the clock, not yet sent:
    /// a fresh nonce (so a fresh election id) and, without `spec.committee`, the default
    /// committee. A verified election's policy is installed for this id before [`Self::submit`].
    pub async fn prepare(
        &self,
        spec: ElectionSpec,
        eligibility: Eligibility,
        trusted: &TrustedWardens,
    ) -> Result<ElectionParams, SdkError> {
        let committee = match spec.committee {
            Some(c) => c,
            None => self.default_committee(spec.nu, trusted).await?,
        };
        let organizer_pk = self.sk.public_key().as_bytes().to_vec();
        // Fresh 32 random bytes from the OS CSPRNG.
        let organizer_nonce = random_bytes::<32>();
        let params = ElectionParams {
            version: PARAMS_VERSION,
            election_id: compute_election_id(&organizer_pk, &organizer_nonce),
            organizer_nonce,
            nu: spec.nu,
            theta: spec.theta,
            quorum_q: spec.quorum_q,
            num_fields: spec.num_fields,
            max_value: spec.max_value,
            start: spec.start,
            end: spec.end,
            flags: if spec.allow_theta_one {
                FLAG_ALLOW_THETA_ONE
            } else {
                0
            } | if spec.verified { FLAG_VERIFIED } else { 0 },
            organizer_pk,
            eligibility,
            ballot_rules: spec.ballot_rules,
            committee,
        };
        params.validate(trusted, Some(unix_now()?))?;
        Ok(params)
    }

    /// Signs and POSTs `params` (from [`Self::prepare`]) with `census`, sorted by id without
    /// repeats, which must match their census root; empty in CSP mode.
    pub async fn submit(
        &self,
        params: &ElectionParams,
        census: Vec<CensusEntry>,
    ) -> Result<(), SdkError> {
        let census = sorted_census(census)?;
        if params.organizer_pk != self.sk.public_key().as_bytes() {
            return Err(SdkError::InvalidInput("params of another organizer"));
        }
        if params.csp_key().is_none() {
            params.check_census(&census)?;
        } else if !census.is_empty() {
            return Err(SdkError::InvalidInput("a CSP election has no census"));
        }
        let organizer_sig = sign_create(params, &self.sk, &mut os_rng())?;
        let resp = self
            .client
            .create_election(&CreateElection {
                params: params.clone(),
                census,
                organizer_sig,
            })
            .await?;
        if resp.election_id != params.election_id {
            return Err(VerifyError::WrongElection.into());
        }
        if let Ok(mut m) = self.created.lock() {
            m.insert(params.election_id, params.clone());
        }
        Ok(())
    }

    async fn default_committee(
        &self,
        nu: u8,
        trusted: &TrustedWardens,
    ) -> Result<Vec<WardenId>, SdkError> {
        let mut ids: Vec<WardenId> = self
            .client
            .wardens()
            .await?
            .wardens
            .iter()
            .filter(|w| w.connected && trusted.contains(&w.warden_id))
            .map(|w| w.warden_id)
            .collect();
        ids.sort_unstable();
        ids.dedup();
        let needed = usize::from(nu);
        if ids.len() < needed {
            return Err(SdkError::CommitteeUnavailable {
                needed,
                available: ids.len(),
            });
        }
        ids.truncate(needed);
        Ok(ids)
    }

    /// Polls until the key set exists, then verifies it locally, with this organizer's signature
    /// over its params. When this organizer created it, it must carry exactly the created params.
    pub async fn wait_ready(
        &self,
        id: &ElectionId,
        trusted: &TrustedWardens,
        timeout: Duration,
    ) -> Result<VerifiedKeySet, SdkError> {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            let info = self.client.election(id).await?;
            if let ElectionState::Failed(_) = info.state {
                return Err(SdkError::ElectionFailed(info.state));
            }
            if let Some(key_set) = info.key_set {
                let vks =
                    crate::verifier::check_key_set(&key_set, &info.organizer_sig, trusted, id)?;
                let expected = self.created.lock().ok().and_then(|m| m.get(id).cloned());
                if expected.is_some_and(|p| p != vks.params) {
                    return Err(VerifyError::ParamsMismatch.into());
                }
                return Ok(vks);
            }
            if tokio::time::Instant::now() >= deadline {
                return Err(SdkError::Timeout("key ceremony"));
            }
            tokio::time::sleep(POLL).await;
        }
    }

    /// Closes the election with a close issued now: one signed before `start` is refused, by
    /// the hub and by every warden, for good (SPEC.md "Close").
    pub async fn close(&self, id: &ElectionId) -> Result<ElectionState, SdkError> {
        let close = sign_close(id, unix_now()?, &self.sk, &mut os_rng())?;
        let resp = self
            .client
            .close(&CloseElection {
                election_id: *id,
                close,
            })
            .await?;
        Ok(resp.state)
    }

    /// Moves the tally deadline to `tally_deadline` (unix seconds): later than the current one,
    /// sent before it passes, within `MAX_TALLY_DEADLINE` of the close or `end`,
    /// whichever is first. Returns the deadline the hub set.
    pub async fn extend_tally_deadline(
        &self,
        id: &ElectionId,
        tally_deadline: u64,
    ) -> Result<u64, SdkError> {
        let organizer_sig = sign_extend(id, tally_deadline, &self.sk, &mut os_rng())?;
        let resp = self
            .client
            .extend(&ExtendTallyDeadline {
                election_id: *id,
                tally_deadline,
                organizer_sig,
            })
            .await?;
        Ok(resp.tally_deadline)
    }

    /// Polls `GET /result` until the election is terminal.
    pub async fn wait_result(
        &self,
        id: &ElectionId,
        timeout: Duration,
    ) -> Result<ResultResponse, SdkError> {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            let r = self.client.result(id).await?;
            if r.state.is_terminal() {
                return Ok(r);
            }
            if tokio::time::Instant::now() >= deadline {
                return Err(SdkError::Timeout("election result"));
            }
            tokio::time::sleep(POLL).await;
        }
    }
}

/// `census` sorted by voter id without repeated entries; a voter listed with two weights is
/// refused.
fn sorted_census(mut census: Vec<CensusEntry>) -> Result<Vec<CensusEntry>, SdkError> {
    census.sort_unstable();
    census.dedup();
    if census
        .windows(2)
        .any(|w| matches!(w, [a, b] if a.voter_id == b.voter_id))
    {
        return Err(SdkError::InvalidInput(
            "census lists a voter with two weights",
        ));
    }
    Ok(census)
}

/// The census eligibility of `census` (root and size), for [`Organizer::prepare`]; the same
/// census then goes to [`Organizer::submit`].
pub fn census_eligibility(census: &[CensusEntry]) -> Result<Eligibility, SdkError> {
    let census = sorted_census(census.to_vec())?;
    Ok(Eligibility::Census {
        root: census_root(&census)?,
        size: u32::try_from(census.len())
            .map_err(|_| SdkError::InvalidInput("census too large"))?,
    })
}

fn unix_now() -> Result<u64, SdkError> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| SdkError::InvalidInput("system clock before the unix epoch"))?
        .as_secs())
}
