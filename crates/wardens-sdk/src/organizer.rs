//! Organizer side: fill the params, sign, create, close and follow an election.
use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use wardens_ballot::params::StarkElectionParams;
use wardens_crypto::{UserSigningKey, os_rng};
use wardens_protocol::ElectionId;
use wardens_protocol::ceremony::VerifiedKeySet;
use wardens_protocol::credential::CspPublicKey;
use wardens_protocol::params::{CensusEntry, ElectionParams, Eligibility, TrustedWardens};
use wardens_protocol::state::ElectionState;
use wardens_protocol::wire::ResultResponse;

use crate::client::HubClient;
use crate::error::SdkError;
use crate::flow;
pub use crate::flow::{ElectionSpec, census_eligibility};

const POLL: Duration = Duration::from_millis(200);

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

    /// The hub this organizer talks to.
    pub fn client(&self) -> &HubClient {
        &self.client
    }

    pub(crate) fn signing_key(&self) -> &UserSigningKey {
        &self.sk
    }

    /// Fills, validates, signs and POSTs the params with their ballot policy and the census,
    /// sorted by id without repeats; a weight above `spec.max_weight` is refused before sending.
    pub async fn create_election(
        &self,
        spec: ElectionSpec,
        census: Vec<CensusEntry>,
        trusted: &TrustedWardens,
    ) -> Result<StarkElectionParams, SdkError> {
        let census = flow::sorted_census(census)?;
        let policy = self
            .prepare(spec, census_eligibility(&census)?, trusted)
            .await?;
        self.submit(&policy, census).await?;
        Ok(policy)
    }

    /// A CSP election (SPEC.md "Census and CSP modes"): no census; a voter is eligible with a
    /// credential of `csp_pk`, and at most `max_voters` distinct voters can vote, the voter cap
    /// the ballot rules are derived with.
    pub async fn create_csp_election(
        &self,
        spec: ElectionSpec,
        csp_pk: CspPublicKey,
        max_voters: u32,
        trusted: &TrustedWardens,
    ) -> Result<StarkElectionParams, SdkError> {
        let eligibility = Eligibility::Csp { csp_pk, max_voters };
        let policy = self.prepare(spec, eligibility, trusted).await?;
        self.submit(&policy, Vec::new()).await?;
        Ok(policy)
    }

    /// The policy of a new election, its params validated against `trusted` and the clock, not
    /// yet sent: a fresh nonce (so a fresh election id) and, without `spec.committee`, the
    /// default committee.
    pub async fn prepare(
        &self,
        spec: ElectionSpec,
        eligibility: Eligibility,
        trusted: &TrustedWardens,
    ) -> Result<StarkElectionParams, SdkError> {
        let wardens = match spec.committee {
            Some(_) => None,
            None => Some(self.client.wardens().await?),
        };
        flow::prepare(
            spec,
            wardens.as_ref(),
            eligibility,
            self.sk.public_key().as_bytes(),
            trusted,
            unix_now()?,
            &mut os_rng(),
        )
    }

    /// Signs and POSTs the params of `policy` (from [`Self::prepare`]) with the policy and
    /// `census`, sorted by id without repeats, which must match their census root and pass the
    /// policy's weight bound; empty in CSP mode.
    pub async fn submit(
        &self,
        policy: &StarkElectionParams,
        census: Vec<CensusEntry>,
    ) -> Result<(), SdkError> {
        let params = &policy.wardens;
        let census = flow::check_prepared(policy, census, self.sk.public_key().as_bytes())?;
        let organizer_sig = flow::create_signing(params).sign(&self.sk, &mut os_rng())?;
        let req = flow::create_request(policy, census, organizer_sig)?;
        let resp = self.client.create_election(&req).await?;
        flow::check_created(&resp, params)?;
        if let Ok(mut m) = self.created.lock() {
            m.insert(params.election_id, params.clone());
        }
        Ok(())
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
            if info.key_set.is_some() {
                let expected = self.created.lock().ok().and_then(|m| m.get(id).cloned());
                return flow::open_key_set(&info, id, trusted, None, expected.as_ref());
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
        let issued_at = unix_now()?;
        let sig = flow::close_signing(id, issued_at).sign(&self.sk, &mut os_rng())?;
        let req = flow::close_request(id, issued_at, sig, self.sk.public_key().as_bytes())?;
        Ok(self.client.close(&req).await?.state)
    }

    /// Moves the tally deadline to `tally_deadline` (unix seconds): later than the current one,
    /// sent before it passes, within `MAX_TALLY_DEADLINE` of the close or `end`,
    /// whichever is first. Returns the deadline the hub set.
    pub async fn extend_tally_deadline(
        &self,
        id: &ElectionId,
        tally_deadline: u64,
    ) -> Result<u64, SdkError> {
        let sig = flow::extend_signing(id, tally_deadline).sign(&self.sk, &mut os_rng())?;
        let req = flow::extend_request(id, tally_deadline, sig, self.sk.public_key().as_bytes())?;
        Ok(self.client.extend(&req).await?.tally_deadline)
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

fn unix_now() -> Result<u64, SdkError> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| SdkError::InvalidInput("system clock before the unix epoch"))?
        .as_secs())
}
