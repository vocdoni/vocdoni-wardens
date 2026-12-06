//! Organizer side (D5.1): fill the params, sign, create, close and follow an election.
use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use wardens_crypto::{UserSigningKey, os_rng, random_bytes};
use wardens_protocol::ElectionId;
use wardens_protocol::VoterId;
use wardens_protocol::WardenId;
use wardens_protocol::ceremony::VerifiedKeySet;
use wardens_protocol::params::{
    ElectionParams, FLAG_ALLOW_THETA_ONE, FLAG_VERIFIED, PARAMS_VERSION, RevoteParams,
    TrustedWardens, census_root, compute_election_id, dummy_root, sign_close, sign_create,
    sign_extend,
};
use wardens_protocol::state::ElectionState;
use wardens_protocol::wire::{
    CloseElection, CreateElection, DummyMaterial, ExtendTallyDeadline, ResultResponse,
};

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
    /// `None`: the connected trusted wardens in ascending `WardenId` order, first `nu`.
    pub committee: Option<Vec<WardenId>>,
    /// Verified elections: epochs and dummy voters (hidden revotes); default outside them.
    pub revotes: RevoteSpec,
}

/// Hidden-revote settings of a verified election (README "Hidden revotes"). The dummy ids are
/// derived from `dummies`, sorted, and fixed in the signed params by `dummy_root`.
#[derive(Clone, Debug, Default)]
pub struct RevoteSpec {
    pub epoch_secs: u32,
    pub dummies_min: u32,
    pub dummies_max: u32,
    pub max_epoch_intake: u32,
    pub min_selected: u32,
    /// Each dummy voter's enrolment secret and CSP credential, handed to the hub.
    pub dummies: Vec<DummyMaterial>,
}

impl RevoteSpec {
    /// The signed params for these settings (zero when there are no dummies).
    fn params(&self) -> Result<RevoteParams, SdkError> {
        if self.dummies.is_empty() {
            return Ok(RevoteParams::default());
        }
        let mut ids: Vec<_> = self.dummies.iter().map(DummyMaterial::voter_id).collect();
        ids.sort_unstable();
        Ok(RevoteParams {
            dummy_root: dummy_root(&ids)?,
            dummy_count: u32::try_from(ids.len())
                .map_err(|_| SdkError::InvalidInput("too many dummies"))?,
            epoch_secs: self.epoch_secs,
            dummies_min: self.dummies_min,
            dummies_max: self.dummies_max,
            max_epoch_intake: self.max_epoch_intake,
            min_selected: self.min_selected,
        })
    }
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

    /// Fills the params completely (fresh nonce, election id, committee, sorted deduplicated
    /// census, dummy root), validates them against `trusted`, signs and POSTs. Enrolment is
    /// closed by then: the census and the dummy list are fixed in the signed params (RH6).
    pub async fn create_election(
        &self,
        spec: ElectionSpec,
        census: Vec<VoterId>,
        trusted: &TrustedWardens,
    ) -> Result<ElectionParams, SdkError> {
        let mut census = census;
        census.sort_unstable();
        census.dedup();
        let committee = match spec.committee {
            Some(c) => c,
            None => self.default_committee(spec.nu, trusted).await?,
        };
        let organizer_pk = self.sk.public_key().as_bytes().to_vec();
        let mut rng = os_rng();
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
            census_root: census_root(&census)?,
            census_size: u32::try_from(census.len())
                .map_err(|_| SdkError::InvalidInput("census too large"))?,
            committee,
            revotes: spec.revotes.params()?,
        };
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| SdkError::InvalidInput("system clock before the unix epoch"))?
            .as_secs();
        params.validate(trusted, Some(now))?;
        let organizer_sig = sign_create(&params, &self.sk, &mut rng)?;
        let resp = self
            .client
            .create_election(&CreateElection {
                params: params.clone(),
                census,
                organizer_sig,
                dummies: spec.revotes.dummies,
            })
            .await?;
        if resp.election_id != params.election_id {
            return Err(VerifyError::WrongElection.into());
        }
        if let Ok(mut m) = self.created.lock() {
            m.insert(params.election_id, params.clone());
        }
        Ok(params)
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

    /// Polls until the key set exists, then verifies it locally (D5.5). The key set must be of
    /// this election and, when this organizer created it, carry exactly the created params.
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
                let vks = key_set.verify(trusted, None).map_err(VerifyError::KeySet)?;
                if vks.params.election_id != *id {
                    return Err(VerifyError::WrongElection.into());
                }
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

    pub async fn close(&self, id: &ElectionId) -> Result<ElectionState, SdkError> {
        let organizer_sig = sign_close(id, &self.sk, &mut os_rng())?;
        let resp = self
            .client
            .close(&CloseElection {
                election_id: *id,
                organizer_sig,
            })
            .await?;
        Ok(resp.state)
    }

    /// Moves the tally deadline to `tally_deadline` (unix seconds): later than the current one,
    /// sent before it passes, within the hub's `max_tally_deadline` of the close. Returns the
    /// deadline the hub set.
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
