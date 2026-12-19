//! Voter side: verify the key set locally, then sign a proven ballot and cast it.
use std::time::{SystemTime, UNIX_EPOCH};

use wardens_crypto::{UserSigningKey, os_rng};
use wardens_protocol::Digest;
use wardens_protocol::ElectionId;
use wardens_protocol::VoterId;
use wardens_protocol::ceremony::VerifiedKeySet;
use wardens_protocol::error::PackageError;
use wardens_protocol::package::{BallotEnvelope, full_pkg_digest};
use wardens_protocol::params::{ElectionParams, TrustedWardens, voter_id};

use wardens_protocol::wire::{AdmissionError, SubmitOutcome};

use crate::client::HubClient;
use crate::error::SdkError;
pub use crate::flow::VoterPolicy;
use crate::flow::{self, PendingBallot};

/// The receipt of a ballot the voter built: `pkgDigest` of its package's public form, the form
/// the log holds (SPEC.md "Ballot package"). `env.package` is the full form the voter submits.
pub fn receipt(params: &ElectionParams, env: &BallotEnvelope) -> Result<Digest, SdkError> {
    Ok(full_pkg_digest(params, &env.package)?)
}

/// Fetches the key set and verifies it against the local `TrustedWardens` and the organizer's
/// signature over its params, with the default [`VoterPolicy`] (θ >= 2). This is the only way to obtain a `VerifiedKeySet` through the SDK,
/// so a ballot can only be built over a verified ceremony.
pub async fn fetch_verified_key_set(
    client: &HubClient,
    id: &ElectionId,
    trusted: &TrustedWardens,
) -> Result<VerifiedKeySet, SdkError> {
    fetch_verified_key_set_with_policy(client, id, trusted, VoterPolicy::default()).await
}

/// [`fetch_verified_key_set`] with an explicit policy; `allow_theta_one` opts in to θ = 1.
pub async fn fetch_verified_key_set_with_policy(
    client: &HubClient,
    id: &ElectionId,
    trusted: &TrustedWardens,
    policy: VoterPolicy,
) -> Result<VerifiedKeySet, SdkError> {
    let info = client.election(id).await?;
    flow::open_key_set(&info, id, trusted, Some(policy), None)
}

/// A ballot's `cast_at`: this machine's clock, kept within `[start, end]` so a clock off the
/// hub's still casts inside the window (SPEC.md "Ballot order").
pub fn cast_at(params: &ElectionParams) -> u64 {
    flow::cast_at(params, unix_now())
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// A ballot sent alone: its receipt, `cast_at` and the hub's outcome (SPEC.md "Ingest queue").
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Cast {
    pub receipt: Digest,
    pub cast_at: u64,
    pub outcome: SubmitOutcome,
}

/// Sends the ballot `build(cast_at)` alone, cast at this machine's clock ([`cast_at`]); see
/// [`cast_ballot_at`].
pub async fn cast_ballot<F>(
    client: &HubClient,
    keys: &VerifiedKeySet,
    build: F,
) -> Result<Cast, SdkError>
where
    F: FnMut(u64) -> Result<BallotEnvelope, SdkError>,
{
    cast_ballot_at(client, keys, cast_at(&keys.params), build).await
}

/// Sends the ballot `build(first)` alone; refused `CastAtBehind { min }` (SPEC.md "Ballot
/// order") it sends it once more cast at `max(clock, min)`, and returns any other outcome. Follow
/// it with [`wait_logged`].
pub async fn cast_ballot_at<F>(
    client: &HubClient,
    keys: &VerifiedKeySet,
    first: u64,
    mut build: F,
) -> Result<Cast, SdkError>
where
    F: FnMut(u64) -> Result<BallotEnvelope, SdkError>,
{
    let send = async |at: u64, envelope: BallotEnvelope| -> Result<Cast, SdkError> {
        let receipt = receipt(&keys.params, &envelope)?;
        let req = flow::batch_request(keys.params.election_id, vec![envelope]);
        let outcome = (client.submit(&req).await?.outcomes.into_iter().next())
            .ok_or(SdkError::InvalidInput("the hub answered no outcome"))?;
        Ok(Cast {
            receipt,
            cast_at: at,
            outcome,
        })
    };
    let cast = send(first, build(first)?).await?;
    match cast.outcome {
        SubmitOutcome::Refused {
            error: AdmissionError::CastAtBehind { min },
        } => {
            let again = flow::recast_at(&keys.params, unix_now(), min);
            send(again, build(again)?).await
        }
        _ => Ok(cast),
    }
}

/// Follows a cast ballot until it leaves the queue, and certifies it if logged
/// ([`crate::Sequencer::wait_logged`]).
pub async fn wait_logged(
    client: &HubClient,
    trusted: &TrustedWardens,
    params: &ElectionParams,
    receipt: &Digest,
    timeout: std::time::Duration,
) -> Result<crate::sequencer::Fate, SdkError> {
    let seq = crate::Sequencer::new(client.clone(), trusted.clone());
    let fates = seq.wait_logged(params, &[*receipt], timeout).await?;
    fates
        .into_iter()
        .next()
        .ok_or(SdkError::InvalidInput("no fate"))
}

/// A voter's key. The SDK has no prover: a ballot is built and proven by
/// `wardens_circuit::voter::build_unsigned` (or the wasm SDK) and signed here.
pub struct Voter {
    sk: UserSigningKey,
}

impl Voter {
    pub fn new(sk: UserSigningKey) -> Self {
        Voter { sk }
    }

    pub fn voter_id(&self) -> VoterId {
        voter_id(self.sk.public_key().as_bytes())
    }

    /// Signs the proven `pending` ballot of `params`; one without its validity proof is
    /// refused, since the hub and every warden would refuse it.
    pub fn sign(
        &self,
        params: &ElectionParams,
        pending: PendingBallot,
    ) -> Result<BallotEnvelope, SdkError> {
        self.sign_with(params, pending, &mut os_rng())
    }

    /// [`Voter::sign`] drawing the signature's randomness from `rng`.
    pub fn sign_with<R: rand_core::CryptoRng + ?Sized>(
        &self,
        params: &ElectionParams,
        pending: PendingBallot,
        rng: &mut R,
    ) -> Result<BallotEnvelope, SdkError> {
        if pending.validity_proof.is_none() {
            return Err(SdkError::InvalidInput("a ballot needs its validity proof"));
        }
        let sig = (pending.signing(params)?.sign(&self.sk, rng)).map_err(PackageError::from)?;
        pending.finish(params, self.sk.public_key().as_bytes().to_vec(), sig)
    }
}
