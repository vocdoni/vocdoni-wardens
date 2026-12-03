//! Voter side (D4, D5.5): verify the key set locally, then build and sign a ballot.
use wardens_crypto::{UserSigningKey, os_rng};
use wardens_protocol::ElectionId;
use wardens_protocol::VoterId;
use wardens_protocol::ceremony::VerifiedKeySet;
use wardens_protocol::package::{BallotEnvelope, build_package};
use wardens_protocol::params::{TrustedWardens, voter_id};

use crate::client::HubClient;
use crate::error::{SdkError, VerifyError};

/// What a voter accepts beyond D5.5. The organizer chooses θ, and with θ = 1 a single warden
/// can open every ballot, so the default refuses it even when the params set `allow_theta_one`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VoterPolicy {
    /// Accept an election with θ = 1.
    pub allow_theta_one: bool,
}

/// D5.5: fetch the key set and verify it against the local `TrustedWardens`, with the default
/// [`VoterPolicy`] (θ >= 2). This is the only way to obtain a `VerifiedKeySet` through the SDK,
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
    let key_set = info.key_set.ok_or(SdkError::KeySetNotReady)?;
    let vks = key_set.verify(trusted, None).map_err(VerifyError::KeySet)?;
    if vks.params.election_id != *id {
        return Err(VerifyError::WrongElection.into());
    }
    if vks.params.theta < 2 && !policy.allow_theta_one {
        return Err(VerifyError::ThetaBelowTwo {
            theta: vks.params.theta,
        }
        .into());
    }
    Ok(vks)
}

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

    /// Range-checks `votes` (count and `<= max_value`), builds the package with the OS CSPRNG
    /// and signs the envelope.
    pub fn build_ballot(
        &self,
        keys: &VerifiedKeySet,
        votes: &[u64],
    ) -> Result<BallotEnvelope, SdkError> {
        let mut rng = os_rng();
        let package = build_package(keys, &self.voter_id(), votes, &mut rng)?;
        Ok(BallotEnvelope::sign(package, &self.sk, &mut rng)?)
    }

    /// Test hook: flips one byte of `ct_i` for every warden in `indices` after building, then
    /// re-signs (AC-E7/E14/E22).
    #[cfg(feature = "test-hooks")]
    pub fn build_ballot_corrupt_ct(
        &self,
        keys: &VerifiedKeySet,
        votes: &[u64],
        indices: &[u8],
    ) -> Result<BallotEnvelope, SdkError> {
        use wardens_protocol::package::PackageLayout;
        let mut rng = os_rng();
        let mut package = build_package(keys, &self.voter_id(), votes, &mut rng)?;
        let layout = PackageLayout::new(&keys.params);
        for &i in indices {
            let range = layout
                .ct_range(i)
                .ok_or(SdkError::InvalidInput("warden index out of range"))?;
            let byte = package
                .get_mut(range.start)
                .ok_or(SdkError::InvalidInput("package shorter than its layout"))?;
            *byte ^= 0x01;
        }
        Ok(BallotEnvelope::sign(package, &self.sk, &mut rng)?)
    }
}
