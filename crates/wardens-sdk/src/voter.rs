//! Voter side (D4, D5.5): verify the key set locally, then build and sign a ballot.
use wardens_crypto::{UserSigningKey, os_rng};
use wardens_protocol::ElectionId;
use wardens_protocol::VoterId;
use wardens_protocol::ceremony::VerifiedKeySet;
use wardens_protocol::package::{BallotEnvelope, build_package};
use wardens_protocol::params::{TrustedWardens, voter_id};

use crate::client::HubClient;
use crate::error::{SdkError, VerifyError};

/// D5.5: fetch the key set and verify it against the local `TrustedWardens`. This is the only
/// way to obtain a `VerifiedKeySet`, so a ballot can only be built over a verified ceremony.
pub async fn fetch_verified_key_set(
    client: &HubClient,
    id: &ElectionId,
    trusted: &TrustedWardens,
) -> Result<VerifiedKeySet, SdkError> {
    let info = client.election(id).await?;
    let key_set = info.key_set.ok_or(SdkError::KeySetNotReady)?;
    let vks = key_set.verify(trusted, None).map_err(VerifyError::KeySet)?;
    if vks.params.election_id != *id {
        return Err(VerifyError::WrongElection.into());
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
