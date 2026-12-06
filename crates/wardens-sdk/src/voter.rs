//! Voter side (D4, D5.5): verify the key set locally, then build and sign a ballot; in a
//! verified election, build it under a fresh handle of the enrolment secret instead.
use wardens_crypto::{UserSigningKey, os_rng, random_bytes, voter_id_from_secret};
use wardens_protocol::ElectionId;
use wardens_protocol::VoterId;
use wardens_protocol::ceremony::VerifiedKeySet;
use wardens_protocol::package::{
    BallotEnvelope, HandleOpening, PackageWitness, build_package, build_package_with_witness,
};
use wardens_protocol::params::{ElectionParams, TrustedWardens, voter_id};
use zeroize::Zeroizing;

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

/// A voter of a verified election (hidden revotes). It holds the enrolment secret `sk_v`, which
/// the voter keeps in its keystore and never sends; the CSP signs `voter_id(sk_v)`. Each ballot
/// gets a fresh `rho`, which is never stored (RM7).
pub struct EnrolledVoter {
    sk: Zeroizing<[u8; 32]>,
}

impl EnrolledVoter {
    pub fn new(sk_v: [u8; 32]) -> Self {
        EnrolledVoter {
            sk: Zeroizing::new(sk_v),
        }
    }

    /// A fresh enrolment secret from the OS CSPRNG.
    pub fn generate() -> Self {
        EnrolledVoter::new(random_bytes::<32>())
    }

    /// `SHAKE256(76 02 08 00 || sk_v)[0..32]`: the id the CSP certifies and the census lists.
    pub fn voter_id(&self) -> VoterId {
        voter_id_from_secret(&self.sk)
    }

    /// The enrolment secret, for the ballot prover (it proves `voter_id` from it).
    pub fn secret(&self) -> &[u8; 32] {
        &self.sk
    }

    /// Keystore: writes `sk_v` to a new file `path` (mode 0600 on unix, fsynced); an existing file
    /// is never overwritten, so a second enrolment cannot clobber the first.
    pub fn save(&self, path: &std::path::Path) -> std::io::Result<()> {
        use std::io::Write;
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
        let mut f = opts.open(path)?;
        f.write_all(self.sk.as_ref())?;
        f.sync_all()
    }

    /// Keystore: reads the 32-byte `sk_v` written by [`Self::save`]; any other length is refused.
    pub fn load(path: &std::path::Path) -> std::io::Result<EnrolledVoter> {
        let bytes = Zeroizing::new(std::fs::read(path)?);
        let sk: [u8; 32] = bytes.as_slice().try_into().map_err(|_| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "not a 32-byte enrolment secret",
            )
        })?;
        Ok(EnrolledVoter::new(sk))
    }

    /// RH6: the census and dummy lists match the params' roots, this voter is in the census and
    /// is not a dummy.
    pub fn check_rolls(
        &self,
        params: &ElectionParams,
        census: &[VoterId],
        dummies: &[VoterId],
    ) -> Result<(), SdkError> {
        params.check_census(census)?;
        params.check_dummies(dummies)?;
        let me = self.voter_id();
        if census.binary_search(&me).is_err() || dummies.binary_search(&me).is_ok() {
            return Err(SdkError::InvalidInput("this voter is not in the census"));
        }
        Ok(())
    }

    /// Range-checks `votes` and builds the package under a fresh handle. The envelope carries
    /// the handle opening and no proof yet: attach the ballot proof built from the witness.
    pub fn build_ballot(
        &self,
        keys: &VerifiedKeySet,
        votes: &[u64],
    ) -> Result<(BallotEnvelope, PackageWitness), SdkError> {
        if !keys.params.verified() {
            return Err(SdkError::InvalidInput("not a verified election"));
        }
        let mut rng = os_rng();
        let opening = HandleOpening::random(self.voter_id(), &mut rng);
        let handle = opening.handle(&keys.params.election_id);
        let (package, witness) = build_package_with_witness(keys, &handle, votes, &mut rng)?;
        Ok((
            BallotEnvelope {
                package,
                voter_pk: Vec::new(),
                voter_sig: Vec::new(),
                validity_proof: None,
                opening: Some(opening),
            },
            witness,
        ))
    }

    /// Test hook: as [`Self::build_ballot`], then flips one byte of `ct_i` for every warden in
    /// `indices`.
    #[cfg(feature = "test-hooks")]
    pub fn build_ballot_corrupt_ct(
        &self,
        keys: &VerifiedKeySet,
        votes: &[u64],
        indices: &[u8],
    ) -> Result<BallotEnvelope, SdkError> {
        use wardens_protocol::package::PackageLayout;
        let (mut env, _) = self.build_ballot(keys, votes)?;
        let layout = PackageLayout::new(&keys.params);
        for &i in indices {
            let range = layout
                .ct_range(i)
                .ok_or(SdkError::InvalidInput("warden index out of range"))?;
            let byte = env
                .package
                .get_mut(range.start)
                .ok_or(SdkError::InvalidInput("package shorter than its layout"))?;
            *byte ^= 0x01;
        }
        Ok(env)
    }
}
