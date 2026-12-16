//! Voter side: verify the key set locally, then build and sign a ballot.
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

use wardens_crypto::lattice::Matrix;
use wardens_crypto::{UserSigningKey, os_rng};
use wardens_protocol::Digest;
use wardens_protocol::ElectionId;
use wardens_protocol::VoterId;
use wardens_protocol::ceremony::VerifiedKeySet;
use wardens_protocol::credential::Credential;
use wardens_protocol::error::PackageError;
use wardens_protocol::package::{BallotEnvelope, build_package, full_pkg_digest};
use wardens_protocol::params::{ElectionParams, TrustedWardens, voter_id};

use wardens_protocol::wire::{BatchCommittedResponse, SubmitBatch};

use crate::client::HubClient;
use crate::error::{SdkError, VerifyError};

/// The receipt of a ballot the voter built: `pkgDigest` of its package's public form, the form
/// the log holds (SPEC.md "Ballot package"). `env.package` is the full form the voter submits.
pub fn receipt(params: &ElectionParams, env: &BallotEnvelope) -> Result<Digest, SdkError> {
    Ok(full_pkg_digest(params, &env.package)?)
}

/// What a voter accepts beyond a verified key set. The organizer chooses θ, and with θ = 1 a single warden
/// can open every ballot, so the default refuses it even when the params set `allow_theta_one`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VoterPolicy {
    /// Accept an election with θ = 1.
    pub allow_theta_one: bool,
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
    let key_set = info.key_set.ok_or(SdkError::KeySetNotReady)?;
    let vks = crate::verifier::check_key_set(&key_set, &info.organizer_sig, trusted, id)?;
    if vks.params.theta < 2 && !policy.allow_theta_one {
        return Err(VerifyError::ThetaBelowTwo {
            theta: vks.params.theta,
        }
        .into());
    }
    Ok(vks)
}

/// A ballot's `cast_at`: this machine's clock, kept within `[start, end]` so a clock off the
/// hub's still casts inside the window (SPEC.md "Ballot order").
pub fn cast_at(params: &ElectionParams) -> u64 {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    now.max(params.start).min(params.end)
}

/// Submits the ballot `build(cast_at)` alone, cast at this machine's clock ([`cast_at`]); see
/// [`cast_ballot_at`].
pub async fn cast_ballot<F>(
    client: &HubClient,
    keys: &VerifiedKeySet,
    build: F,
) -> Result<BatchCommittedResponse, SdkError>
where
    F: FnMut(u64) -> Result<BallotEnvelope, SdkError>,
{
    cast_ballot_at(client, keys, cast_at(&keys.params), build).await
}

/// Submits the ballot `build(first)` alone. A `CastAtBehind { min }` refusal (this voter has a
/// ballot logged or held cast later, SPEC.md "Ballot order") builds and submits it once more,
/// cast at `max(clock, min)`; every other outcome, a second refusal included, is returned.
pub async fn cast_ballot_at<F>(
    client: &HubClient,
    keys: &VerifiedKeySet,
    first: u64,
    mut build: F,
) -> Result<BatchCommittedResponse, SdkError>
where
    F: FnMut(u64) -> Result<BallotEnvelope, SdkError>,
{
    let batch = |envelope: BallotEnvelope| SubmitBatch {
        election_id: keys.params.election_id,
        envelopes: vec![envelope],
    };
    match client.submit_batch(&batch(build(first)?)).await {
        Err(e) => match e.cast_at_behind() {
            Some(min) => {
                let again = batch(build(cast_at(&keys.params).max(min))?);
                client.submit_batch(&again).await
            }
            None => Err(e),
        },
        ok => ok,
    }
}

pub struct Voter {
    sk: UserSigningKey,
    /// The last election's matrix, expanded on a miss.
    matrix: Mutex<Option<(ElectionId, Arc<Matrix>)>>,
}

impl Voter {
    pub fn new(sk: UserSigningKey) -> Self {
        Voter {
            sk,
            matrix: Mutex::new(None),
        }
    }

    pub fn voter_id(&self) -> VoterId {
        voter_id(self.sk.public_key().as_bytes())
    }

    /// The matrix of `keys`' election.
    fn matrix(&self, keys: &VerifiedKeySet) -> Result<Arc<Matrix>, SdkError> {
        let id = keys.params.election_id;
        // The cache holds only a public matrix, so a panic elsewhere leaves it usable.
        let mut cached = self.matrix.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some((cid, m)) = cached.as_ref()
            && *cid == id
        {
            return Ok(m.clone());
        }
        let m = Arc::new(Matrix::for_election(&id).map_err(PackageError::Commitment)?);
        *cached = Some((id, m.clone()));
        Ok(m)
    }

    /// The ballot of a voter of an unverified census election, whose weight is 1.
    pub fn build_ballot(
        &self,
        keys: &VerifiedKeySet,
        votes: &[u64],
    ) -> Result<BallotEnvelope, SdkError> {
        self.sign_ballot(keys, votes, 1, cast_at(&keys.params))
    }

    /// [`Voter::build_ballot`] cast at `cast_at` (unix seconds) instead of the clock.
    pub fn build_ballot_at(
        &self,
        keys: &VerifiedKeySet,
        votes: &[u64],
        cast_at: u64,
    ) -> Result<BallotEnvelope, SdkError> {
        self.sign_ballot(keys, votes, 1, cast_at)
    }

    /// Builds this voter's unverified census ballot and submits it with [`cast_ballot`], so a
    /// clock behind its earlier ballot is corrected once.
    pub async fn cast(
        &self,
        client: &HubClient,
        keys: &VerifiedKeySet,
        votes: &[u64],
    ) -> Result<BatchCommittedResponse, SdkError> {
        cast_ballot(client, keys, |at| self.build_ballot_at(keys, votes, at)).await
    }

    /// Test hook: a ballot at any `weight`, for admission's weight checks.
    #[cfg(feature = "test-hooks")]
    pub fn build_weighted_ballot(
        &self,
        keys: &VerifiedKeySet,
        votes: &[u64],
        weight: u64,
    ) -> Result<BallotEnvelope, SdkError> {
        self.sign_ballot(keys, votes, weight, cast_at(&keys.params))
    }

    /// Test hook: [`Voter::build_weighted_ballot`] cast at `cast_at` (unix seconds).
    #[cfg(feature = "test-hooks")]
    pub fn build_weighted_ballot_at(
        &self,
        keys: &VerifiedKeySet,
        votes: &[u64],
        weight: u64,
        cast_at: u64,
    ) -> Result<BallotEnvelope, SdkError> {
        self.sign_ballot(keys, votes, weight, cast_at)
    }

    /// Range-checks `votes` (count and `<= max_value`), builds the package binding `weight` with
    /// the OS CSPRNG and signs the envelope.
    fn sign_ballot(
        &self,
        keys: &VerifiedKeySet,
        votes: &[u64],
        weight: u64,
        cast_at: u64,
    ) -> Result<BallotEnvelope, SdkError> {
        let matrix = self.matrix(keys)?;
        let mut rng = os_rng();
        let package = build_package(
            keys,
            &matrix,
            &self.voter_id(),
            weight,
            cast_at,
            votes,
            &mut rng,
        )?;
        Ok(BallotEnvelope::sign(
            &keys.params,
            package,
            &self.sk,
            &mut rng,
        )?)
    }

    /// An unverified CSP election's ballot: checks `credential` (weight 1) against the params'
    /// CSP key, election id and this voter's id, and puts its signature in the envelope. A
    /// verified election is refused; SPEC.md "CSP ballots" gives its path.
    pub fn build_csp_ballot(
        &self,
        keys: &VerifiedKeySet,
        votes: &[u64],
        credential: &Credential,
    ) -> Result<BallotEnvelope, SdkError> {
        let params = &keys.params;
        let csp_pk = params
            .csp_key()
            .ok_or(SdkError::InvalidInput("not a CSP election"))?;
        if params.verified() {
            return Err(SdkError::InvalidInput(
                "a verified election's ballot needs a proof: wardens_circuit::voter::build_ballot",
            ));
        }
        let weight = credential.verify(csp_pk, &params.election_id, &self.voter_id())?;
        if weight != 1 {
            return Err(SdkError::InvalidInput(
                "an unverified election takes credentials of weight 1 only",
            ));
        }
        let mut env = self.sign_ballot(keys, votes, weight, cast_at(&keys.params))?;
        env.csp_sig = Some(credential.signature.clone());
        Ok(env)
    }

    /// Test hook: flips one byte of `ct_i` for every warden in `indices` after building, then
    /// re-signs.
    #[cfg(feature = "test-hooks")]
    pub fn build_ballot_corrupt_ct(
        &self,
        keys: &VerifiedKeySet,
        votes: &[u64],
        indices: &[u8],
    ) -> Result<BallotEnvelope, SdkError> {
        use wardens_protocol::package::PackageLayout;
        let matrix = self.matrix(keys)?;
        let mut rng = os_rng();
        let cast_at = cast_at(&keys.params);
        let mut package =
            build_package(keys, &matrix, &self.voter_id(), 1, cast_at, votes, &mut rng)?;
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
        Ok(BallotEnvelope::sign(
            &keys.params,
            package,
            &self.sk,
            &mut rng,
        )?)
    }

    /// Test hook: shares `votes` as usual, then adds one to every share of each warden in
    /// `indices`, so with θ < ν they lie on no single polynomial; each commitment still opens.
    #[cfg(feature = "test-hooks")]
    pub fn build_ballot_off_polynomial(
        &self,
        keys: &VerifiedKeySet,
        votes: &[u64],
        indices: &[u8],
    ) -> Result<BallotEnvelope, SdkError> {
        use wardens_crypto::{Fp, share};
        use wardens_protocol::package::build_package_from_shares;
        let params = &keys.params;
        if votes.len() != usize::from(params.num_fields) {
            return Err(PackageError::VoteCount.into());
        }
        if votes.iter().any(|&v| v > params.max_value) {
            return Err(PackageError::VoteOutOfRange.into());
        }
        let mut rng = os_rng();
        // Sized up front: no reallocation leaves a copy of a share behind.
        let mut rows: Vec<Vec<Fp>> = (0..params.nu)
            .map(|_| Vec::with_capacity(votes.len()))
            .collect();
        for &v in votes {
            let secret = Fp::from_canonical(v).ok_or(PackageError::VoteOutOfRange)?;
            let shares = share(secret, params.theta, params.nu, &mut rng)?;
            for (row, s) in rows.iter_mut().zip(shares.iter()) {
                row.push(*s);
            }
        }
        for &i in indices {
            let row = usize::from(i)
                .checked_sub(1)
                .and_then(|k| rows.get_mut(k))
                .ok_or(SdkError::InvalidInput("warden index out of range"))?;
            for s in row.iter_mut() {
                *s += Fp::ONE;
            }
        }
        // Each row becomes the zeroizing buffer `build_package_from_shares` takes.
        let rows: Vec<_> = rows.into_iter().map(Into::into).collect();
        let matrix = self.matrix(keys)?;
        let (package, _, _) = build_package_from_shares(
            keys,
            &matrix,
            &self.voter_id(),
            1,
            cast_at(&keys.params),
            &rows,
            &mut rng,
        )?;
        Ok(BallotEnvelope::sign(
            &keys.params,
            package,
            &self.sk,
            &mut rng,
        )?)
    }
}
