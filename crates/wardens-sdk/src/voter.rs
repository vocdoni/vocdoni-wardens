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

/// Sends the ballot `build(first)` alone. Refused `CastAtBehind { min }` (this voter has a
/// ballot logged, held or queued cast later, SPEC.md "Ballot order"), it builds and sends it once
/// more, cast at `max(clock, min)`; every other outcome, a second refusal included, is returned.
/// Follow it with [`wait_logged`].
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

    /// Builds this voter's unverified census ballot and sends it with [`cast_ballot`], so a
    /// clock behind its earlier ballot is corrected once.
    pub async fn cast(
        &self,
        client: &HubClient,
        keys: &VerifiedKeySet,
        votes: &[u64],
    ) -> Result<Cast, SdkError> {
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
        let pending = flow::prepare_ballot(
            keys,
            &matrix,
            &self.voter_id(),
            votes,
            weight,
            cast_at,
            &mut rng,
        )?;
        self.sign_pending(&keys.params, pending, &mut rng)
    }

    /// Signs `pending` with the stream that built it, as `BallotEnvelope::sign` would.
    fn sign_pending(
        &self,
        params: &ElectionParams,
        pending: PendingBallot,
        rng: &mut impl rand_core::CryptoRng,
    ) -> Result<BallotEnvelope, SdkError> {
        let sig = (pending.signing(params)?.sign(&self.sk, rng)).map_err(PackageError::from)?;
        pending.finish(params, self.sk.public_key().as_bytes().to_vec(), sig)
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
        let weight = flow::stock_csp_weight(&keys.params, credential, &self.voter_id())?;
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
        let mut pending =
            flow::prepare_ballot(keys, &matrix, &self.voter_id(), votes, 1, cast_at, &mut rng)?;
        let layout = PackageLayout::new(&keys.params);
        for &i in indices {
            let range = layout
                .ct_range(i)
                .ok_or(SdkError::InvalidInput("warden index out of range"))?;
            let byte = (pending.package.get_mut(range.start))
                .ok_or(SdkError::InvalidInput("package shorter than its layout"))?;
            *byte ^= 0x01;
        }
        self.sign_pending(&keys.params, pending, &mut rng)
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
        let pending = PendingBallot {
            package,
            validity_proof: None,
            csp_sig: None,
        };
        self.sign_pending(&keys.params, pending, &mut rng)
    }
}
