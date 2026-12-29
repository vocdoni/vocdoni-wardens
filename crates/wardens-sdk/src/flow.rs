//! Sans-IO steps of the organizer, voter and sequencer flows: each returns the request to send or
//! checks the response received. No IO and no clock (`now` is a parameter); randomness comes
//! from the caller's `rng`. The native clients and the WASM exports both call these.
use rand_core::CryptoRng;
use wardens_ballot::mode::BallotMode;
use wardens_ballot::packing::wardens_shape;
use wardens_ballot::params::{StarkElectionParams, ballot_rules};
use wardens_crypto::{CryptoError, UserPublicKey, UserSigningKey};
use wardens_protocol::batch::log_head_next;
use wardens_protocol::ceremony::VerifiedKeySet;
use wardens_protocol::credential::{Credential, credential_tuple};
use wardens_protocol::error::CustodyError;
use wardens_protocol::package::{BallotEnvelope, full_pkg_digest};
use wardens_protocol::params::{
    CensusEntry, ElectionParams, Eligibility, FLAG_ALLOW_THETA_ONE, FLAG_VERIFIED, PARAMS_VERSION,
    SignedClose, TrustedWardens, census_root, close_body, compute_election_id, extend_body,
};
use wardens_protocol::tags::sig as st;
use wardens_protocol::wire::{
    BatchDigestsResponse, CloseElection, CreateElection, CreateElectionResponse, ElectionInfo,
    ExtendTallyDeadline, MAX_BATCH_BYTES, MAX_BODY_BYTES, SubmitBatch, WardensResponse,
    batch_bytes, batch_public_bytes,
};
use wardens_protocol::{Digest, ElectionId, VoterId, WardenId};

use crate::error::{SdkError, VerifyError};

/// A message for an organizer or voter key: tag `tag` over `body`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Signing {
    pub tag: &'static str,
    pub body: Vec<u8>,
}

impl Signing {
    pub fn sign<R: CryptoRng + ?Sized>(
        &self,
        sk: &UserSigningKey,
        rng: &mut R,
    ) -> Result<Vec<u8>, CryptoError> {
        sk.sign(self.tag, &self.body, rng)
    }
}

#[derive(Clone, Debug)]
pub struct ElectionSpec {
    pub nu: u8,
    pub theta: u8,
    pub quorum_q: u8,
    /// The ballot rules every ballot proof enforces; the params' `num_fields`, `max_value` and
    /// `ballot_rules` derive from it, `max_weight` and the voter cap (SPEC.md "Ballot policy").
    pub mode: BallotMode,
    /// The largest census or credential weight a ballot may carry.
    pub max_weight: u64,
    pub start: u64,
    pub end: u64,
    pub allow_theta_one: bool,
    /// `None`: the connected trusted wardens in ascending `WardenId` order, first `nu`.
    pub committee: Option<Vec<WardenId>>,
    /// `None`: a random nonce. An election with a description passes
    /// [`crate::metadata::metadata_nonce`] of its document, which binds the text to the id.
    pub organizer_nonce: Option<[u8; 32]>,
}

/// What a voter accepts beyond a verified key set. The organizer chooses θ, and with θ = 1 a single warden
/// can open every ballot, so the default refuses it even when the params set `allow_theta_one`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VoterPolicy {
    /// Accept an election with θ = 1.
    pub allow_theta_one: bool,
}

/// `census` sorted by voter id without repeated entries; a voter listed with two weights is
/// refused.
pub fn sorted_census(mut census: Vec<CensusEntry>) -> Result<Vec<CensusEntry>, SdkError> {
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

/// The census eligibility of `census` (root and size), for [`prepare`]; the same census then
/// goes to [`check_prepared`].
pub fn census_eligibility(census: &[CensusEntry]) -> Result<Eligibility, SdkError> {
    let census = sorted_census(census.to_vec())?;
    Ok(Eligibility::Census {
        root: census_root(&census)?,
        size: u32::try_from(census.len())
            .map_err(|_| SdkError::InvalidInput("census too large"))?,
    })
}

/// The default committee: the hub's connected wardens that are in `trusted`, ascending, first
/// `nu`.
pub fn default_committee(
    wardens: &WardensResponse,
    nu: u8,
    trusted: &TrustedWardens,
) -> Result<Vec<WardenId>, SdkError> {
    let mut ids: Vec<WardenId> = (wardens.wardens.iter())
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

/// The policy of a new election, its params validated against `trusted` at `now`, with the nonce
/// of `spec` or of `rng` and, without `spec.committee`, the [`default_committee`] of `wardens`.
/// A packing over 24 lanes is `PolicyError::Lanes`, refused before anything is signed.
pub fn prepare<R: CryptoRng + ?Sized>(
    spec: ElectionSpec,
    wardens: Option<&WardensResponse>,
    eligibility: Eligibility,
    organizer_pk: &[u8],
    trusted: &TrustedWardens,
    now: u64,
    rng: &mut R,
) -> Result<StarkElectionParams, SdkError> {
    let committee = match (spec.committee, wardens) {
        (Some(c), _) => c,
        (None, Some(w)) => default_committee(w, spec.nu, trusted)?,
        (None, None) => return Err(SdkError::InvalidInput("no committee and no warden list")),
    };
    let organizer_nonce = spec.organizer_nonce.unwrap_or_else(|| {
        let mut n = [0u8; 32];
        rng.fill_bytes(&mut n);
        n
    });
    let mut params = ElectionParams {
        version: PARAMS_VERSION,
        election_id: compute_election_id(organizer_pk, &organizer_nonce),
        organizer_nonce,
        nu: spec.nu,
        theta: spec.theta,
        quorum_q: spec.quorum_q,
        num_fields: 0,
        max_value: 0,
        start: spec.start,
        end: spec.end,
        flags: FLAG_VERIFIED
            | if spec.allow_theta_one {
                FLAG_ALLOW_THETA_ONE
            } else {
                0
            },
        organizer_pk: organizer_pk.to_vec(),
        eligibility,
        ballot_rules: [0; 32],
        committee,
    };
    // The rules depend on the voter cap, so they follow the eligibility.
    let cap = params.voter_cap();
    (params.num_fields, params.max_value) = wardens_shape(&spec.mode, spec.max_weight, cap)?;
    params.ballot_rules = ballot_rules(&spec.mode, spec.max_weight, cap)?;
    let policy = StarkElectionParams::new(params, spec.mode, spec.max_weight)?;
    policy.wardens.validate(trusted, Some(now))?;
    Ok(policy)
}

/// The census to send with `policy`, sorted by id without repeats: it must match the params'
/// census root and pass the policy's weight bound, or be empty in CSP mode; the params must be
/// `organizer_pk`'s.
pub fn check_prepared(
    policy: &StarkElectionParams,
    census: Vec<CensusEntry>,
    organizer_pk: &[u8],
) -> Result<Vec<CensusEntry>, SdkError> {
    let census = sorted_census(census)?;
    let params = &policy.wardens;
    if params.organizer_pk != organizer_pk {
        return Err(SdkError::InvalidInput("params of another organizer"));
    }
    if params.csp_key().is_none() {
        params.check_census(&census)?;
        policy.check_census(&census)?;
    } else if !census.is_empty() {
        return Err(SdkError::InvalidInput("a CSP election has no census"));
    }
    Ok(census)
}

pub fn create_signing(params: &ElectionParams) -> Signing {
    Signing {
        tag: st::CREATE,
        body: params.canonical(),
    }
}

/// `POST /v1/elections`, once `organizer_sig` covers the policy's params under their organizer
/// key. The policy bytes go last; the signed `ballot_rules` bind them.
pub fn create_request(
    policy: &StarkElectionParams,
    census: Vec<CensusEntry>,
    organizer_sig: Vec<u8>,
) -> Result<CreateElection, SdkError> {
    let params = &policy.wardens;
    params.verify_create_sig(&organizer_sig)?;
    Ok(CreateElection {
        params: params.clone(),
        census,
        organizer_sig,
        policy: policy.encode(),
    })
}

pub fn check_created(
    resp: &CreateElectionResponse,
    params: &ElectionParams,
) -> Result<(), SdkError> {
    if resp.election_id != params.election_id {
        return Err(VerifyError::WrongElection.into());
    }
    Ok(())
}

pub fn close_signing(id: &ElectionId, issued_at: u64) -> Signing {
    Signing {
        tag: st::CLOSE_AT,
        body: close_body(id, issued_at),
    }
}

/// `POST /close`, once `sig` is `organizer_pk`'s. A close issued before `start` is refused, by
/// the hub and by every warden, for good (SPEC.md "Close").
pub fn close_request(
    id: &ElectionId,
    issued_at: u64,
    sig: Vec<u8>,
    organizer_pk: &[u8],
) -> Result<CloseElection, SdkError> {
    let s = close_signing(id, issued_at);
    UserPublicKey::from_bytes(organizer_pk)?.verify(s.tag, &s.body, &sig)?;
    Ok(CloseElection {
        election_id: *id,
        close: SignedClose { issued_at, sig },
    })
}

pub fn extend_signing(id: &ElectionId, tally_deadline: u64) -> Signing {
    Signing {
        tag: st::EXTEND,
        body: extend_body(id, tally_deadline),
    }
}

/// `POST /extend`, once `sig` is `organizer_pk`'s.
pub fn extend_request(
    id: &ElectionId,
    tally_deadline: u64,
    sig: Vec<u8>,
    organizer_pk: &[u8],
) -> Result<ExtendTallyDeadline, SdkError> {
    let s = extend_signing(id, tally_deadline);
    UserPublicKey::from_bytes(organizer_pk)?.verify(s.tag, &s.body, &sig)?;
    Ok(ExtendTallyDeadline {
        election_id: *id,
        tally_deadline,
        organizer_sig: sig,
    })
}

/// The key set of `info` against `trusted` and the organizer's signature over its params; then,
/// when given, the voter's θ rule and equality with the params this client created.
pub fn open_key_set(
    info: &ElectionInfo,
    id: &ElectionId,
    trusted: &TrustedWardens,
    policy: Option<VoterPolicy>,
    expected: Option<&ElectionParams>,
) -> Result<VerifiedKeySet, SdkError> {
    let key_set = info.key_set.as_ref().ok_or(SdkError::KeySetNotReady)?;
    let vks = crate::verifier::check_key_set(key_set, &info.organizer_sig, trusted, id)?;
    if let Some(p) = policy
        && vks.params.theta < 2
        && !p.allow_theta_one
    {
        return Err(VerifyError::ThetaBelowTwo {
            theta: vks.params.theta,
        }
        .into());
    }
    if expected.is_some_and(|p| *p != vks.params) {
        return Err(VerifyError::ParamsMismatch.into());
    }
    Ok(vks)
}

/// A ballot's `cast_at`: the voter's clock `now`, kept within `[start, end]` so a clock off the
/// hub's still casts inside the window (SPEC.md "Ballot order").
pub fn cast_at(params: &ElectionParams, now: u64) -> u64 {
    now.max(params.start).min(params.end)
}

/// The `cast_at` of a ballot cast again after a `CastAtBehind { min }` refusal.
pub fn recast_at(params: &ElectionParams, now: u64, min: u64) -> u64 {
    cast_at(params, now).max(min)
}

/// The weight `credential` gives this voter: signed by the params' CSP key for this election.
pub fn credential_weight(
    params: &ElectionParams,
    credential: &Credential,
    voter_id: &VoterId,
) -> Result<u64, SdkError> {
    let csp_pk = params
        .csp_key()
        .ok_or(SdkError::InvalidInput("not a CSP election"))?;
    Ok(credential.verify(csp_pk, &params.election_id, voter_id)?)
}

/// A built ballot waiting for the voter's signature: the full-form package, its validity proof
/// and the CSP credential's signature.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingBallot {
    pub package: Vec<u8>,
    pub validity_proof: Option<Vec<u8>>,
    pub csp_sig: Option<Vec<u8>>,
}

/// Tag `ballot` over a package's `pkgDigest` (the digest of its public form).
pub fn ballot_signing(pkg_digest: &Digest) -> Signing {
    Signing {
        tag: st::BALLOT,
        body: pkg_digest.to_vec(),
    }
}

/// Tag `csp-credential` over `eid || voter_id || weight`, what a CSP key signs.
pub fn credential_signing(id: &ElectionId, voter_id: &VoterId, weight: u64) -> Signing {
    Signing {
        tag: st::CSP_CREDENTIAL,
        body: credential_tuple(id, voter_id, weight).to_vec(),
    }
}

impl PendingBallot {
    /// Tag `ballot` over the `pkgDigest` of the package's public form.
    pub fn signing(&self, params: &ElectionParams) -> Result<Signing, SdkError> {
        Ok(ballot_signing(&full_pkg_digest(params, &self.package)?))
    }

    /// The envelope, once `voter_sig` is `voter_pk`'s signature of [`Self::signing`].
    pub fn finish(
        self,
        params: &ElectionParams,
        voter_pk: Vec<u8>,
        voter_sig: Vec<u8>,
    ) -> Result<BallotEnvelope, SdkError> {
        let mut env = BallotEnvelope::from_parts(params, self.package, voter_pk, voter_sig)?;
        env.validity_proof = self.validity_proof;
        env.csp_sig = self.csp_sig;
        Ok(env)
    }
}

/// `envelopes` must fit one request the hub accepts: `MAX_BODY_BYTES` with their proofs and
/// `MAX_BATCH_BYTES` without them (P6).
pub fn check_batch_size(envelopes: &[BallotEnvelope]) -> Result<(), SdkError> {
    if batch_bytes(envelopes) > MAX_BODY_BYTES || batch_public_bytes(envelopes) > MAX_BATCH_BYTES {
        return Err(SdkError::InvalidInput(
            "request over MAX_BODY_BYTES or MAX_BATCH_BYTES; use enqueue_batches",
        ));
    }
    Ok(())
}

/// `POST /batches`; see [`check_batch_size`].
pub fn batch_request(election_id: ElectionId, envelopes: Vec<BallotEnvelope>) -> SubmitBatch {
    SubmitBatch {
        election_id,
        envelopes,
    }
}

/// The position of `digest` in a batch from `GET /batches/{n}/digests`, once its certificate
/// verifies against `trusted` over exactly these digests and its entry (SPEC.md "Ingest queue"):
/// passing off another batch would take a quorum of acks over its digests.
pub fn check_logged(
    params: &ElectionParams,
    trusted: &TrustedWardens,
    digest: &Digest,
    r: &BatchDigestsResponse,
) -> Result<u32, SdkError> {
    let (e, c) = (&r.entry, &r.entry.cert);
    if (c.batch_no, c.prev_head, c.d_b, c.k) != (e.batch_no, e.prev_head, e.d_b, e.k) {
        return Err(VerifyError::Custody(CustodyError::CertNotInLog(e.batch_no)).into());
    }
    if log_head_next(&e.prev_head, e.batch_no, &e.d_b) != e.log_head {
        return Err(VerifyError::CertHead.into());
    }
    c.verify_with_digests(params, trusted, &r.digests)
        .map_err(VerifyError::Custody)?;
    let at = r
        .digests
        .iter()
        .position(|d| d == digest)
        .ok_or(SdkError::InvalidInput(
            "the ballot is not in the batch the hub names",
        ))?;
    u32::try_from(at).map_err(|_| SdkError::InvalidInput("position"))
}

#[cfg(test)]
mod tests {
    //! Each flow step under a seeded ChaCha20 stream against the protocol calls the clients made
    //! before, in the same order with the same seed.
    use std::sync::OnceLock;

    use rand::rngs::ChaCha20Rng;
    use rand::{Rng, SeedableRng};
    use wardens_ballot::params::PolicyError;
    use wardens_crypto::lattice::Matrix;
    use wardens_crypto::{KemSeed, WardenSigningKey};
    use wardens_protocol::ceremony::{ElectionKeySet, WardenElectionKey};
    use wardens_protocol::package::build_package;
    use wardens_protocol::params::{sign_close, sign_create, sign_extend, voter_id, warden_id};
    use wardens_protocol::state::ElectionState;
    use wardens_protocol::wire::WardenInfo;

    use super::*;

    const NOW: u64 = 1_000;

    fn rng(seed: u64) -> ChaCha20Rng {
        ChaCha20Rng::seed_from_u64(seed)
    }

    struct Fixture {
        organizer: UserSigningKey,
        voter: UserSigningKey,
        wardens: Vec<WardenSigningKey>,
        trusted: TrustedWardens,
        info: ElectionInfo,
        policy: StarkElectionParams,
        keys: VerifiedKeySet,
        matrix: Matrix,
    }

    /// Two fields of 0..=10 summing to at most 20, unweighted.
    fn mode() -> BallotMode {
        BallotMode {
            num_fields: 2,
            min_value: 0,
            max_value: 10,
            unique_values: false,
            cost_exponent: 1,
            max_value_sum: 20,
            min_value_sum: 0,
            cost_from_weight: false,
            weighted: false,
        }
    }

    fn spec(committee: Option<Vec<WardenId>>) -> ElectionSpec {
        ElectionSpec {
            nu: 3,
            theta: 2,
            quorum_q: 2,
            mode: mode(),
            max_weight: 1,
            start: NOW,
            end: NOW + 1_000,
            allow_theta_one: false,
            committee,
            organizer_nonce: None,
        }
    }

    fn census(f: &Fixture) -> Vec<CensusEntry> {
        vec![CensusEntry::unit(voter_id(f.voter.public_key().as_bytes()))]
    }

    /// Four trusted wardens; the committee is the first three. Built once: SLH-DSA is slow.
    fn fixture() -> &'static Fixture {
        static F: OnceLock<Fixture> = OnceLock::new();
        F.get_or_init(|| {
            let mut r = rng(7);
            let wardens: Vec<_> = (0..4).map(|_| WardenSigningKey::generate(&mut r)).collect();
            let trusted =
                TrustedWardens::from_public_keys(wardens.iter().map(|w| w.public_key())).unwrap();
            let organizer = UserSigningKey::from_seed(&[0x0A; 32]);
            let voter = UserSigningKey::from_seed(&[0x0B; 32]);
            let committee = wardens[..3]
                .iter()
                .map(|w| warden_id(&w.public_key()))
                .collect();
            let eligibility =
                census_eligibility(&[CensusEntry::unit(voter_id(voter.public_key().as_bytes()))])
                    .unwrap();
            let pk = organizer.public_key().as_bytes().to_vec();
            let policy = prepare(
                spec(Some(committee)),
                None,
                eligibility,
                &pk,
                &trusted,
                NOW,
                &mut r,
            )
            .unwrap();
            let params = policy.wardens.clone();
            let keys = (0..3u8)
                .map(|i| {
                    let seed = KemSeed::generate(&mut r);
                    let sk = &wardens[usize::from(i)];
                    WardenElectionKey::create(&params, i + 1, &seed, sk, &mut r).unwrap()
                })
                .collect();
            let key_set = ElectionKeySet {
                params: params.clone(),
                keys,
            };
            let info = ElectionInfo {
                organizer_sig: sign_create(&params, &organizer, &mut r).unwrap(),
                params: params.clone(),
                state: ElectionState::Ready,
                key_set: Some(key_set.clone()),
                batch_count: 0,
                log_head: None,
                close_sig: None,
            };
            let keys = key_set.verify(&trusted, None).unwrap();
            let matrix = Matrix::for_election(&params.election_id).unwrap();
            Fixture {
                organizer,
                voter,
                wardens,
                trusted,
                info,
                policy,
                keys,
                matrix,
            }
        })
    }

    #[test]
    fn prepare_draws_the_nonce_then_fills_the_params() {
        let f = fixture();
        let pk = f.organizer.public_key().as_bytes().to_vec();
        let elig = census_eligibility(&census(f)).unwrap();
        let mut wardens = WardensResponse {
            wardens: (f.wardens.iter().rev())
                .map(|w| WardenInfo {
                    warden_id: warden_id(&w.public_key()),
                    slh_pk: w.public_key().as_bytes().to_vec(),
                    display_name: String::new(),
                    connected: true,
                })
                .collect(),
        };
        // One warden down and one unknown: the committee is the other three, ascending.
        wardens.wardens[0].connected = false;
        wardens.wardens.push(WardenInfo {
            warden_id: [0xEE; 32],
            ..wardens.wardens[1].clone()
        });
        let got = prepare(
            spec(None),
            Some(&wardens),
            elig.clone(),
            &pk,
            &f.trusted,
            NOW,
            &mut rng(1),
        )
        .unwrap();

        let mut committee: Vec<WardenId> = f.wardens[..3]
            .iter()
            .map(|w| warden_id(&w.public_key()))
            .collect();
        committee.sort_unstable();
        let mut nonce = [0u8; 32];
        rng(1).fill_bytes(&mut nonce);
        // The shape and rules derive from the mode at the census's voter cap (1).
        let (num_fields, max_value) = wardens_shape(&mode(), 1, 1).unwrap();
        let want = ElectionParams {
            version: PARAMS_VERSION,
            election_id: compute_election_id(&pk, &nonce),
            organizer_nonce: nonce,
            nu: 3,
            theta: 2,
            quorum_q: 2,
            num_fields,
            max_value,
            start: NOW,
            end: NOW + 1_000,
            flags: FLAG_VERIFIED,
            organizer_pk: pk.clone(),
            eligibility: elig.clone(),
            ballot_rules: ballot_rules(&mode(), 1, 1).unwrap(),
            committee,
        };
        assert_eq!(got.wardens, want);
        assert_eq!((got.mode, got.max_weight), (mode(), 1));

        // A given nonce is used as is and draws nothing from the rng.
        let mut given = spec(None);
        given.organizer_nonce = Some([0x4D; 32]);
        let mut r = rng(1);
        let fixed = prepare(
            given,
            Some(&wardens),
            elig.clone(),
            &pk,
            &f.trusted,
            NOW,
            &mut r,
        )
        .unwrap()
        .wardens;
        assert_eq!(fixed.organizer_nonce, [0x4D; 32]);
        assert_eq!(fixed.election_id, compute_election_id(&pk, &[0x4D; 32]));
        let mut next = [0u8; 32];
        r.fill_bytes(&mut next);
        assert_eq!(next, nonce, "the rng was not touched");

        // `now` is the caller's: an end at or before it is refused.
        let late = prepare(
            spec(None),
            Some(&wardens),
            elig.clone(),
            &pk,
            &f.trusted,
            NOW + 1_000,
            &mut rng(1),
        );
        assert!(matches!(late, Err(SdkError::Params(_))), "{late:?}");
        wardens.wardens[1].connected = false;
        assert!(matches!(
            prepare(
                spec(None),
                Some(&wardens),
                elig.clone(),
                &pk,
                &f.trusted,
                NOW,
                &mut rng(1)
            ),
            Err(SdkError::CommitteeUnavailable {
                needed: 3,
                available: 2
            })
        ));
        assert!(matches!(
            prepare(spec(None), None, elig, &pk, &f.trusted, NOW, &mut rng(1)),
            Err(SdkError::InvalidInput(_))
        ));
    }

    /// Every prepared election is verified, whatever the spec says about θ, and its policy
    /// binds the params it returns.
    #[test]
    fn every_prepared_election_is_verified_with_its_policy() {
        let f = fixture();
        let pk = f.organizer.public_key().as_bytes().to_vec();
        let elig = census_eligibility(&census(f)).unwrap();
        let mut theta_one = spec(Some(f.info.params.committee.clone()));
        theta_one.allow_theta_one = true;
        for s in [spec(Some(f.info.params.committee.clone())), theta_one] {
            let one = s.allow_theta_one;
            let p = prepare(s, None, elig.clone(), &pk, &f.trusted, NOW, &mut rng(9)).unwrap();
            assert_eq!(p.wardens.flags & FLAG_VERIFIED, FLAG_VERIFIED);
            assert_eq!(p.wardens.flags & FLAG_ALLOW_THETA_ONE != 0, one);
            assert_eq!(StarkElectionParams::decode(&p.encode()), Ok(p.clone()));
            assert_eq!(p.wardens.ballot_rules, p.rules_digest());
        }
    }

    /// A mode whose packing needs 25 lanes is refused before anything is signed, as is any
    /// mode the policy refuses.
    #[test]
    fn a_mode_over_24_lanes_is_refused_before_signing() {
        let f = fixture();
        let pk = f.organizer.public_key().as_bytes().to_vec();
        let elig = census_eligibility(&census(f)).unwrap();
        let committee = Some(f.info.params.committee.clone());
        // Weighted 0..=1 at a 2^31 weight bound needs a 63-bit lane per field.
        let mut wide = spec(committee.clone());
        wide.mode = BallotMode {
            num_fields: 25,
            max_value: 1,
            max_value_sum: 25,
            weighted: true,
            ..mode()
        };
        wide.max_weight = 1 << 31;
        let got = prepare(
            wide.clone(),
            None,
            elig.clone(),
            &pk,
            &f.trusted,
            NOW,
            &mut rng(1),
        );
        assert!(
            matches!(got, Err(SdkError::Policy(PolicyError::Lanes))),
            "{got:?}"
        );
        wide.mode.num_fields = 24;
        wide.mode.max_value_sum = 24;
        let p = prepare(wide, None, elig.clone(), &pk, &f.trusted, NOW, &mut rng(1)).unwrap();
        assert_eq!(p.wardens.num_fields, 24);
        let mut bad = spec(committee);
        bad.mode.max_value_sum = 0;
        assert!(matches!(
            prepare(bad, None, elig, &pk, &f.trusted, NOW, &mut rng(1)),
            Err(SdkError::Policy(PolicyError::MaxValueSum))
        ));
    }

    #[test]
    fn create_request_carries_the_protocol_signature_and_the_policy() {
        let f = fixture();
        let params = &f.info.params;
        let pk = f.organizer.public_key().as_bytes().to_vec();
        let census = check_prepared(&f.policy, census(f), &pk).unwrap();
        let sig = create_signing(params)
            .sign(&f.organizer, &mut rng(2))
            .unwrap();
        assert_eq!(sig, sign_create(params, &f.organizer, &mut rng(2)).unwrap());
        let req = create_request(&f.policy, census.clone(), sig.clone()).unwrap();
        assert_eq!(
            req,
            CreateElection {
                params: params.clone(),
                census: census.clone(),
                organizer_sig: sig.clone(),
                policy: f.policy.encode(),
            }
        );
        // The policy is the body's last field: the encoding ends with its length and bytes.
        let body = wardens_protocol::wire::encode(&req).unwrap();
        assert!(body.ends_with(&f.policy.encode()));
        assert!(f.policy.encode().len() <= wardens_ballot::params::MAX_POLICY_LEN);
        // A signature by another key, or over other params, is refused before any POST.
        let other = create_signing(params).sign(&f.voter, &mut rng(2)).unwrap();
        assert!(create_request(&f.policy, census.clone(), other).is_err());
        let voter_pk = f.voter.public_key().as_bytes().to_vec();
        assert!(matches!(
            check_prepared(&f.policy, census.clone(), &voter_pk),
            Err(SdkError::InvalidInput(_))
        ));
        assert!(check_prepared(&f.policy, Vec::new(), &pk).is_err());
        // A weight above the policy's bound is refused before any POST.
        let heavy = vec![CensusEntry {
            weight: 2,
            ..census[0]
        }];
        let mut p = params.clone();
        p.eligibility = census_eligibility(&heavy).unwrap();
        let mut heavy_policy = f.policy.clone();
        heavy_policy.wardens = p;
        assert!(matches!(
            check_prepared(&heavy_policy, heavy, &pk),
            Err(SdkError::Policy(PolicyError::CensusWeight))
        ));

        let mut resp = CreateElectionResponse {
            election_id: params.election_id,
            state: ElectionState::KeyCeremony,
        };
        check_created(&resp, params).unwrap();
        resp.election_id[0] ^= 1;
        assert!(matches!(
            check_created(&resp, params),
            Err(SdkError::Verify(VerifyError::WrongElection))
        ));
    }

    #[test]
    fn close_and_extend_requests_carry_the_protocol_signatures() {
        let f = fixture();
        let (id, pk) = (f.info.params.election_id, f.organizer.public_key());
        let pk = pk.as_bytes();
        let sig = close_signing(&id, NOW + 5)
            .sign(&f.organizer, &mut rng(3))
            .unwrap();
        let req = close_request(&id, NOW + 5, sig, pk).unwrap();
        assert_eq!(
            req,
            CloseElection {
                election_id: id,
                close: sign_close(&id, NOW + 5, &f.organizer, &mut rng(3)).unwrap(),
            }
        );
        let wrong = close_signing(&id, NOW + 6)
            .sign(&f.organizer, &mut rng(3))
            .unwrap();
        assert!(close_request(&id, NOW + 5, wrong, pk).is_err());

        let sig = extend_signing(&id, NOW + 9)
            .sign(&f.organizer, &mut rng(4))
            .unwrap();
        let req = extend_request(&id, NOW + 9, sig, pk).unwrap();
        assert_eq!(
            req,
            ExtendTallyDeadline {
                election_id: id,
                tally_deadline: NOW + 9,
                organizer_sig: sign_extend(&id, NOW + 9, &f.organizer, &mut rng(4)).unwrap(),
            }
        );
        let voter_pk = f.voter.public_key().as_bytes().to_vec();
        let sig = extend_signing(&id, NOW + 9)
            .sign(&f.organizer, &mut rng(4))
            .unwrap();
        assert!(extend_request(&id, NOW + 9, sig, &voter_pk).is_err());
    }

    /// A proven package, signed through `PendingBallot`, is the envelope the protocol signs
    /// under the same stream, with its proof and credential riding along.
    #[test]
    fn ballot_is_the_protocol_package_signed_with_the_same_stream() {
        let f = fixture();
        let params = &f.keys.params;
        let vid = voter_id(f.voter.public_key().as_bytes());
        let pk = f.voter.public_key().as_bytes().to_vec();
        let at = cast_at(params, NOW + 7);
        let lanes = vec![3; usize::from(params.num_fields)];
        let pending = |r: &mut ChaCha20Rng| PendingBallot {
            package: build_package(&f.keys, &f.matrix, &vid, 1, at, &lanes, r).unwrap(),
            validity_proof: Some(vec![7]),
            csp_sig: None,
        };

        let mut r = rng(5);
        let pending = pending(&mut r);
        let sig = pending
            .signing(params)
            .unwrap()
            .sign(&f.voter, &mut r)
            .unwrap();
        let env = pending.clone().finish(params, pk.clone(), sig).unwrap();

        let mut r = rng(5);
        let package = build_package(&f.keys, &f.matrix, &vid, 1, at, &lanes, &mut r).unwrap();
        let mut want = BallotEnvelope::sign(params, package, &f.voter, &mut r).unwrap();
        want.validity_proof = Some(vec![7]);
        assert_eq!(env, want);

        // A signature over another package is refused; a proof and credential ride along.
        let other = PendingBallot {
            package: build_package(&f.keys, &f.matrix, &vid, 1, at, &lanes, &mut r).unwrap(),
            validity_proof: None,
            csp_sig: None,
        };
        let sig = other
            .signing(params)
            .unwrap()
            .sign(&f.voter, &mut r)
            .unwrap();
        assert!(matches!(
            pending.clone().finish(params, pk.clone(), sig.clone()),
            Err(SdkError::Package(_))
        ));
        let extra = PendingBallot {
            validity_proof: Some(vec![1]),
            csp_sig: Some(vec![2]),
            ..other
        };
        let env = extra.finish(params, pk, sig).unwrap();
        assert_eq!(
            (env.validity_proof, env.csp_sig),
            (Some(vec![1]), Some(vec![2]))
        );
    }

    #[test]
    fn cast_at_is_the_clock_within_the_window() {
        let params = &fixture().keys.params;
        let (start, end) = (params.start, params.end);
        assert_eq!(cast_at(params, 0), start);
        assert_eq!(cast_at(params, start + 3), start + 3);
        assert_eq!(cast_at(params, u64::MAX), end);
        assert_eq!(recast_at(params, start + 3, start + 9), start + 9);
        assert_eq!(recast_at(params, start + 9, start + 3), start + 9);
    }

    #[test]
    fn key_set_is_opened_against_the_trusted_list_and_the_pins() {
        let f = fixture();
        let id = f.info.params.election_id;
        let open = |info: &ElectionInfo, expected: Option<&ElectionParams>| {
            open_key_set(
                info,
                &id,
                &f.trusted,
                Some(VoterPolicy::default()),
                expected,
            )
        };
        assert_eq!(
            open(&f.info, Some(&f.info.params)).unwrap().params,
            f.keys.params
        );
        let mut other = f.info.params.clone();
        other.max_value += 1;
        assert!(matches!(
            open(&f.info, Some(&other)),
            Err(SdkError::Verify(VerifyError::ParamsMismatch))
        ));
        let mut info = f.info.clone();
        info.organizer_sig = sign_create(&other, &f.organizer, &mut rng(6)).unwrap();
        assert!(matches!(
            open(&info, None),
            Err(SdkError::Verify(VerifyError::OrganizerSignature(_)))
        ));
        info.key_set = None;
        assert!(matches!(open(&info, None), Err(SdkError::KeySetNotReady)));
    }

    #[test]
    fn batch_request_is_one_batch_within_the_byte_cap() {
        let env = BallotEnvelope {
            version: wardens_protocol::package::ENVELOPE_VERSION,
            package: vec![1; 64],
            voter_pk: vec![2; 8],
            voter_sig: vec![3; 8],
            validity_proof: None,
            csp_sig: None,
        };
        let id = fixture().info.params.election_id;
        let req = batch_request(id, vec![env.clone()]);
        assert_eq!((req.election_id, req.envelopes), (id, vec![env.clone()]));
        check_batch_size(std::slice::from_ref(&env)).unwrap();
        let big = BallotEnvelope {
            validity_proof: Some(vec![0; MAX_BODY_BYTES]),
            ..env
        };
        assert!(matches!(
            check_batch_size(&[big]),
            Err(SdkError::InvalidInput(_))
        ));
    }
}
