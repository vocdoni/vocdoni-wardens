//! Test fixtures for the ballot statement: an offline election with a real key ceremony and
//! voters, like the wardens-protocol tests' `fixture()`. Test code only; it panics freely.
use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock, RwLock};

use rand::rngs::StdRng;
use rand::{CryptoRng, SeedableRng};
use wardens_crypto::lattice::Matrix;
use wardens_crypto::{
    Digest, Fp, KemDecapsKey, KemSeed, UserSigningKey, WardenSigningKey, h, share,
};
use wardens_protocol::ceremony::{ElectionKeySet, VerifiedKeySet, WardenElectionKey};
use wardens_protocol::error::PackageError;
use wardens_protocol::package::{
    BallotEnvelope, Package, PackageLayout, PackageWitness, build_package,
    build_package_from_shares, build_package_with_witness, parse_full_package,
};
use wardens_protocol::params::{
    CensusEntry, ElectionParams, Eligibility, FLAG_ALLOW_THETA_ONE, FLAG_VERIFIED, PARAMS_VERSION,
    TrustedWardens, census_root, compute_election_id, voter_id, warden_id,
};
use wardens_protocol::validator::{BallotValidator, ValidityError};
use wardens_protocol::{ElectionId, VoterId};
use zeroize::Zeroizing;

use crate::mode::BallotMode;
use crate::packing::wardens_shape;
use crate::params::{LEGACY_PROOF_SUITES, PROOF_SUITE, StarkElectionParams, ballot_rules};
use crate::validator::{PolicyValidator, matches_policy};

/// The circuit tests pass each ballot's weight to the prover and verifier themselves, so the
/// census is unit weights and is not consulted.
pub struct Fixture {
    pub policy: StarkElectionParams,
    pub keys: VerifiedKeySet,
    pub voters: Vec<UserSigningKey>,
    pub trusted: TrustedWardens,
    /// `rho_i` of warden i+1, for [`Fixture::decaps_key`].
    pub seeds: Vec<KemSeed>,
    pub organizer: UserSigningKey,
    /// The election's lattice matrix, which every package commits with.
    pub matrix: Arc<Matrix>,
}

type Key = (u8, u8, BallotMode, u64, usize, u32, u64);

/// One fixture per argument tuple, built once per test binary and shared.
pub fn fixture(
    nu: u8,
    theta: u8,
    mode: BallotMode,
    max_weight: u64,
    n_voters: usize,
    seed: u64,
) -> Arc<Fixture> {
    let census_size = u32::try_from(n_voters).expect("census size");
    fixture_with_census(nu, theta, mode, max_weight, n_voters, census_size, seed)
}

/// [`fixture`] whose census is padded with random unit entries to `census_size`, which fixes the
/// packing, without a key per entry.
pub fn fixture_with_census(
    nu: u8,
    theta: u8,
    mode: BallotMode,
    max_weight: u64,
    n_voters: usize,
    census_size: u32,
    seed: u64,
) -> Arc<Fixture> {
    static CACHE: OnceLock<Mutex<HashMap<Key, Arc<Fixture>>>> = OnceLock::new();
    let key = (nu, theta, mode, max_weight, n_voters, census_size, seed);
    let mut cache = CACHE
        .get_or_init(Default::default)
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    cache
        .entry(key)
        .or_insert_with(|| {
            Arc::new(build(
                nu,
                theta,
                mode,
                max_weight,
                n_voters,
                census_size,
                seed,
            ))
        })
        .clone()
}

fn build(
    nu: u8,
    theta: u8,
    mode: BallotMode,
    max_weight: u64,
    n_voters: usize,
    census_size: u32,
    seed: u64,
) -> Fixture {
    let mut rng = StdRng::seed_from_u64(seed);
    let organizer = UserSigningKey::generate(&mut rng);
    let voters: Vec<UserSigningKey> = (0..n_voters)
        .map(|_| UserSigningKey::generate(&mut rng))
        .collect();
    let mut census: Vec<CensusEntry> = voters
        .iter()
        .map(|v| CensusEntry::unit(voter_id(v.public_key().as_bytes())))
        .collect();
    let pad = usize::try_from(census_size).expect("census size");
    assert!(pad >= n_voters, "census smaller than the voters");
    census.extend((n_voters..pad).map(|_| {
        let mut id = [0u8; 32];
        rand::Rng::fill_bytes(&mut rng, &mut id);
        CensusEntry::unit(id)
    }));
    census.sort_unstable();
    let (num_fields, max_value) =
        wardens_shape(&mode, max_weight, census_size).expect("fixture policy");
    let wardens: Vec<WardenSigningKey> = (0..nu)
        .map(|_| WardenSigningKey::generate(&mut rng))
        .collect();
    let trusted = TrustedWardens::from_public_keys(wardens.iter().map(|w| w.public_key()))
        .expect("distinct warden keys");
    let organizer_pk = organizer.public_key().as_bytes().to_vec();
    let mut organizer_nonce = [0u8; 32];
    rand::Rng::fill_bytes(&mut rng, &mut organizer_nonce);
    let params = ElectionParams {
        version: PARAMS_VERSION,
        election_id: compute_election_id(&organizer_pk, &organizer_nonce),
        organizer_nonce,
        nu,
        theta,
        quorum_q: theta,
        num_fields,
        max_value,
        start: 1_000,
        end: 2_000,
        flags: FLAG_VERIFIED | if theta == 1 { FLAG_ALLOW_THETA_ONE } else { 0 },
        organizer_pk,
        eligibility: Eligibility::Census {
            root: census_root(&census).expect("census"),
            size: census_size,
        },
        ballot_rules: ballot_rules(&mode, max_weight, census_size).expect("fixture policy"),
        committee: wardens.iter().map(|w| warden_id(&w.public_key())).collect(),
    };
    let seeds: Vec<KemSeed> = (0..nu).map(|_| KemSeed::generate(&mut rng)).collect();
    let keys = seeds
        .iter()
        .zip(&wardens)
        .zip(1..=nu)
        .map(|((s, w), i)| {
            WardenElectionKey::create(&params, i, s, w, &mut rng).expect("warden key")
        })
        .collect();
    let keys = ElectionKeySet {
        params: params.clone(),
        keys,
    }
    .verify(&trusted, None)
    .expect("key set");
    let matrix = Arc::new(Matrix::for_election(&params.election_id).expect("matrix"));
    let policy = StarkElectionParams::new(params, mode, max_weight).expect("fixture policy");
    Fixture {
        policy,
        keys,
        voters,
        trusted,
        seeds,
        organizer,
        matrix,
    }
}

impl Fixture {
    pub fn voter_id(&self, voter: usize) -> VoterId {
        voter_id(self.voters[voter].public_key().as_bytes())
    }

    /// `dk` of warden `index` (1-based).
    pub fn decaps_key(&self, index: u8) -> KemDecapsKey {
        KemDecapsKey::from_seed(&self.seeds[usize::from(index) - 1])
    }

    /// Packs `votes` (no ballot-rule check, so negative tests can build bad ballots) and builds
    /// the package with its witness, cast at `start`: the full-form bytes the voter submits and
    /// the parsed public form a verifier holds.
    pub fn ballot(
        &self,
        voter: usize,
        votes: &[u64],
        weight: u64,
        rng: &mut StdRng,
    ) -> (Vec<u8>, Package, PackageWitness) {
        let lanes = self
            .policy
            .packing()
            .pack(&self.policy.mode, votes, weight)
            .expect("pack");
        let (bytes, witness) = build_package_with_witness(
            &self.keys,
            &self.matrix,
            &self.voter_id(voter),
            weight,
            self.policy.wardens.start,
            &lanes,
            rng,
        )
        .expect("package");
        let pkg = parse_full_package(&self.policy.wardens, &bytes)
            .expect("parse")
            .package;
        (bytes, pkg, witness)
    }
}

/// Domain of the fake ballot proof. `scripts/no-test-hooks.sh` fails any release binary that
/// holds this string, so [`DigestBoundProof`] cannot ship.
pub const TEST_PROOF_DOMAIN: &str = "wardens-test-proof-not-for-release";

/// `max_weight` of [`test_mode`]: with `max_value = 1` weighted, every slot needs 32 bits or
/// more at any voter cap, so a lane holds one field.
pub const TEST_MAX_WEIGHT: u64 = 1 << 31;

/// A mode of `num_fields` fields (at most `MAX_LANES`) packed one per lane: the wardens params
/// keep `num_fields`, and their `max_value` is [`TEST_MAX_WEIGHT`].
pub fn test_mode(num_fields: u8) -> BallotMode {
    BallotMode {
        num_fields,
        min_value: 0,
        max_value: 1,
        unique_values: false,
        cost_exponent: 1,
        max_value_sum: u64::from(num_fields),
        min_value_sum: 0,
        cost_from_weight: false,
        weighted: true,
    }
}

/// Makes `params` verified under the [`test_mode`] of its `num_fields` (flag, `max_value`,
/// `ballot_rules`) and returns that policy. Call it after the eligibility is final: the rules
/// depend on the voter cap.
pub fn test_policy(params: &mut ElectionParams) -> StarkElectionParams {
    let policy = try_test_policy(params).expect("test policy");
    *params = policy.wardens.clone();
    policy
}

/// [`test_policy`] of a copy of `params`, `None` for params no policy takes (a test's invalid
/// edit, left for the hub to refuse).
pub fn try_test_policy(params: &ElectionParams) -> Option<StarkElectionParams> {
    let mode = test_mode(params.num_fields);
    let mut p = params.clone();
    p.flags |= FLAG_VERIFIED;
    p.max_value = wardens_shape(&mode, TEST_MAX_WEIGHT, p.voter_cap()).ok()?.1;
    p.ballot_rules = ballot_rules(&mode, TEST_MAX_WEIGHT, p.voter_cap()).ok()?;
    StarkElectionParams::new(p, mode, TEST_MAX_WEIGHT).ok()
}

/// The fake proof of a package: `H(TEST_PROOF_DOMAIN, election_id || pkg_digest || weight)`.
pub fn fake_proof(election_id: &ElectionId, pkg_digest: &Digest, weight: u64) -> Vec<u8> {
    h(
        TEST_PROOF_DOMAIN,
        &[election_id, pkg_digest, &weight.to_le_bytes()],
    )
    .to_vec()
}

/// [`fake_proof`] of full-form `package` bytes, `None` for bytes that do not parse.
pub fn fake_proof_of(params: &ElectionParams, package: &[u8]) -> Option<Vec<u8>> {
    let full = parse_full_package(params, package).ok()?;
    let pkg = full.package;
    Some(fake_proof(&params.election_id, &pkg.digest(), pkg.weight))
}

/// `env` with the fake proof of its full-form package (unchanged if the package does not parse).
pub fn with_fake_proof(params: &ElectionParams, mut env: BallotEnvelope) -> BallotEnvelope {
    if let Some(p) = fake_proof_of(params, &env.package) {
        env.validity_proof = Some(p);
    }
    env
}

/// The test ballot validator: it accepts exactly the [`fake_proof`] of the package and weight,
/// and answers `serves`, `max_weight` and `check_census` from the registered policy as
/// `StarkValidator` does, so every policy check runs for real.
#[derive(Default)]
pub struct DigestBoundProof {
    policies: RwLock<HashMap<ElectionId, StarkElectionParams>>,
    auditing: bool,
}

impl DigestBoundProof {
    pub fn new() -> Self {
        Self::default()
    }

    /// An auditor's: it also serves the policies of [`LEGACY_PROOF_SUITES`], as
    /// `StarkValidator::auditing` does.
    pub fn auditing() -> Self {
        Self {
            auditing: true,
            ..Self::default()
        }
    }

    /// Registered elections.
    pub fn len(&self) -> usize {
        self.read().len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn is_registered(&self, election_id: &ElectionId) -> bool {
        self.read().contains_key(election_id)
    }

    fn read(&self) -> std::sync::RwLockReadGuard<'_, HashMap<ElectionId, StarkElectionParams>> {
        self.policies.read().unwrap_or_else(|p| p.into_inner())
    }

    fn policy(&self, params: &ElectionParams) -> Result<StarkElectionParams, ValidityError> {
        let p = (self.read().get(&params.election_id).cloned())
            .ok_or_else(|| ValidityError::Invalid("election not registered".into()))?;
        let legacy = self.auditing && LEGACY_PROOF_SUITES.contains(&p.suite());
        matches_policy(
            &p,
            params,
            if legacy {
                &LEGACY_PROOF_SUITES
            } else {
                &[PROOF_SUITE]
            },
        )?;
        Ok(p)
    }
}

impl BallotValidator for DigestBoundProof {
    fn check(
        &self,
        params: &ElectionParams,
        package: &Package,
        weight: u64,
        proof: Option<&[u8]>,
    ) -> Result<(), ValidityError> {
        let policy = self.policy(params)?;
        if weight == 0 || weight > policy.max_weight {
            return Err(ValidityError::Invalid(
                "weight outside [1, max_weight]".into(),
            ));
        }
        let want = fake_proof(&params.election_id, &package.digest(), weight);
        match proof {
            Some(p) if p == want.as_slice() => Ok(()),
            Some(_) => Err(ValidityError::Invalid(
                "not the fake proof of this package".into(),
            )),
            None => Err(ValidityError::Invalid("missing validity proof".into())),
        }
    }

    fn serves(&self, params: &ElectionParams) -> Result<(), ValidityError> {
        self.policy(params).map(|_| ())
    }

    fn max_weight(&self, params: &ElectionParams) -> Option<u64> {
        self.policy(params).ok().map(|p| p.max_weight)
    }

    fn check_census(
        &self,
        params: &ElectionParams,
        census: &[CensusEntry],
    ) -> Result<(), ValidityError> {
        if params.csp_key().is_some() {
            return Ok(());
        }
        (self.policy(params)?.check_census(census))
            .map_err(|e| ValidityError::Invalid(format!("census: {e}")))
    }
}

impl PolicyValidator for DigestBoundProof {
    fn register(&self, policy: &StarkElectionParams) -> Result<(), ValidityError> {
        let mut map = self.policies.write().unwrap_or_else(|p| p.into_inner());
        match map.get(&policy.wardens.election_id) {
            Some(p) if p == policy => Ok(()),
            Some(_) => Err(ValidityError::Invalid(
                "another policy is registered for this election".into(),
            )),
            None => {
                map.insert(policy.wardens.election_id, policy.clone());
                Ok(())
            }
        }
    }

    fn unregister(&self, election_id: &ElectionId) {
        let mut map = self.policies.write().unwrap_or_else(|p| p.into_inner());
        map.remove(election_id);
    }
}

/// A signed ballot with the fake proof: `votes` are lane values, packed by nobody, so tests
/// can put any value in a field (the stock builder's package, now proven by the fake).
#[allow(clippy::too_many_arguments)]
pub fn fake_ballot<R: CryptoRng + ?Sized>(
    keys: &VerifiedKeySet,
    matrix: &Matrix,
    voter: &UserSigningKey,
    votes: &[u64],
    weight: u64,
    cast_at: u64,
    rng: &mut R,
) -> Result<BallotEnvelope, PackageError> {
    let vid = voter_id(voter.public_key().as_bytes());
    let pkg = build_package(keys, matrix, &vid, weight, cast_at, votes, rng)?;
    sign_with_fake_proof(&keys.params, pkg, voter, rng)
}

/// [`fake_ballot`] with one byte of `ct_i` flipped for every warden in `indices`: a ballot
/// whose ciphertext toward those wardens does not decapsulate to its share.
#[allow(clippy::too_many_arguments)]
pub fn fake_ballot_corrupt_ct<R: CryptoRng + ?Sized>(
    keys: &VerifiedKeySet,
    matrix: &Matrix,
    voter: &UserSigningKey,
    votes: &[u64],
    indices: &[u8],
    cast_at: u64,
    rng: &mut R,
) -> Result<BallotEnvelope, PackageError> {
    let vid = voter_id(voter.public_key().as_bytes());
    let mut pkg = build_package(keys, matrix, &vid, 1, cast_at, votes, rng)?;
    let layout = PackageLayout::new(&keys.params);
    for &i in indices {
        let at = layout.ct_range(i).ok_or(PackageError::VoteCount)?.start;
        pkg[at] ^= 0x01;
    }
    sign_with_fake_proof(&keys.params, pkg, voter, rng)
}

/// [`fake_ballot`] whose shares toward the wardens in `indices` are each one higher, so with
/// θ < ν they lie on no single polynomial; every commitment still opens (what a ballot proof
/// rules out).
#[allow(clippy::too_many_arguments)]
pub fn fake_ballot_off_polynomial<R: CryptoRng + ?Sized>(
    keys: &VerifiedKeySet,
    matrix: &Matrix,
    voter: &UserSigningKey,
    votes: &[u64],
    indices: &[u8],
    cast_at: u64,
    rng: &mut R,
) -> Result<BallotEnvelope, PackageError> {
    let params = &keys.params;
    if votes.len() != usize::from(params.num_fields) {
        return Err(PackageError::VoteCount);
    }
    let mut rows: Vec<Vec<Fp>> = (0..params.nu)
        .map(|_| Vec::with_capacity(votes.len()))
        .collect();
    for &v in votes {
        let secret = Fp::from_canonical(v).ok_or(PackageError::VoteOutOfRange)?;
        let shares = share(secret, params.theta, params.nu, rng)?;
        for (row, s) in rows.iter_mut().zip(shares.iter()) {
            row.push(*s);
        }
    }
    for &i in indices {
        let row = (usize::from(i).checked_sub(1).and_then(|k| rows.get_mut(k)))
            .ok_or(PackageError::VoteCount)?;
        for s in row.iter_mut() {
            *s += Fp::ONE;
        }
    }
    let rows: Vec<Zeroizing<Vec<Fp>>> = rows.into_iter().map(Zeroizing::new).collect();
    let vid = voter_id(voter.public_key().as_bytes());
    let (pkg, _, _) = build_package_from_shares(keys, matrix, &vid, 1, cast_at, &rows, rng)?;
    sign_with_fake_proof(params, pkg, voter, rng)
}

fn sign_with_fake_proof<R: CryptoRng + ?Sized>(
    params: &ElectionParams,
    pkg: Vec<u8>,
    voter: &UserSigningKey,
    rng: &mut R,
) -> Result<BallotEnvelope, PackageError> {
    let env = BallotEnvelope::sign(params, pkg, voter, rng)?;
    Ok(with_fake_proof(params, env))
}

#[cfg(test)]
mod tests {
    use wardens_crypto::reconstruct;
    use wardens_protocol::package::{check_full_share, full_pkg_digest, pkg_digest};

    use super::*;
    use crate::mode::check_ballot;
    use crate::public::{
        LayoutError, PV_PKG_DIGEST, PV_T0, num_public_values, public_values, pv_t1, pv_weight,
        words_le,
    };
    use crate::witness::{decode_witness, encode_witness};

    /// n = 4, B = 26, k = 2, L = 2 at 4 voters.
    fn mode() -> BallotMode {
        BallotMode {
            num_fields: 4,
            min_value: 0,
            max_value: 15,
            unique_values: false,
            cost_exponent: 1,
            max_value_sum: 30,
            min_value_sum: 0,
            cost_from_weight: false,
            weighted: true,
        }
    }

    fn fx() -> Arc<Fixture> {
        fixture(5, 3, mode(), 1 << 20, 4, 1)
    }

    /// The fake proof binds the election, the package and the weight, and the fake answers
    /// only for a registered policy whose params are the election's, as `StarkValidator` does.
    #[test]
    fn digest_bound_proof_accepts_exactly_its_own_proof() {
        let f = fx();
        let params = &f.policy.wardens;
        let mut rng = StdRng::seed_from_u64(3);
        let (bytes, pkg, _) = f.ballot(0, &[1, 2, 3, 4], 5, &mut rng);
        let proof = fake_proof_of(params, &bytes).unwrap();
        let v = DigestBoundProof::new();
        assert!(
            v.check(params, &pkg, 5, Some(&proof)).is_err(),
            "unregistered"
        );
        assert!(v.serves(params).is_err());
        v.register(&f.policy).unwrap();
        v.register(&f.policy).unwrap();
        assert_eq!(v.len(), 1);
        v.serves(params).unwrap();
        assert_eq!(v.max_weight(params), Some(1 << 20));
        v.check(params, &pkg, 5, Some(&proof)).unwrap();
        for (weight, p) in [
            (4, Some(proof.as_slice())),
            (5, Some(&[1u8][..])),
            (5, None),
        ] {
            assert!(v.check(params, &pkg, weight, p).is_err(), "{weight} {p:?}");
        }
        let mut other = params.clone();
        other.end += 1;
        assert!(v.check(&other, &pkg, 5, Some(&proof)).is_err());
        let mut rival = f.policy.clone();
        rival.max_weight += 1;
        assert!(v.register(&rival).is_err(), "another policy");
        v.unregister(&params.election_id);
        assert!(v.is_empty() && v.serves(params).is_err());
    }

    /// A policy of the legacy suite is served by the auditing fake only, as by
    /// `StarkValidator::auditing`.
    #[test]
    fn only_the_auditing_fake_serves_a_legacy_policy() {
        let f = fx();
        let mut w = f.policy.wardens.clone();
        w.ballot_rules = crate::params::rules_digest_for(
            LEGACY_PROOF_SUITES[0],
            &f.policy.mode,
            f.policy.max_weight,
            f.policy.packing(),
        );
        let legacy = StarkElectionParams::new(w, f.policy.mode, f.policy.max_weight).unwrap();
        assert_eq!(legacy.suite(), LEGACY_PROOF_SUITES[0]);
        let (current, auditor) = (DigestBoundProof::new(), DigestBoundProof::auditing());
        for v in [&current, &auditor] {
            v.register(&legacy).unwrap();
        }
        assert!(current.serves(&legacy.wardens).is_err());
        auditor.serves(&legacy.wardens).unwrap();
        let both = DigestBoundProof::auditing();
        both.register(&f.policy).unwrap();
        both.serves(&f.policy.wardens).unwrap();
    }

    /// The test policy keeps the params' field count, one field per lane, at any voter cap.
    #[test]
    fn the_test_policy_keeps_num_fields_and_binds_the_params() {
        for (nf, cap) in [(1u8, 1u32), (3, 7), (24, 1_000_000)] {
            let mut p = fx().policy.wardens.clone();
            p.num_fields = nf;
            p.eligibility = Eligibility::Csp {
                csp_pk: wardens_protocol::credential::CspPublicKey::from_user_key(
                    &UserSigningKey::from_seed(&[1; 32]).public_key(),
                ),
                max_voters: cap,
            };
            let policy = test_policy(&mut p);
            assert_eq!(policy.packing().lanes, nf);
            assert_eq!(p.max_value, TEST_MAX_WEIGHT);
            assert_eq!(policy.wardens, p);
            let bytes = policy.encode();
            assert_eq!(crate::validator::policy_of(&p, &bytes), Ok(policy));
            let mut other = p.clone();
            other.end += 1;
            assert_eq!(
                crate::validator::policy_of(&other, &bytes),
                Err(crate::params::PolicyError::SignedParams)
            );
        }
    }

    #[test]
    fn fixture_is_cached_and_valid() {
        let f = fx();
        assert!(Arc::ptr_eq(&f, &fx()));
        assert_eq!(f.policy.packing().lanes, 2);
        assert_eq!(f.policy.validate(), Ok(()));
        // wardens_shape keeps the wardens tally bound max_value · N < p.
        assert_eq!(f.policy.wardens.validate(&f.trusted, None), Ok(()));
        assert_eq!(
            *f.matrix,
            Matrix::for_election(&f.policy.wardens.election_id).unwrap()
        );
    }

    #[test]
    fn package_opens_for_every_warden_and_reconstructs_the_lanes() {
        let f = fx();
        let mut rng = StdRng::seed_from_u64(9);
        let votes = [3, 0, 15, 7];
        assert_eq!(
            check_ballot(&f.policy.mode, &votes, 5, f.policy.max_weight),
            Ok(25)
        );
        let (bytes, _, witness) = f.ballot(2, &votes, 5, &mut rng);
        let pkg = parse_full_package(&f.policy.wardens, &bytes).unwrap();
        let lanes = f.policy.packing().pack(&f.policy.mode, &votes, 5).unwrap();
        let openings: Vec<_> = (1..=f.policy.wardens.nu)
            .map(|i| {
                check_full_share(&f.policy.wardens, &f.matrix, i, &f.decaps_key(i), &pkg)
                    .expect("open")
            })
            .collect();
        for (o, r) in openings.iter().zip(&witness.r) {
            assert_eq!(*o.r, **r);
        }
        for (l, lane) in lanes.iter().enumerate() {
            let points: Vec<_> = (1..=3u8)
                .map(|i| (i, openings[usize::from(i) - 1].s[l]))
                .collect();
            assert_eq!(reconstruct(&points).unwrap().value(), *lane);
            assert_eq!(witness.coeffs[l][0].value(), *lane);
        }
        let back = f
            .policy
            .packing()
            .unpack_ballot(&f.policy.mode, &lanes, 5)
            .unwrap();
        assert_eq!(back, votes);
        let round = decode_witness(&encode_witness(&witness)).unwrap();
        assert_eq!(round.nonce, witness.nonce);
        assert_eq!(round.seeds.len(), 5);
        assert!(round.r.iter().zip(&witness.r).all(|(a, b)| **a == **b));
    }

    #[test]
    fn public_values_layout() {
        let f = fx();
        let mut rng = StdRng::seed_from_u64(10);
        let (bytes, pkg, _) = f.ballot(1, &[1, 2, 3, 4], 2, &mut rng);
        let pv = public_values(&f.policy, &pkg, 2).unwrap();
        assert_eq!(pv.len(), num_public_values(5, 2));
        assert_eq!(pv.len(), 8 + 8 + 5 * 1280 + 10 + 1);
        assert_eq!(pv[..8], words_le(&f.policy.digest()));
        // The digest the hub computes: over the public form of the builder's bytes.
        let digest = full_pkg_digest(&f.policy.wardens, &bytes).unwrap();
        assert_eq!(pv[PV_PKG_DIGEST..PV_T0], words_le(&digest));
        assert_eq!(digest, pkg_digest(&pkg.to_bytes()));
        assert_ne!(digest, pkg_digest(&bytes));
        // `t0` exactly as the package carries it: NTT form, warden, row, slot order.
        for (i, c) in pkg.commitments.iter().enumerate() {
            let at = PV_T0 + i * 1280;
            assert!(
                pv[at..at + 1280]
                    .iter()
                    .zip(&c.t0)
                    .all(|(a, b)| *a == b.value())
            );
            for (l, t) in c.t1.iter().enumerate() {
                assert_eq!(pv[pv_t1(5) + 2 * i + l], t.value());
            }
        }
        assert_eq!(pv[pv_weight(5, 2)..], [2]);
        let max = f.policy.max_weight;
        let (_, top, _) = f.ballot(1, &[1, 2, 3, 4], max, &mut rng);
        assert_eq!(
            public_values(&f.policy, &top, max).unwrap().last(),
            Some(&max)
        );
        use LayoutError as E;
        // 0, max_weight + 1 and p + 1 are refused natively, and so is a weight in range that is
        // not the header's.
        for w in [0, max + 1, wardens_crypto::P + 1] {
            assert_eq!(
                public_values(&f.policy, &pkg, w),
                Err(E::Weight),
                "weight {w}"
            );
        }
        for w in [1, 3, max] {
            assert_eq!(
                public_values(&f.policy, &pkg, w),
                Err(E::PackageWeight),
                "weight {w}"
            );
        }
        let mut other = pkg.clone();
        other.election_id[0] ^= 1;
        assert_eq!(public_values(&f.policy, &other, 2), Err(E::WrongElection));
        let mut few = pkg.clone();
        few.commitments.pop();
        assert_eq!(public_values(&f.policy, &few, 2), Err(E::Commitments));
        let mut short = pkg.clone();
        short.commitments[2].t1.pop();
        assert_eq!(public_values(&f.policy, &short, 2), Err(E::Commitments));
        let mut short = pkg.clone();
        short.commitments[0].t0.pop();
        assert_eq!(public_values(&f.policy, &short, 2), Err(E::Commitments));
        let mut few = pkg.clone();
        few.cds.pop();
        assert_eq!(public_values(&f.policy, &few, 2), Err(E::CtCount));
        // One too many of each, and a ciphertext digest or commitment short of a warden.
        let mut more = pkg.clone();
        more.cds.push(more.cds[0]);
        assert_eq!(public_values(&f.policy, &more, 2), Err(E::CtCount));
        let mut more = pkg.clone();
        more.commitments.push(more.commitments[0].clone());
        assert_eq!(public_values(&f.policy, &more, 2), Err(E::Commitments));
        let mut long = pkg.clone();
        let x = long.commitments[4].t0[0];
        long.commitments[4].t0.push(x);
        assert_eq!(public_values(&f.policy, &long, 2), Err(E::Commitments));
        let mut long = pkg.clone();
        let x = long.commitments[1].t1[0];
        long.commitments[1].t1.push(x);
        assert_eq!(public_values(&f.policy, &long, 2), Err(E::Commitments));
        let mut none = pkg;
        none.cds.clear();
        none.commitments.clear();
        assert_eq!(public_values(&f.policy, &none, 2), Err(E::CtCount));
    }

    /// The package digest in the public values is the digest of the public form of the exact
    /// bytes the builder emitted, so the re-encoding inverts the strict parse.
    #[test]
    fn package_digest_is_over_the_builder_bytes() {
        let shapes = [
            (fx(), [1, 2, 3, 4]),
            (fixture(3, 2, mode(), 1 << 20, 4, 2), [15, 0, 0, 15]),
        ];
        for (f, votes) in shapes {
            for (voter, seed) in [(0, 20), (3, 21)] {
                let mut rng = StdRng::seed_from_u64(seed);
                let (bytes, pkg, _) = f.ballot(voter, &votes, 1, &mut rng);
                let pv = public_values(&f.policy, &pkg, 1).unwrap();
                let digest = full_pkg_digest(&f.policy.wardens, &bytes).unwrap();
                assert_eq!(pv[PV_PKG_DIGEST..PV_T0], words_le(&digest));
            }
        }
    }
}
