//! Shared deterministic fixtures for the protocol tests.
#![allow(dead_code)]
use std::sync::OnceLock;

use rand::SeedableRng;
use rand::rngs::ChaCha20Rng;
use wardens_crypto::lattice::Matrix;
use wardens_crypto::{KemSeed, UserSigningKey, WardenSigningKey};
use wardens_protocol::VoterId;
use wardens_protocol::ceremony::{ElectionKeySet, VerifiedKeySet, WardenElectionKey};
use wardens_protocol::params::{
    CensusEntry, ElectionParams, Eligibility, FLAG_ALLOW_THETA_ONE, FLAG_VERIFIED, PARAMS_VERSION,
    TrustedWardens, census_root, compute_election_id, voter_id, warden_id,
};

pub fn rng(seed: u64) -> ChaCha20Rng {
    ChaCha20Rng::seed_from_u64(seed)
}

/// Sixteen warden identities (`MAX_NU`), generated once per test binary.
pub fn warden_key_bytes() -> &'static Vec<Vec<u8>> {
    static KEYS: OnceLock<Vec<Vec<u8>>> = OnceLock::new();
    KEYS.get_or_init(|| {
        let mut r = rng(0xA11CE);
        (0..16)
            .map(|_| WardenSigningKey::generate(&mut r).to_bytes().to_vec())
            .collect()
    })
}

pub fn warden_sk(i: usize) -> WardenSigningKey {
    WardenSigningKey::from_bytes(&warden_key_bytes()[i]).unwrap()
}

pub fn trusted_all() -> TrustedWardens {
    TrustedWardens::from_public_keys((0..16).map(|i| warden_sk(i).public_key())).unwrap()
}

/// Weight-1 entries of sorted ids.
pub fn unit_census(ids: &[VoterId]) -> Vec<CensusEntry> {
    ids.iter().map(|id| CensusEntry::unit(*id)).collect()
}

pub struct Fixture {
    pub rng: ChaCha20Rng,
    pub wardens: Vec<WardenSigningKey>,
    pub trusted: TrustedWardens,
    pub organizer: UserSigningKey,
    pub voters: Vec<UserSigningKey>,
    pub census: Vec<VoterId>,
    pub params: ElectionParams,
    pub seeds: Vec<KemSeed>,
    pub key_set: ElectionKeySet,
    pub verified: VerifiedKeySet,
    /// The election's lattice matrix.
    pub matrix: Matrix,
}

pub fn base_params(
    organizer: &UserSigningKey,
    nu: u8,
    theta: u8,
    q: u8,
    nf: u8,
    census: &[VoterId],
) -> ElectionParams {
    let organizer_pk = organizer.public_key().as_bytes().to_vec();
    let organizer_nonce = [0x42u8; 32];
    ElectionParams {
        version: PARAMS_VERSION,
        election_id: compute_election_id(&organizer_pk, &organizer_nonce),
        organizer_nonce,
        nu,
        theta,
        quorum_q: q,
        num_fields: nf,
        max_value: 10,
        start: 1_000,
        end: 2_000,
        flags: FLAG_VERIFIED | if theta == 1 { FLAG_ALLOW_THETA_ONE } else { 0 },
        organizer_pk,
        eligibility: Eligibility::Census {
            root: census_root(&unit_census(census)).unwrap(),
            size: census.len() as u32,
        },
        ballot_rules: [0x52; 32],
        committee: (0..usize::from(nu))
            .map(|i| warden_id(&warden_sk(i).public_key()))
            .collect(),
    }
}

/// Committee = wardens 0..nu, a full key ceremony with real signatures.
pub fn fixture(nu: u8, theta: u8, q: u8, nf: u8, n_voters: usize, seed: u64) -> Fixture {
    let mut r = rng(seed);
    let organizer = UserSigningKey::generate(&mut r);
    let voters: Vec<UserSigningKey> = (0..n_voters)
        .map(|_| UserSigningKey::generate(&mut r))
        .collect();
    let mut census: Vec<VoterId> = voters
        .iter()
        .map(|v| voter_id(v.public_key().as_bytes()))
        .collect();
    census.sort_unstable();
    let params = base_params(&organizer, nu, theta, q, nf, &census);
    let wardens: Vec<WardenSigningKey> = (0..usize::from(nu)).map(warden_sk).collect();
    let seeds: Vec<KemSeed> = (0..nu).map(|_| KemSeed::generate(&mut r)).collect();
    let keys = (0..nu)
        .map(|i| {
            WardenElectionKey::create(
                &params,
                i + 1,
                &seeds[usize::from(i)],
                &wardens[usize::from(i)],
                &mut r,
            )
            .unwrap()
        })
        .collect();
    let key_set = ElectionKeySet {
        params: params.clone(),
        keys,
    };
    let trusted = trusted_all();
    let verified = key_set.verify(&trusted, None).unwrap();
    let matrix = Matrix::for_election(&params.election_id).unwrap();
    Fixture {
        rng: r,
        wardens,
        trusted,
        organizer,
        voters,
        census,
        params,
        seeds,
        key_set,
        verified,
        matrix,
    }
}
