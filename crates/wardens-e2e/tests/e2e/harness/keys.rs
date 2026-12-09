//! Deterministic identities: sixteen warden keys (generated once per test binary), voters and the
//! organizer from fixed seeds.
use std::sync::OnceLock;

use rand::SeedableRng;
use rand::rngs::ChaCha20Rng;
use wardens_crypto::sig::USER_SEED_LEN;
use wardens_crypto::{UserSigningKey, WardenPublicKey, WardenSigningKey, h};
use wardens_protocol::params::{voter_id, warden_id};
use wardens_protocol::{VoterId, WardenId};

/// Largest registry any test uses.
pub const MAX_WARDENS: usize = 16;

fn warden_keys() -> &'static [WardenSigningKey] {
    static KEYS: OnceLock<Vec<WardenSigningKey>> = OnceLock::new();
    KEYS.get_or_init(|| {
        let mut rng = ChaCha20Rng::seed_from_u64(0xE2E_3A2D);
        (0..MAX_WARDENS)
            .map(|_| WardenSigningKey::generate(&mut rng))
            .collect()
    })
}

/// Signing key of cluster warden `i` (1-based).
pub fn warden_sk(i: usize) -> &'static WardenSigningKey {
    assert!(
        (1..=MAX_WARDENS).contains(&i),
        "warden index {i} out of 1..=16"
    );
    &warden_keys()[i - 1]
}

pub fn warden_pk(i: usize) -> WardenPublicKey {
    warden_sk(i).public_key()
}

pub fn warden_wid(i: usize) -> WardenId {
    warden_id(&warden_pk(i))
}

fn seed(label: &str, n: u64) -> [u8; USER_SEED_LEN] {
    h(label, &[&n.to_le_bytes()])
}

/// Voter `n` (ML-DSA-65 from a fixed seed).
pub fn voter_sk(n: u32) -> UserSigningKey {
    UserSigningKey::from_seed(&seed("e2e-voter", u64::from(n)))
}

pub fn voter_vid(n: u32) -> VoterId {
    voter_id(voter_sk(n).public_key().as_bytes())
}

pub fn organizer_sk() -> UserSigningKey {
    UserSigningKey::from_seed(&seed("e2e-organizer", 0))
}

/// An SLH-DSA key that no registry or trusted set contains.
pub fn unregistered_warden_sk() -> WardenSigningKey {
    WardenSigningKey::generate(&mut ChaCha20Rng::seed_from_u64(0xBAD_3A2D))
}
