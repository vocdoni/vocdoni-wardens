//! The gate invitation signature: what it binds, and that addresses are signed normalized.
use rand::SeedableRng;
use rand::rngs::ChaCha20Rng;
use wardens_crypto::UserSigningKey;
use wardens_sdk::gate::{Invitation, invitations_body, sign_invitations, verify_invitations};

fn inv(email: &str, seed: u8) -> Invitation {
    Invitation {
        email: email.into(),
        seed: [seed; 32],
    }
}

#[test]
fn the_signature_binds_the_election_order_addresses_and_seeds() {
    let sk = UserSigningKey::from_seed(&[1; 32]);
    let pk = sk.public_key().as_bytes().to_vec();
    let eid = [0xE0; 32];
    let list = vec![inv("ana@example.org", 1), inv("ben@example.org", 2)];
    let sig = sign_invitations(&sk, &eid, &list, &mut ChaCha20Rng::seed_from_u64(1)).unwrap();
    assert!(verify_invitations(&pk, &eid, &list, &sig).is_ok());
    // Case and surrounding spaces of an address are not signed.
    let shouty = vec![inv(" ANA@Example.org ", 1), inv("ben@example.org", 2)];
    assert!(verify_invitations(&pk, &eid, &shouty, &sig).is_ok());
    let tampered = [
        vec![inv("ben@example.org", 2), inv("ana@example.org", 1)],
        vec![inv("ana@example.org", 1), inv("eve@example.org", 2)],
        vec![inv("ana@example.org", 1), inv("ben@example.org", 3)],
        vec![inv("ana@example.org", 1)],
    ];
    for t in &tampered {
        assert!(verify_invitations(&pk, &eid, t, &sig).is_err());
    }
    assert!(verify_invitations(&pk, &[0xE1; 32], &list, &sig).is_err());
    let other = UserSigningKey::from_seed(&[2; 32]).public_key();
    assert!(verify_invitations(other.as_bytes(), &eid, &list, &sig).is_err());
    // The body is the election id and a 32-byte digest.
    assert_eq!(invitations_body(&eid, &list).len(), 64);
    assert_eq!(invitations_body(&eid, &list)[..32], eid);
}
