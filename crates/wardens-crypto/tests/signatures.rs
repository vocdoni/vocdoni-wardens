//! Signature wrappers: domain separation, round trips and rejection (supports AC-U4/AC-U7/AC-E17).
use rand::SeedableRng;
use rand::rngs::ChaCha20Rng;
use wardens_crypto::*;

#[test]
fn warden_sign_verify_and_reject() {
    let mut rng = ChaCha20Rng::seed_from_u64(11);
    let sk = WardenSigningKey::generate(&mut rng);
    let pk = sk.public_key();
    let sig = sk.sign("ack", b"body", &mut rng).unwrap();
    assert_eq!(sig.len(), WARDEN_SIG_LEN);
    pk.verify("ack", b"body", &sig).unwrap();
    assert_eq!(
        pk.verify("partial", b"body", &sig),
        Err(CryptoError::BadSignature)
    );
    assert_eq!(
        pk.verify("ack", b"bodY", &sig),
        Err(CryptoError::BadSignature)
    );
    assert!(pk.verify("ack", b"body", &sig[1..]).is_err());
    let sk2 = WardenSigningKey::from_bytes(&sk.to_bytes()).unwrap();
    assert_eq!(sk2.public_key(), pk);
    assert_eq!(WardenPublicKey::from_bytes(pk.as_bytes()).unwrap(), pk);
}

#[test]
fn user_sign_verify_and_reject() {
    let mut rng = ChaCha20Rng::seed_from_u64(12);
    let sk = UserSigningKey::generate(&mut rng);
    let pk = sk.public_key();
    assert_eq!(pk.as_bytes().len(), USER_PK_LEN);
    let sig = sk.sign("ballot", &[7u8; 32], &mut rng).unwrap();
    assert_eq!(sig.len(), USER_SIG_LEN);
    pk.verify("ballot", &[7u8; 32], &sig).unwrap();
    assert_eq!(
        pk.verify("organizer-request/close", &[7u8; 32], &sig),
        Err(CryptoError::BadSignature)
    );
    let other = UserSigningKey::generate(&mut rng).public_key();
    assert_eq!(
        other.verify("ballot", &[7u8; 32], &sig),
        Err(CryptoError::BadSignature)
    );
}

#[test]
fn signing_message_layout() {
    assert_eq!(
        signing_message("ack", &[1, 2]),
        b"vocdoni-wardens v1 ack\x00\x01\x02".to_vec()
    );
}

#[test]
fn hash_domain_separation() {
    assert_ne!(h("a", &[b"x"]), h("b", &[b"x"]));
    assert_eq!(h("a", &[b"xy"]), h("a", &[b"x", b"y"]));
    let direct = *blake3::Hasher::new_derive_key("vocdoni-wardens v1 a")
        .update(b"xy")
        .finalize()
        .as_bytes();
    assert_eq!(h("a", &[b"xy"]), direct);
}

/// `InvalidPublicKey` has no trigger: SLH-DSA and ML-DSA keys of the right length have no invalid
/// encoding, so a wrong length is the only malformed key and a junk key only fails verification.
#[test]
fn malformed_public_keys_are_refused_by_length() {
    let len = |what, expected, got| {
        Some(CryptoError::InvalidLength {
            what,
            expected,
            got,
        })
    };
    for n in [0, 31, 33] {
        assert_eq!(
            WardenPublicKey::from_bytes(&vec![0x5a; n]).err(),
            len("warden public key", 32, n)
        );
    }
    for n in [0, 63, 65] {
        assert_eq!(
            WardenSigningKey::from_bytes(&vec![0x5a; n]).err(),
            len("warden signing key", 64, n)
        );
    }
    for n in [0, USER_PK_LEN - 1, USER_PK_LEN + 1] {
        assert_eq!(
            UserPublicKey::from_bytes(&vec![0x5a; n]).err(),
            len("user public key", USER_PK_LEN, n)
        );
    }

    let mut rng = ChaCha20Rng::seed_from_u64(13);
    let wsig = WardenSigningKey::generate(&mut rng)
        .sign("ack", b"body", &mut rng)
        .unwrap();
    let usig = UserSigningKey::generate(&mut rng)
        .sign("ballot", b"body", &mut rng)
        .unwrap();
    for b in [0x00, 0xff] {
        let wpk = WardenPublicKey::from_bytes(&[b; WARDEN_PK_LEN]).unwrap();
        assert_eq!(
            wpk.verify("ack", b"body", &wsig),
            Err(CryptoError::BadSignature)
        );
        let upk = UserPublicKey::from_bytes(&[b; USER_PK_LEN]).unwrap();
        assert_eq!(
            upk.verify("ballot", b"body", &usig),
            Err(CryptoError::BadSignature)
        );
    }
}
