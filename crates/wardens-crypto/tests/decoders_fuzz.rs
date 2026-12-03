//! AC-U7 (crypto part): crypto decoders on arbitrary bytes never panic.
use proptest::prelude::*;
use wardens_crypto::*;

proptest! {
    #![proptest_config(ProptestConfig::with_cases(10_000))]

    #[test]
    fn fuzz_field_and_ct_decoders(bytes in proptest::collection::vec(any::<u8>(), 0..1200)) {
        let _ = Fp::from_le_slice(&bytes);
        let _ = Ciphertext::from_slice(&bytes);
        let _ = KemSeed::from_slice(&bytes);
        let _ = WardenPublicKey::from_bytes(&bytes);
        let _ = UserPublicKey::from_bytes(&bytes);
        let _ = WardenSigningKey::from_bytes(&bytes);
    }

    #[test]
    fn fuzz_encaps_key_decoder(bytes in proptest::collection::vec(any::<u8>(), EK_LEN..=EK_LEN)) {
        let _ = EncapsKey::from_bytes(&bytes);
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(10_000))]

    #[test]
    fn fuzz_signature_verifiers(sig in proptest::collection::vec(any::<u8>(), 0..64), flip in any::<usize>()) {
        // Wrong-length signatures are rejected before any parsing.
        let pk = WardenPublicKey::from_bytes(&[3u8; WARDEN_PK_LEN]).unwrap();
        prop_assert!(pk.verify("ack", b"m", &sig).is_err());
        let upk = UserPublicKey::from_bytes(&vec![5u8; USER_PK_LEN]).unwrap();
        prop_assert!(upk.verify("ballot", b"m", &sig).is_err());
        let _ = flip;
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(300))]

    #[test]
    fn fuzz_constant_fill_signatures(seed in any::<u8>()) {
        let wsig = vec![seed; WARDEN_SIG_LEN];
        let pk = WardenPublicKey::from_bytes(&[seed; WARDEN_PK_LEN]).unwrap();
        prop_assert!(pk.verify("ack", b"m", &wsig).is_err());
        let usig = vec![seed; USER_SIG_LEN];
        let upk = UserPublicKey::from_bytes(&vec![seed; USER_PK_LEN]).unwrap();
        prop_assert!(upk.verify("ballot", b"m", &usig).is_err());
    }
}

proptest! {
    // AC-U7: random full-length keys and signatures, so both verifiers parse and run to the end.
    #![proptest_config(ProptestConfig::with_cases(10_000))]

    #[test]
    fn fuzz_full_length_signatures(
        wpk in proptest::array::uniform32(any::<u8>()),
        wsig in proptest::collection::vec(any::<u8>(), WARDEN_SIG_LEN..=WARDEN_SIG_LEN),
        upk in proptest::collection::vec(any::<u8>(), USER_PK_LEN..=USER_PK_LEN),
        usig in proptest::collection::vec(any::<u8>(), USER_SIG_LEN..=USER_SIG_LEN),
    ) {
        if let Ok(pk) = WardenPublicKey::from_bytes(&wpk) {
            prop_assert!(pk.verify("ack", b"m", &wsig).is_err());
        }
        let upk = UserPublicKey::from_bytes(&upk).unwrap();
        prop_assert!(upk.verify("ballot", b"m", &usig).is_err());
    }
}

#[test]
fn encaps_key_rejects_out_of_range_coefficients() {
    // All 0xFF bytes decode to 12-bit coefficients 4095 >= q = 3329: the FIPS 203 check fails.
    assert_eq!(
        EncapsKey::from_bytes(&[0xFFu8; EK_LEN]),
        Err(CryptoError::InvalidEncapsKey)
    );
    assert!(EncapsKey::from_bytes(&[0u8; EK_LEN - 1]).is_err());
}
