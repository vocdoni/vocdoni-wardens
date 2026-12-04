//! AC-U3 (crypto part): masked aggregation with real ML-KEM-768 (paper Prop. 2) and fresh
//! masks per ballot (Remark 1).
use rand::SeedableRng;
use rand::rngs::ChaCha20Rng;
use wardens_crypto::{Fp, KemDecapsKey, KemSeed, ballot_ctx, reconstruct, share, warden_stream};

#[test]
fn masked_sums_interpolate_to_vote_sum() {
    let (nu, theta, nf, voters) = (5u8, 3u8, 4usize, 30usize);
    let mut rng = ChaCha20Rng::seed_from_u64(42);
    let dks: Vec<KemDecapsKey> = (0..nu)
        .map(|_| KemDecapsKey::from_seed(&KemSeed::generate(&mut rng)))
        .collect();
    let eks: Vec<_> = dks.iter().map(|d| d.encaps_key()).collect();
    let eid = [1u8; 32];
    let mut expected = vec![0u64; nf];
    let mut warden_sums = vec![vec![Fp::ZERO; nf]; usize::from(nu)];
    for v in 0..voters {
        let vid = [v as u8; 32];
        let mut nonce = [0u8; 32];
        rand::Rng::fill_bytes(&mut rng, &mut nonce);
        let ctx = ballot_ctx(&eid, &vid, &nonce);
        let votes: Vec<u64> = (0..nf).map(|f| ((v + f) % 3) as u64).collect();
        for (e, b) in expected.iter_mut().zip(&votes) {
            *e += *b;
        }
        let shares: Vec<_> = votes
            .iter()
            .map(|&b| share(Fp::from_canonical(b).unwrap(), theta, nu, &mut rng).unwrap())
            .collect();
        for i in 0..usize::from(nu) {
            let idx = (i + 1) as u8;
            let (ct, k) = eks[i].encaps(&mut rng);
            let (_, mask) = warden_stream(&k, &ctx, idx, nf);
            let masked: Vec<Fp> = (0..nf).map(|f| shares[f][i] + mask[f]).collect();
            // warden side
            let k2 = dks[i].decaps(&ct);
            let (_, mask2) = warden_stream(&k2, &ctx, idx, nf);
            for f in 0..nf {
                warden_sums[i][f] += masked[f] - mask2[f];
            }
        }
    }
    for f in 0..nf {
        let pts: Vec<(u8, Fp)> = [1u8, 3, 5]
            .iter()
            .map(|&i| (i, warden_sums[usize::from(i) - 1][f]))
            .collect();
        assert_eq!(reconstruct(&pts).unwrap().value(), expected[f]);
    }
}

#[test]
fn masks_differ_across_ctx_index_and_key() {
    let mut rng = ChaCha20Rng::seed_from_u64(3);
    let dk = KemDecapsKey::from_seed(&KemSeed::generate(&mut rng));
    let ek = dk.encaps_key();
    let (eid, vid) = ([9u8; 32], [8u8; 32]);
    let (ctx1, ctx2) = (
        ballot_ctx(&eid, &vid, &[1u8; 32]),
        ballot_ctx(&eid, &vid, &[2u8; 32]),
    );
    let (ct1, k1) = ek.encaps(&mut rng);
    let (ct2, k2) = ek.encaps(&mut rng);
    assert_ne!(ct1, ct2, "fresh encapsulation per ballot");
    let s1 = warden_stream(&k1, &ctx1, 1, 16);
    // Another key, ctx or index changes the masks and h.
    for other in [
        warden_stream(&k2, &ctx1, 1, 16),
        warden_stream(&k1, &ctx2, 1, 16),
        warden_stream(&k1, &ctx1, 2, 16),
    ] {
        assert_ne!(*s1.1, *other.1);
        assert_ne!(s1.0, other.0);
    }
    // Determinism and prefix property of the XOF.
    let again = warden_stream(&k1, &ctx1, 1, 16);
    assert_eq!((s1.0, &*s1.1), (again.0, &*again.1));
    let s5 = warden_stream(&k1, &ctx1, 1, 4);
    assert_eq!(&s1.1[..4], &s5.1[..]);
}

#[test]
fn kem_round_trip_and_implicit_rejection() {
    let mut rng = ChaCha20Rng::seed_from_u64(5);
    let seed = KemSeed::generate(&mut rng);
    let dk = KemDecapsKey::from_seed(&seed);
    let ek = dk.encaps_key();
    let ek2 = wardens_crypto::EncapsKey::from_bytes(&ek.to_bytes()).unwrap();
    assert_eq!(ek, ek2);
    assert_eq!(
        KemDecapsKey::from_seed(&seed).encaps_key(),
        ek,
        "from_seed is deterministic"
    );
    let (ct, k) = ek.encaps(&mut rng);
    assert_eq!(dk.decaps(&ct).as_bytes(), k.as_bytes());
    let mut bad = *ct.as_bytes();
    bad[0] ^= 1;
    let bad = wardens_crypto::Ciphertext::from_slice(&bad).unwrap();
    assert_ne!(dk.decaps(&bad).as_bytes(), k.as_bytes());
}
