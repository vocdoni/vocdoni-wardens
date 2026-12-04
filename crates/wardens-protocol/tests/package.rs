//! D4 package build/parse/open. AC-U3 (protocol part), AC-U5 (transport), AC-U4 (decoders).
mod common;
use common::*;
use wardens_crypto::{Fp, KemDecapsKey, P};
use wardens_protocol::ceremony::seed_commit;
use wardens_protocol::error::{OpenError, PackageError};
use wardens_protocol::package::*;
use wardens_protocol::params::voter_id;
use wardens_protocol::tally::{accumulate, compute_tally};

#[test]
fn package_len_matches_spec_example() {
    let layout = PackageLayout { nu: 5, nf: 16 };
    assert_eq!(layout.len(), 6_337);
    assert_eq!(layout.e_range(1), Some(97..97 + 128));
    assert_eq!(layout.ct_range(1), Some(97 + 5 * 128..97 + 5 * 128 + 1088));
    assert_eq!(layout.h_range(5), Some(6_337 - 32..6_337));
    assert_eq!(layout.e_range(0), None);
    assert_eq!(layout.ct_range(6), None);
}

#[test]
fn build_parse_open_all_wardens_ok() {
    let mut f = fixture(3, 2, 2, 2, 1, 10);
    let vid = voter_id(f.voters[0].public_key().as_bytes());
    let bytes = build_package(&f.verified, &vid, &[3, 7], &mut f.rng).unwrap();
    assert_eq!(bytes.len(), PackageLayout::new(&f.params).len());
    let pkg = parse_package(&f.params, &bytes).unwrap();
    assert_eq!(pkg.voter_id, vid);
    let mut pts0 = vec![];
    let mut pts1 = vec![];
    for i in 1..=3u8 {
        let dk = KemDecapsKey::from_seed(&f.seeds[usize::from(i) - 1]);
        let s = open_share(&f.params, i, &dk, &pkg).unwrap();
        pts0.push((i, s[0]));
        pts1.push((i, s[1]));
    }
    assert_eq!(wardens_crypto::reconstruct(&pts0[..2]).unwrap().value(), 3);
    assert_eq!(wardens_crypto::reconstruct(&pts1[1..]).unwrap().value(), 7);
}

#[test]
fn parse_rejects_malformed_packages() {
    let mut f = fixture(3, 2, 2, 2, 1, 11);
    let vid = voter_id(f.voters[0].public_key().as_bytes());
    let bytes = build_package(&f.verified, &vid, &[1, 0], &mut f.rng).unwrap();
    let n = bytes.len();
    assert!(matches!(
        parse_package(&f.params, &bytes[..n - 1]),
        Err(PackageError::Length { .. })
    ));
    let mut long = bytes.clone();
    long.push(0);
    assert!(matches!(
        parse_package(&f.params, &long),
        Err(PackageError::Length { .. })
    ));
    let mut v = bytes.clone();
    v[0] = 2;
    assert_eq!(parse_package(&f.params, &v), Err(PackageError::Version(2)));
    let mut e = bytes.clone();
    e[1] ^= 1;
    assert_eq!(
        parse_package(&f.params, &e),
        Err(PackageError::WrongElection)
    );
    let mut nc = bytes.clone();
    nc[97..105].copy_from_slice(&P.to_le_bytes());
    assert!(matches!(
        parse_package(&f.params, &nc),
        Err(PackageError::Decode(_))
    ));
}

#[test]
fn corrupted_ct_is_bad_transport_only_at_that_warden() {
    let mut f = fixture(3, 2, 2, 1, 1, 12);
    let vid = voter_id(f.voters[0].public_key().as_bytes());
    let mut bytes = build_package(&f.verified, &vid, &[1], &mut f.rng).unwrap();
    let r = PackageLayout::new(&f.params).ct_range(2).unwrap();
    bytes[r.start + 5] ^= 0x01;
    let pkg = parse_package(&f.params, &bytes).unwrap();
    for i in 1..=3u8 {
        let dk = KemDecapsKey::from_seed(&f.seeds[usize::from(i) - 1]);
        let res = open_share(&f.params, i, &dk, &pkg);
        if i == 2 {
            assert_eq!(res.unwrap_err(), OpenError::BadTransport);
        } else {
            assert!(res.is_ok());
        }
    }
}

#[test]
fn corrupted_h_is_bad_transport_only_at_that_warden() {
    let mut f = fixture(3, 2, 2, 1, 1, 13);
    let vid = voter_id(f.voters[0].public_key().as_bytes());
    let mut bytes = build_package(&f.verified, &vid, &[1], &mut f.rng).unwrap();
    let r = PackageLayout::new(&f.params).h_range(3).unwrap();
    bytes[r.start] ^= 0x80;
    let pkg = parse_package(&f.params, &bytes).unwrap();
    for i in 1..=3u8 {
        let dk = KemDecapsKey::from_seed(&f.seeds[usize::from(i) - 1]);
        assert_eq!(open_share(&f.params, i, &dk, &pkg).is_ok(), i != 3);
    }
    let dk = KemDecapsKey::from_seed(&f.seeds[0]);
    assert_eq!(
        open_share(&f.params, 4, &dk, &pkg).unwrap_err(),
        OpenError::Index
    );
}

#[test]
fn revote_uses_fresh_nonce_and_ciphertexts() {
    let mut f = fixture(3, 2, 2, 1, 1, 14);
    let vid = voter_id(f.voters[0].public_key().as_bytes());
    let a = parse_package(
        &f.params,
        &build_package(&f.verified, &vid, &[1], &mut f.rng).unwrap(),
    )
    .unwrap();
    let b = parse_package(
        &f.params,
        &build_package(&f.verified, &vid, &[1], &mut f.rng).unwrap(),
    )
    .unwrap();
    assert_ne!(a.nonce, b.nonce);
    assert_ne!(a.cts, b.cts);
    assert_ne!(a.e, b.e);
}

#[test]
fn seed_commit_recomputes_from_seed() {
    let f = fixture(3, 2, 2, 1, 1, 15);
    for (i, key) in f.key_set.keys.iter().enumerate() {
        assert_eq!(
            key.g,
            seed_commit(&f.params.election_id, key.index, &f.seeds[i])
        );
        assert_ne!(
            key.g,
            seed_commit(&f.params.election_id, key.index + 1, &f.seeds[i])
        );
    }
}

#[test]
fn masked_aggregation_through_packages_gives_vote_sum() {
    let mut f = fixture(5, 3, 4, 3, 20, 16);
    let mut expected = [0u64; 3];
    let mut sums = vec![vec![Fp::ZERO; 3]; 5];
    let dks: Vec<KemDecapsKey> = f.seeds.iter().map(KemDecapsKey::from_seed).collect();
    for (n, v) in f.voters.iter().enumerate() {
        let votes = [(n % 11) as u64, ((n * 7) % 11) as u64, 10];
        for (e, b) in expected.iter_mut().zip(votes) {
            *e += b;
        }
        let vid = voter_id(v.public_key().as_bytes());
        let pkg = parse_package(
            &f.params,
            &build_package(&f.verified, &vid, &votes, &mut f.rng).unwrap(),
        )
        .unwrap();
        for i in 0..5 {
            accumulate(
                &mut sums[i],
                &open_share(&f.params, (i + 1) as u8, &dks[i], &pkg).unwrap(),
            );
        }
    }
    let points: Vec<(u8, Vec<Fp>)> = sums
        .into_iter()
        .enumerate()
        .map(|(i, s)| ((i + 1) as u8, s))
        .collect();
    let out = compute_tally(3, 3, &points).unwrap();
    assert_eq!(out.tally, expected.to_vec());
}

#[test]
fn build_rejects_bad_votes() {
    let mut f = fixture(3, 2, 2, 2, 1, 17);
    let vid = [0u8; 32];
    assert_eq!(
        build_package(&f.verified, &vid, &[1], &mut f.rng),
        Err(PackageError::VoteCount)
    );
    assert_eq!(
        build_package(&f.verified, &vid, &[1, 11], &mut f.rng),
        Err(PackageError::VoteOutOfRange)
    );
}

#[test]
fn envelope_signature_binds_pkg_digest() {
    let mut f = fixture(3, 2, 2, 1, 1, 18);
    let vid = voter_id(f.voters[0].public_key().as_bytes());
    let bytes = build_package(&f.verified, &vid, &[1], &mut f.rng).unwrap();
    let env = BallotEnvelope::sign(bytes.clone(), &f.voters[0], &mut f.rng).unwrap();
    let pk = wardens_crypto::UserPublicKey::from_bytes(&env.voter_pk).unwrap();
    pk.verify("ballot", &pkg_digest(&bytes), &env.voter_sig)
        .unwrap();
    assert_eq!(voter_id(&env.voter_pk), vid);
}

#[test]
fn witness_build_is_byte_identical_and_reproduces_the_package() {
    let f = fixture(3, 2, 2, 2, 1, 40);
    let vid = voter_id(f.voters[0].public_key().as_bytes());
    let votes = [3u64, 7];
    let plain = build_package(&f.verified, &vid, &votes, &mut rng(41)).unwrap();
    let (bytes, w) = build_package_with_witness(&f.verified, &vid, &votes, &mut rng(41)).unwrap();
    assert_eq!(plain, bytes);
    let pkg = parse_package(&f.params, &bytes).unwrap();
    assert_eq!(w.nonce, pkg.nonce);
    assert_eq!(w.keys.len(), 3);
    assert_eq!(w.coeffs.len(), 2);
    for (c, v) in w.coeffs.iter().zip(votes) {
        assert_eq!(c.len(), 2);
        assert_eq!(c[0].value(), v);
    }
    for i in 0..3usize {
        let index = (i + 1) as u8;
        let s_i: Vec<Fp> = w
            .coeffs
            .iter()
            .map(|c| wardens_crypto::eval_poly(c, Fp::from(index)))
            .collect();
        let mask = wardens_crypto::mask_stream(
            &w.keys[i],
            &f.params.election_id,
            &vid,
            &w.nonce,
            index,
            2,
        );
        let e: Vec<Fp> = s_i.iter().zip(mask.iter()).map(|(s, m)| *s + *m).collect();
        assert_eq!(e, pkg.e[i * 2..i * 2 + 2]);
        let h = share_commit(
            &f.params.election_id,
            &vid,
            &w.nonce,
            index,
            &s_i,
            &w.keys[i],
        );
        assert_eq!(h, pkg.h[i]);
        let dk = KemDecapsKey::from_seed(&f.seeds[i]);
        let opened = open_share(&f.params, index, &dk, &pkg).unwrap();
        assert_eq!(*opened, s_i);
    }
    assert_eq!(format!("{w:?}"), "PackageWitness(<redacted>)");
}
