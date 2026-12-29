//! D4 package build/parse/check. AC-U3 (protocol part), AC-U5 (transport), AC-U4 (decoders),
//! AC7 (versions, known answer), AC9 (canonical commitments).
mod common;
use common::*;
use wardens_crypto::lattice::{Matrix, T0_LEN, expand_r};
use wardens_crypto::{Fp, KemDecapsKey, P, ballot_ctx, eval_poly, lattice_seed};
use wardens_protocol::ceremony::seed_commit;
use wardens_protocol::error::{DecodeError, OpenError, PackageError};
use wardens_protocol::package::*;
use wardens_protocol::params::voter_id;
use wardens_protocol::tally::compute_tally;

fn dks(f: &Fixture) -> Vec<KemDecapsKey> {
    f.seeds.iter().map(KemDecapsKey::from_seed).collect()
}

#[test]
fn package_len_matches_spec_example() {
    let layout = PackageLayout { nu: 5, nf: 2 };
    assert_eq!(layout.slot_len(), 1088 + 10_240 + 16);
    assert_eq!(layout.len(), 56_833);
    assert_eq!(layout.ct_range(1), Some(113..113 + 1088));
    assert_eq!(layout.t0_range(1), Some(113 + 1088..113 + 1088 + 10_240));
    assert_eq!(layout.t1_range(5), Some(56_833 - 16..56_833));
    assert_eq!(layout.ct_range(0), None);
    assert_eq!(layout.t1_range(6), None);
    assert_eq!(PackageLayout { nu: 16, nf: 16 }.len(), 183_409);
    // The public form: cd_i (32 bytes) in place of each ct_i, 1,056 bytes less per slot.
    assert_eq!(layout.public_slot_len(), 32 + 10_240 + 16);
    assert_eq!(layout.public_len(), 51_553);
    assert_eq!(layout.len() - layout.public_len(), 5 * 1056);
    assert_eq!(layout.cd_range(1), Some(113..113 + 32));
    assert_eq!(layout.public_t0_range(1), Some(145..145 + 10_240));
    assert_eq!(layout.public_t1_range(5), Some(51_553 - 16..51_553));
    assert_eq!(layout.cd_range(6), None);
    assert_eq!(PackageLayout { nu: 16, nf: 64 }.len(), 189_553);
    assert_eq!(PackageLayout { nu: 16, nf: 64 }.public_len(), 172_657);
}

/// AC9: the full and the public form of one package give one digest, one voter signature, the
/// same public values and `D_b`; each decoder refuses the other's form.
#[test]
fn both_forms_give_one_digest_and_refuse_each_other() {
    use wardens_protocol::admission::check_eligibility;
    use wardens_protocol::batch::{batch_digest, package_digests};
    use wardens_protocol::params::Census;
    let mut f = fixture(3, 2, 2, 2, 1, 64);
    let vid = voter_id(f.voters[0].public_key().as_bytes());
    let full = build_package(
        &f.verified,
        &f.matrix,
        &vid,
        1,
        f.verified.params.start,
        &[2, 5],
        &mut f.rng,
    )
    .unwrap();
    let parsed = parse_full_package(&f.params, &full).unwrap();
    let public = parsed.package.to_bytes();
    assert_eq!(public.len(), PackageLayout::new(&f.params).public_len());
    assert_eq!(public_form(&f.params, &full).unwrap(), public);
    assert_eq!(parse_package(&f.params, &public).unwrap(), parsed.package);
    for (i, ct) in parsed.cts.iter().enumerate() {
        assert_eq!(parsed.cds[i], kem_ct_digest(ct));
        let r = PackageLayout::new(&f.params).cd_range(i as u8 + 1).unwrap();
        assert_eq!(public[r], parsed.cds[i]);
    }
    let digest = pkg_digest(&public);
    assert_eq!(full_pkg_digest(&f.params, &full).unwrap(), digest);
    assert_eq!(parsed.digest(), digest);
    assert_eq!(
        pkg_digest_of(&f.params, PackageForm::Full, &full).unwrap(),
        pkg_digest_of(&f.params, PackageForm::Public, &public).unwrap()
    );
    assert_ne!(pkg_digest(&full), digest, "the full bytes are never hashed");
    assert_eq!(
        batch_digest(&f.params.election_id, &[digest]),
        batch_digest(
            &f.params.election_id,
            &package_digests(std::slice::from_ref(&public))
        )
    );
    // Each decoder refuses the other form.
    assert!(matches!(
        parse_package(&f.params, &full),
        Err(PackageError::Length { .. })
    ));
    assert!(matches!(
        parse_full_package(&f.params, &public),
        Err(PackageError::Length { .. })
    ));
    // One signature over the digest verifies in both envelopes.
    let census = Census::new(unit_census(&f.census));
    let submitted = BallotEnvelope::sign(&f.params, full, &f.voters[0], &mut f.rng).unwrap();
    let mut logged = submitted.clone();
    logged.package = public;
    let a = check_eligibility(&f.params, Some(&census), &submitted, PackageForm::Full).unwrap();
    let b = check_eligibility(&f.params, Some(&census), &logged, PackageForm::Public).unwrap();
    assert_eq!((a.digest, &a.package), (b.digest, &b.package));
    assert_eq!((a.cts.len(), b.cts.len()), (3, 0));
    // Read as the other form, each envelope is malformed.
    assert_eq!(
        check_eligibility(&f.params, Some(&census), &submitted, PackageForm::Public),
        Err(wardens_protocol::wire::AdmissionError::Malformed)
    );
    assert_eq!(
        check_eligibility(&f.params, Some(&census), &logged, PackageForm::Full),
        Err(wardens_protocol::wire::AdmissionError::Malformed)
    );
}

/// `check_share` refuses a ciphertext that does not hash to the slot's `cd_i` before it
/// decapsulates (SPEC.md "Custody"), and its own `ct_i` opens.
#[test]
fn check_share_refuses_a_ciphertext_other_than_the_bound_one() {
    let mut f = fixture(3, 2, 2, 1, 1, 65);
    let vid = voter_id(f.voters[0].public_key().as_bytes());
    let full = build_package(
        &f.verified,
        &f.matrix,
        &vid,
        1,
        f.verified.params.start,
        &[1],
        &mut f.rng,
    )
    .unwrap();
    let full = parse_full_package(&f.params, &full).unwrap();
    let dk = KemDecapsKey::from_seed(&f.seeds[1]);
    let (pkg, own) = (&full.package, &full.cts[1]);
    assert!(check_share(&f.params, &f.matrix, 2, &dk, pkg, own).is_ok());
    let mut flipped = own.as_bytes().to_vec();
    flipped[9] ^= 1;
    let flipped = wardens_crypto::Ciphertext::from_slice(&flipped).unwrap();
    for wrong in [&full.cts[0], &full.cts[2], &flipped] {
        assert_eq!(
            check_share(&f.params, &f.matrix, 2, &dk, pkg, wrong).err(),
            Some(OpenError::CtMismatch)
        );
    }
}

/// Kill test of [`check_share_refuses_a_ciphertext_other_than_the_bound_one`]: a package whose
/// `cd_2` is made to bind the flipped ciphertext gets past the binding, and only then fails as
/// `BadTransport`; the refusal above comes from the binding alone.
#[test]
fn without_the_binding_a_flipped_ciphertext_is_bad_transport() {
    let mut f = fixture(3, 2, 2, 1, 1, 65);
    let vid = voter_id(f.voters[0].public_key().as_bytes());
    let full = build_package(
        &f.verified,
        &f.matrix,
        &vid,
        1,
        f.verified.params.start,
        &[1],
        &mut f.rng,
    )
    .unwrap();
    let full = parse_full_package(&f.params, &full).unwrap();
    let dk = KemDecapsKey::from_seed(&f.seeds[1]);
    let mut flipped = full.cts[1].as_bytes().to_vec();
    flipped[9] ^= 1;
    let flipped = wardens_crypto::Ciphertext::from_slice(&flipped).unwrap();
    let mut rebound = full.package.clone();
    rebound.cds[1] = kem_ct_digest(&flipped);
    assert_eq!(
        check_share(&f.params, &f.matrix, 2, &dk, &rebound, &flipped).err(),
        Some(OpenError::BadTransport)
    );
}

#[test]
fn package_known_answer_passes() {
    assert_eq!(kat_check(), Ok(()));
}

#[test]
fn build_parse_check_round_trip() {
    for (nu, theta, nf) in [(1u8, 1u8, 1u8), (3, 2, 2), (5, 3, 3)] {
        let mut f = fixture(nu, theta, theta, nf, 1, 60 + u64::from(nu));
        let vid = voter_id(f.voters[0].public_key().as_bytes());
        let votes: Vec<u64> = (0..u64::from(nf)).map(|v| (v * 3 + 1) % 11).collect();
        let bytes = build_package(
            &f.verified,
            &f.matrix,
            &vid,
            1,
            f.verified.params.start,
            &votes,
            &mut f.rng,
        )
        .unwrap();
        assert_eq!(bytes.len(), PackageLayout::new(&f.params).len());
        assert_eq!(bytes[0], PACKAGE_VERSION);
        let pkg = parse_full_package(&f.params, &bytes).unwrap();
        assert_eq!(pkg.voter_id, vid);
        let opened: Vec<_> = dks(&f)
            .iter()
            .enumerate()
            .map(|(i, dk)| check_full_share(&f.params, &f.matrix, (i + 1) as u8, dk, &pkg).unwrap())
            .collect();
        for (field, &vote) in votes.iter().enumerate() {
            let pts: Vec<(u8, Fp)> = (1..=theta)
                .map(|i| (i, opened[usize::from(i) - 1].s[field]))
                .collect();
            assert_eq!(wardens_crypto::reconstruct(&pts).unwrap().value(), vote);
        }
        let dk = KemDecapsKey::from_seed(&f.seeds[0]);
        assert_eq!(
            check_full_share(&f.params, &f.matrix, nu + 1, &dk, &pkg).err(),
            Some(OpenError::Index)
        );
        assert_eq!(
            check_full_share(&f.params, &f.matrix, 0, &dk, &pkg).err(),
            Some(OpenError::Index)
        );
    }
}

#[test]
fn corrupted_ct_fails_the_check() {
    let mut f = fixture(3, 2, 2, 1, 1, 12);
    let vid = voter_id(f.voters[0].public_key().as_bytes());
    let mut bytes = build_package(
        &f.verified,
        &f.matrix,
        &vid,
        1,
        f.verified.params.start,
        &[1],
        &mut f.rng,
    )
    .unwrap();
    let r = PackageLayout::new(&f.params).ct_range(2).unwrap();
    bytes[r.start + 5] ^= 0x01;
    let pkg = parse_full_package(&f.params, &bytes).unwrap();
    for (i, dk) in dks(&f).iter().enumerate() {
        let index = (i + 1) as u8;
        let res = check_full_share(&f.params, &f.matrix, index, dk, &pkg);
        assert_eq!(res.err(), (index == 2).then_some(OpenError::BadTransport));
    }
}

#[test]
fn corrupted_t0_fails_the_check() {
    let mut f = fixture(3, 2, 2, 1, 1, 13);
    let vid = voter_id(f.voters[0].public_key().as_bytes());
    let bytes = build_package(
        &f.verified,
        &f.matrix,
        &vid,
        1,
        f.verified.params.start,
        &[1],
        &mut f.rng,
    )
    .unwrap();
    let r = PackageLayout::new(&f.params).t0_range(3).unwrap();
    for word in [0, T0_LEN - 1] {
        let mut b = bytes.clone();
        let at = r.start + 8 * word;
        let x = u64::from_le_bytes(b[at..at + 8].try_into().unwrap());
        b[at..at + 8].copy_from_slice(&((x + 1) % P).to_le_bytes());
        let pkg = parse_full_package(&f.params, &b).unwrap();
        for (i, dk) in dks(&f).iter().enumerate() {
            let index = (i + 1) as u8;
            let res = check_full_share(&f.params, &f.matrix, index, dk, &pkg);
            assert_eq!(res.err(), (index == 3).then_some(OpenError::BadTransport));
        }
    }
}

#[test]
fn check_is_bound_to_the_warden_index_and_the_nonce() {
    let mut f = fixture(3, 2, 2, 2, 1, 61);
    let vid = voter_id(f.voters[0].public_key().as_bytes());
    let mut bytes = build_package(
        &f.verified,
        &f.matrix,
        &vid,
        1,
        f.verified.params.start,
        &[4, 9],
        &mut f.rng,
    )
    .unwrap();
    let dk1 = KemDecapsKey::from_seed(&f.seeds[0]);
    // Warden 1's slot copied into slot 2: K_1 decapsulates, but index 2 changes the seed.
    let layout = PackageLayout::new(&f.params);
    let (s1, s2) = (layout.ct_range(1).unwrap(), layout.ct_range(2).unwrap());
    bytes.copy_within(s1.start..s1.start + layout.slot_len(), s2.start);
    let pkg = parse_full_package(&f.params, &bytes).unwrap();
    assert!(check_full_share(&f.params, &f.matrix, 1, &dk1, &pkg).is_ok());
    assert_eq!(
        check_full_share(&f.params, &f.matrix, 2, &dk1, &pkg).err(),
        Some(OpenError::BadTransport)
    );
    let mut other_nonce = bytes.clone();
    other_nonce[65] ^= 1;
    let pkg = parse_full_package(&f.params, &other_nonce).unwrap();
    for (i, dk) in dks(&f).iter().enumerate() {
        assert_eq!(
            check_full_share(&f.params, &f.matrix, (i + 1) as u8, dk, &pkg).err(),
            Some(OpenError::BadTransport)
        );
    }
}

#[test]
fn package_with_another_elections_matrix_fails_the_check() {
    let mut f = fixture(3, 2, 2, 1, 1, 62);
    let vid = voter_id(f.voters[0].public_key().as_bytes());
    let other = Matrix::for_election(&[0x77; 32]).unwrap();
    let bytes = build_package(
        &f.verified,
        &other,
        &vid,
        1,
        f.verified.params.start,
        &[1],
        &mut f.rng,
    )
    .unwrap();
    let pkg = parse_full_package(&f.params, &bytes).unwrap();
    for (i, dk) in dks(&f).iter().enumerate() {
        let index = (i + 1) as u8;
        assert_eq!(
            check_full_share(&f.params, &f.matrix, index, dk, &pkg).err(),
            Some(OpenError::BadTransport)
        );
        assert!(check_full_share(&f.params, &other, index, dk, &pkg).is_ok());
    }
}

#[test]
fn parse_rejects_malformed_packages() {
    let mut f = fixture(3, 2, 2, 2, 1, 11);
    let vid = voter_id(f.voters[0].public_key().as_bytes());
    let bytes = build_package(
        &f.verified,
        &f.matrix,
        &vid,
        1,
        f.verified.params.start,
        &[1, 0],
        &mut f.rng,
    )
    .unwrap();
    let n = bytes.len();
    assert!(matches!(
        parse_full_package(&f.params, &bytes[..n - 1]),
        Err(PackageError::Length { .. })
    ));
    let mut long = bytes.clone();
    long.push(0);
    assert!(matches!(
        parse_full_package(&f.params, &long),
        Err(PackageError::Length { .. })
    ));
    let mut e = bytes.clone();
    e[1] ^= 1;
    assert_eq!(
        parse_full_package(&f.params, &e),
        Err(PackageError::WrongElection)
    );
}

#[test]
fn old_package_versions_are_refused() {
    let mut f = fixture(3, 2, 2, 2, 1, 21);
    let vid = voter_id(f.voters[0].public_key().as_bytes());
    let bytes = build_package(
        &f.verified,
        &f.matrix,
        &vid,
        1,
        f.verified.params.start,
        &[1, 0],
        &mut f.rng,
    )
    .unwrap();
    assert_eq!(bytes[0], 8);
    let public = parse_full_package(&f.params, &bytes)
        .unwrap()
        .package
        .to_bytes();
    for version in [1u8, 2, 3, 4, 5, 6, 7, 9, 0xA4] {
        let mut v = public.clone();
        v[0] = version;
        assert_eq!(
            parse_package(&f.params, &v),
            Err(PackageError::Version(version))
        );
        let mut v = bytes.clone();
        v[0] = version;
        assert_eq!(
            parse_full_package(&f.params, &v),
            Err(PackageError::Version(version))
        );
    }
}

/// The header binds the weight (bytes 97..105, u64 LE), so the package digest does; a weight
/// outside `1..=MAX_CENSUS_WEIGHT` is refused at build and at parse, and `to_bytes` inverts the
/// parse.
#[test]
fn the_package_binds_its_weight() {
    use wardens_protocol::params::MAX_CENSUS_WEIGHT;
    let mut f = fixture(3, 2, 2, 2, 1, 23);
    let vid = voter_id(f.voters[0].public_key().as_bytes());
    let bytes = build_package(
        &f.verified,
        &f.matrix,
        &vid,
        7,
        f.verified.params.start,
        &[1, 0],
        &mut f.rng,
    )
    .unwrap();
    assert_eq!(bytes[97..105], 7u64.to_le_bytes());
    let pkg = parse_full_package(&f.params, &bytes).unwrap();
    assert_eq!(pkg.weight, 7);
    assert_eq!(pkg.to_bytes(), bytes);
    let mut other = bytes.clone();
    other[97..105].copy_from_slice(&8u64.to_le_bytes());
    assert_eq!(parse_full_package(&f.params, &other).unwrap().weight, 8);
    assert_ne!(
        full_pkg_digest(&f.params, &other).unwrap(),
        full_pkg_digest(&f.params, &bytes).unwrap()
    );
    for w in [0, MAX_CENSUS_WEIGHT + 1, u64::MAX] {
        let mut bad = bytes.clone();
        bad[97..105].copy_from_slice(&w.to_le_bytes());
        assert!(
            matches!(
                parse_full_package(&f.params, &bad),
                Err(PackageError::Decode(DecodeError::InvalidValue("weight")))
            ),
            "{w}"
        );
        assert!(matches!(
            build_package(
                &f.verified,
                &f.matrix,
                &vid,
                w,
                f.verified.params.start,
                &[1, 0],
                &mut f.rng
            ),
            Err(PackageError::Weight)
        ));
    }
}

/// The header binds the voter's `cast_at` (bytes 105..113, u64 LE), so the package digest the
/// voter signs does.
#[test]
fn the_package_binds_its_cast_at() {
    let mut f = fixture(3, 2, 2, 2, 1, 24);
    let vid = voter_id(f.voters[0].public_key().as_bytes());
    let at = f.verified.params.start + 77;
    let bytes = build_package(&f.verified, &f.matrix, &vid, 1, at, &[1, 0], &mut f.rng).unwrap();
    assert_eq!(bytes[CAST_AT_RANGE], at.to_le_bytes());
    assert_eq!(header_cast_at(&bytes), Some(at));
    assert_eq!(header_cast_at(&bytes[..HEADER_LEN - 1]), None);
    let pkg = parse_full_package(&f.params, &bytes).unwrap();
    assert_eq!(pkg.cast_at, at);
    assert_eq!(pkg.to_bytes(), bytes);
    let mut other = bytes.clone();
    other[CAST_AT_RANGE].copy_from_slice(&(at + 1).to_le_bytes());
    assert_eq!(
        parse_full_package(&f.params, &other).unwrap().cast_at,
        at + 1
    );
    assert_ne!(
        full_pkg_digest(&f.params, &other).unwrap(),
        full_pkg_digest(&f.params, &bytes).unwrap()
    );
}

#[test]
fn non_canonical_t0_or_t1_is_refused_at_parse() {
    let mut f = fixture(3, 2, 2, 2, 1, 22);
    let vid = voter_id(f.voters[0].public_key().as_bytes());
    let bytes = build_package(
        &f.verified,
        &f.matrix,
        &vid,
        1,
        f.verified.params.start,
        &[1, 0],
        &mut f.rng,
    )
    .unwrap();
    let layout = PackageLayout::new(&f.params);
    for at in [
        layout.t0_range(1).unwrap().start,
        layout.t0_range(3).unwrap().end - 8,
        layout.t1_range(2).unwrap().start,
        layout.t1_range(3).unwrap().end - 8,
    ] {
        for word in [P, u64::MAX] {
            let mut nc = bytes.clone();
            nc[at..at + 8].copy_from_slice(&word.to_le_bytes());
            assert!(matches!(
                parse_full_package(&f.params, &nc),
                Err(PackageError::Decode(_))
            ));
        }
    }
}

#[test]
fn altered_t1_opens_to_a_share_shifted_by_the_delta() {
    // t1 is bound only through r: the check does not detect a changed t1
    // (SPEC.md "What the hub can and cannot do").
    let mut f = fixture(3, 2, 2, 2, 1, 19);
    let vid = voter_id(f.voters[0].public_key().as_bytes());
    let bytes = build_package(
        &f.verified,
        &f.matrix,
        &vid,
        1,
        f.verified.params.start,
        &[5, 8],
        &mut f.rng,
    )
    .unwrap();
    let honest = parse_full_package(&f.params, &bytes).unwrap();
    let delta = Fp::from_canonical(12_345).unwrap();
    let r = PackageLayout::new(&f.params).t1_range(2).unwrap();
    // Warden 2, field 1.
    let t1 = honest.commitments[1].t1[1] + delta;
    let mut altered = bytes.clone();
    altered[r.start + 8..r.start + 16].copy_from_slice(&t1.to_le_bytes());
    let pkg = parse_full_package(&f.params, &altered).unwrap();
    for (i, dk) in dks(&f).iter().enumerate() {
        let index = (i + 1) as u8;
        let want = check_full_share(&f.params, &f.matrix, index, dk, &honest).unwrap();
        let got = check_full_share(&f.params, &f.matrix, index, dk, &pkg).unwrap();
        if index == 2 {
            assert_eq!(got.s[0], want.s[0]);
            assert_eq!(got.s[1], want.s[1] + delta);
        } else {
            assert_eq!(*got.s, *want.s);
        }
    }
}

#[test]
fn revote_uses_fresh_nonce_and_ciphertexts() {
    let mut f = fixture(3, 2, 2, 1, 1, 14);
    let vid = voter_id(f.voters[0].public_key().as_bytes());
    let mut build = || {
        let b = build_package(
            &f.verified,
            &f.matrix,
            &vid,
            1,
            f.verified.params.start,
            &[1],
            &mut f.rng,
        )
        .unwrap();
        parse_full_package(&f.params, &b).unwrap()
    };
    let (a, b) = (build(), build());
    assert_ne!(a.nonce, b.nonce);
    assert_ne!(a.cts, b.cts);
    assert_ne!(a.commitments, b.commitments);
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
fn opened_shares_through_packages_give_the_vote_sum() {
    let mut f = fixture(5, 3, 4, 3, 8, 16);
    let mut expected = [0u64; 3];
    let mut sums = vec![vec![Fp::ZERO; 3]; 5];
    let dks = dks(&f);
    for n in 0..f.voters.len() {
        let votes = [(n % 11) as u64, ((n * 7) % 11) as u64, 10];
        for (e, b) in expected.iter_mut().zip(votes) {
            *e += b;
        }
        let vid = voter_id(f.voters[n].public_key().as_bytes());
        let b = build_package(
            &f.verified,
            &f.matrix,
            &vid,
            1,
            f.verified.params.start,
            &votes,
            &mut f.rng,
        )
        .unwrap();
        let pkg = parse_full_package(&f.params, &b).unwrap();
        for (i, sum) in sums.iter_mut().enumerate() {
            let o = check_full_share(&f.params, &f.matrix, (i + 1) as u8, &dks[i], &pkg).unwrap();
            for (s, x) in sum.iter_mut().zip(o.s.iter()) {
                *s += *x;
            }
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
fn build_rejects_bad_votes_and_shares() {
    let mut f = fixture(3, 2, 2, 2, 1, 17);
    let vid = [0u8; 32];
    assert_eq!(
        build_package(
            &f.verified,
            &f.matrix,
            &vid,
            1,
            f.verified.params.start,
            &[1],
            &mut f.rng
        ),
        Err(PackageError::VoteCount)
    );
    assert_eq!(
        build_package(
            &f.verified,
            &f.matrix,
            &vid,
            1,
            f.verified.params.start,
            &[1, 11],
            &mut f.rng
        ),
        Err(PackageError::VoteOutOfRange)
    );
    let share = |n: usize| zeroize::Zeroizing::new(vec![Fp::ONE; n]);
    let build = |shares: &[zeroize::Zeroizing<Vec<Fp>>], f: &mut Fixture| {
        build_package_from_shares(
            &f.verified,
            &f.matrix,
            &vid,
            1,
            f.verified.params.start,
            shares,
            &mut f.rng,
        )
        .map(|_| ())
    };
    assert_eq!(
        build(&[share(2), share(2)], &mut f),
        Err(PackageError::KeyCount)
    );
    assert_eq!(
        build(&[share(2), share(1), share(2)], &mut f),
        Err(PackageError::VoteCount)
    );
    assert_eq!(build(&[share(2), share(2), share(2)], &mut f), Ok(()));
}

#[test]
fn envelope_signature_binds_pkg_digest() {
    let mut f = fixture(3, 2, 2, 1, 1, 18);
    let vid = voter_id(f.voters[0].public_key().as_bytes());
    let bytes = build_package(
        &f.verified,
        &f.matrix,
        &vid,
        1,
        f.verified.params.start,
        &[1],
        &mut f.rng,
    )
    .unwrap();
    let env = BallotEnvelope::sign(&f.params, bytes.clone(), &f.voters[0], &mut f.rng).unwrap();
    let pk = wardens_crypto::UserPublicKey::from_bytes(&env.voter_pk).unwrap();
    pk.verify(
        "ballot",
        &full_pkg_digest(&f.params, &bytes).unwrap(),
        &env.voter_sig,
    )
    .unwrap();
    assert_eq!(voter_id(&env.voter_pk), vid);
}

#[test]
fn witness_build_is_byte_identical() {
    let f = fixture(3, 2, 2, 2, 1, 40);
    let vid = voter_id(f.voters[0].public_key().as_bytes());
    let votes = [3u64, 7];
    let plain = build_package(
        &f.verified,
        &f.matrix,
        &vid,
        1,
        f.verified.params.start,
        &votes,
        &mut rng(41),
    )
    .unwrap();
    let (bytes, w) = build_package_with_witness(
        &f.verified,
        &f.matrix,
        &vid,
        1,
        f.verified.params.start,
        &votes,
        &mut rng(41),
    )
    .unwrap();
    assert_eq!(plain, bytes);
    let pkg = parse_full_package(&f.params, &bytes).unwrap();
    assert_eq!(w.nonce, pkg.nonce);
    assert_eq!((w.seeds.len(), w.r.len(), w.coeffs.len()), (3, 3, 2));
    for (c, v) in w.coeffs.iter().zip(votes) {
        assert_eq!(c.len(), 2);
        assert_eq!(c[0].value(), v);
    }
    let ctx = ballot_ctx(&f.params.election_id, &vid, &w.nonce);
    for i in 0..3usize {
        let index = (i + 1) as u8;
        let s_i: Vec<Fp> = w
            .coeffs
            .iter()
            .map(|c| eval_poly(c, Fp::from(index)))
            .collect();
        let dk = KemDecapsKey::from_seed(&f.seeds[i]);
        assert_eq!(
            *w.seeds[i],
            *lattice_seed(&dk.decaps(&pkg.cts[i]), &ctx, index)
        );
        assert_eq!(*w.r[i], *expand_r(&w.seeds[i]));
        let c = wardens_crypto::lattice::commit(&f.matrix, &s_i, &w.r[i]).unwrap();
        assert_eq!(c, pkg.commitments[i]);
        let opened = check_full_share(&f.params, &f.matrix, index, &dk, &pkg).unwrap();
        assert_eq!(*opened.s, s_i);
        assert_eq!(*opened.r, *w.r[i]);
    }
    assert_eq!(format!("{w:?}"), "PackageWitness(<redacted>)");
}

#[test]
fn sixteen_fields_sixteen_wardens() {
    let mut f = fixture(16, 9, 9, 16, 1, 63);
    let vid = voter_id(f.voters[0].public_key().as_bytes());
    let votes: Vec<u64> = (0..16).map(|v| v % 11).collect();
    let bytes = build_package(
        &f.verified,
        &f.matrix,
        &vid,
        1,
        f.verified.params.start,
        &votes,
        &mut f.rng,
    )
    .unwrap();
    assert_eq!(bytes.len(), 183_409);
    let pkg = parse_full_package(&f.params, &bytes).unwrap();
    let opened: Vec<_> = dks(&f)
        .iter()
        .enumerate()
        .take(9)
        .map(|(i, dk)| check_full_share(&f.params, &f.matrix, (i + 1) as u8, dk, &pkg).unwrap())
        .collect();
    for (field, &vote) in votes.iter().enumerate() {
        let pts: Vec<(u8, Fp)> = (1..=9u8)
            .map(|i| (i, opened[usize::from(i) - 1].s[field]))
            .collect();
        assert_eq!(wardens_crypto::reconstruct(&pts).unwrap().value(), vote);
    }
}

/// Accepts a proof iff it is the package's first `t1` byte of warden 1 repeated, so altering
/// that `t1` breaks it.
struct FirstT1Byte;

impl wardens_protocol::validator::BallotValidator for FirstT1Byte {
    fn serves(
        &self,
        _: &wardens_protocol::params::ElectionParams,
    ) -> Result<(), wardens_protocol::validator::ValidityError> {
        Ok(())
    }

    fn max_weight(&self, _: &wardens_protocol::params::ElectionParams) -> Option<u64> {
        None
    }

    fn check_census(
        &self,
        _: &wardens_protocol::params::ElectionParams,
        _: &[wardens_protocol::params::CensusEntry],
    ) -> Result<(), wardens_protocol::validator::ValidityError> {
        Ok(())
    }

    fn check(
        &self,
        _params: &wardens_protocol::params::ElectionParams,
        package: &wardens_protocol::package::Package,
        _weight: u64,
        proof: Option<&[u8]>,
    ) -> Result<(), wardens_protocol::validator::ValidityError> {
        let want = [package.commitments[0].t1[0].to_le_bytes()[0]; 4];
        (proof == Some(&want[..])).then_some(()).ok_or(
            wardens_protocol::validator::ValidityError::Invalid("x".into()),
        )
    }
}

#[test]
fn verified_batch_check_fails_closed() {
    use wardens_protocol::admission::{BatchCheckError, check_batch};
    use wardens_protocol::params::Census;
    let mut f = fixture(3, 2, 2, 1, 2, 77);
    let params = f.params.clone();
    let census = Census::new(unit_census(&f.census));
    let vid = voter_id(f.voters[0].public_key().as_bytes());
    let t1 = PackageLayout::new(&params).t1_range(1).unwrap().start;
    let envs: Vec<BallotEnvelope> = (0..2)
        .map(|_| {
            let p = build_package(
                &f.verified,
                &f.matrix,
                &vid,
                1,
                f.verified.params.start,
                &[1],
                &mut f.rng,
            )
            .unwrap();
            let proof = vec![p[t1]; 4];
            let mut e = BallotEnvelope::sign(&f.params, p, &f.voters[0], &mut f.rng).unwrap();
            e.validity_proof = Some(proof);
            e
        })
        .collect();
    let v: &dyn wardens_protocol::validator::BallotValidator = &FirstT1Byte;
    let check =
        |e: &[BallotEnvelope], v| check_batch(&params, Some(&census), v, e, PackageForm::Full);
    check(&envs, Some(v)).unwrap();
    // A missing proof, a wrong proof, an altered t1, a repeated package. No validator skips
    // the proofs only (an auditor's choice): a missing one passes, a repeat still fails.
    let mut missing = envs.clone();
    missing[1].validity_proof = None;
    check(&missing, None).unwrap();
    let mut missing = envs.clone();
    missing[1].validity_proof = None;
    assert!(check(&missing, Some(v)).is_err());
    let mut wrong = envs.clone();
    wrong[1].validity_proof.as_mut().unwrap()[0] ^= 1;
    assert!(check(&wrong, Some(v)).is_err());
    // An altered t1, re-signed by its voter, keeps the original proof: the proof fails.
    let mut altered = envs.clone();
    altered[0].package[t1] ^= 1;
    let resigned = BallotEnvelope::sign(
        &f.params,
        altered[0].package.clone(),
        &f.voters[0],
        &mut f.rng,
    )
    .unwrap()
    .voter_sig;
    let unsigned = altered.clone();
    altered[0].voter_sig = resigned;
    assert!(matches!(
        check(&altered, Some(v)),
        Err(BatchCheckError::Proof { position: 0, .. })
    ));
    // Altered and not re-signed: the signature fails first.
    assert_eq!(
        check(&unsigned, Some(v)),
        Err(BatchCheckError::Refused {
            position: 0,
            error: wardens_protocol::wire::AdmissionError::BadVoterSignature
        })
    );
    let twice = vec![envs[0].clone(), envs[0].clone()];
    assert!(check(&twice, Some(v)).is_err());
    assert!(check(&twice, None).is_err());
}
