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
    assert_eq!(pkg.handle, vid);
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
fn build_open_round_trip_across_sizes() {
    for (nu, theta) in [(1u8, 1u8), (5, 3), (16, 9)] {
        let mut f = fixture(nu, theta, theta, 16, 1, 60 + u64::from(nu));
        let vid = voter_id(f.voters[0].public_key().as_bytes());
        let dks: Vec<KemDecapsKey> = f.seeds.iter().map(KemDecapsKey::from_seed).collect();
        for nf in [1u8, 8, 16] {
            // Package build and open read only nu, theta, nf and the encapsulation keys, so
            // one ceremony serves every nf.
            let mut keys = f.verified.clone();
            keys.params.num_fields = nf;
            let votes: Vec<u64> = (0..u64::from(nf)).map(|v| v % 11).collect();
            let bytes = build_package(&keys, &vid, &votes, &mut f.rng).unwrap();
            let pkg = parse_package(&keys.params, &bytes).unwrap();
            let opened: Vec<_> = (1..=nu)
                .map(|i| open_share(&keys.params, i, &dks[usize::from(i) - 1], &pkg).unwrap())
                .collect();
            for (field, &vote) in votes.iter().enumerate() {
                let pts: Vec<(u8, Fp)> = (1..=theta)
                    .map(|i| (i, opened[usize::from(i) - 1][field]))
                    .collect();
                assert_eq!(
                    wardens_crypto::reconstruct(&pts).unwrap().value(),
                    vote,
                    "nu {nu} nf {nf} field {field}"
                );
            }
        }
    }
}

#[test]
fn open_is_bound_to_the_warden_index_and_the_nonce() {
    let mut f = fixture(3, 2, 2, 2, 1, 61);
    let vid = voter_id(f.voters[0].public_key().as_bytes());
    let mut bytes = build_package(&f.verified, &vid, &[4, 9], &mut f.rng).unwrap();
    let dk1 = KemDecapsKey::from_seed(&f.seeds[0]);
    // Warden 1's slot copied into slot 2: K_1 decapsulates, but index 2 changes mask and h.
    let layout = PackageLayout::new(&f.params);
    for range in [
        PackageLayout::e_range,
        PackageLayout::ct_range,
        PackageLayout::h_range,
    ] {
        let (r1, r2) = (range(&layout, 1).unwrap(), range(&layout, 2).unwrap());
        bytes.copy_within(r1, r2.start);
    }
    let pkg = parse_package(&f.params, &bytes).unwrap();
    assert!(open_share(&f.params, 1, &dk1, &pkg).is_ok());
    assert_eq!(
        open_share(&f.params, 2, &dk1, &pkg).unwrap_err(),
        OpenError::BadTransport
    );
    let mut other_nonce = bytes.clone();
    other_nonce[65] ^= 1;
    let pkg = parse_package(&f.params, &other_nonce).unwrap();
    for i in 1..=3u8 {
        let dk = KemDecapsKey::from_seed(&f.seeds[usize::from(i) - 1]);
        assert_eq!(
            open_share(&f.params, i, &dk, &pkg).unwrap_err(),
            OpenError::BadTransport
        );
    }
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
    assert_eq!(bytes[0], 4);
    // Version 3 binds ctx to the voter id instead of the handle: it is refused, never opened
    // as v4; so are the older and unknown versions, and a hold marker's first byte.
    for version in [1u8, 2, 3, 5, HOLD_MARKER_VERSION] {
        let mut v = bytes.clone();
        v[0] = version;
        assert_eq!(
            parse_package(&f.params, &v),
            Err(PackageError::Version(version))
        );
    }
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
fn altered_e_opens_to_a_share_shifted_by_the_delta() {
    // h_i binds K_i only: the open does not detect a changed e_i (README, hub table).
    let mut f = fixture(3, 2, 2, 2, 1, 19);
    let vid = voter_id(f.voters[0].public_key().as_bytes());
    let bytes = build_package(&f.verified, &vid, &[5, 8], &mut f.rng).unwrap();
    let honest = parse_package(&f.params, &bytes).unwrap();
    let dks: Vec<KemDecapsKey> = f.seeds.iter().map(KemDecapsKey::from_seed).collect();
    let delta = Fp::from_canonical(12_345).unwrap();
    let r = PackageLayout::new(&f.params).e_range(2).unwrap();
    // Warden 2, field 1: e is warden-major, so e[nf + 1].
    let e_2_1 = honest.e[3] + delta;
    let mut altered = bytes.clone();
    altered[r.start + 8..r.start + 16].copy_from_slice(&e_2_1.to_le_bytes());
    let pkg = parse_package(&f.params, &altered).unwrap();
    assert_eq!(pkg.e[3], e_2_1);
    for i in 1..=3u8 {
        let dk = &dks[usize::from(i) - 1];
        let want = open_share(&f.params, i, dk, &honest).unwrap();
        let got = open_share(&f.params, i, dk, &pkg).unwrap();
        if i == 2 {
            assert_eq!(got[0], want[0]);
            assert_eq!(got[1], want[1] + delta);
        } else {
            assert_eq!(*got, *want);
        }
    }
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
        let ctx = wardens_crypto::ballot_ctx(&f.params.election_id, &vid, &w.nonce);
        let (h, mask) = wardens_crypto::warden_stream(&w.keys[i], &ctx, index, 2);
        let e: Vec<Fp> = s_i.iter().zip(mask.iter()).map(|(s, m)| *s + *m).collect();
        assert_eq!(e, pkg.e[i * 2..i * 2 + 2]);
        assert_eq!(h, pkg.h[i]);
        let dk = KemDecapsKey::from_seed(&f.seeds[i]);
        let opened = open_share(&f.params, index, &dk, &pkg).unwrap();
        assert_eq!(*opened, s_i);
    }
    assert_eq!(format!("{w:?}"), "PackageWitness(<redacted>)");
}

/// Accepts a proof iff it is the package's first `e` byte repeated, so altering `e` breaks it.
struct FirstEByte;

impl wardens_protocol::validator::BallotValidator for FirstEByte {
    fn check(
        &self,
        _params: &wardens_protocol::params::ElectionParams,
        package: &wardens_protocol::package::Package,
        proof: Option<&[u8]>,
    ) -> Result<(), wardens_protocol::validator::ValidityError> {
        let want = [package.e[0].to_le_bytes()[0]; 4];
        (proof == Some(&want[..])).then_some(()).ok_or(
            wardens_protocol::validator::ValidityError::Invalid("x".into()),
        )
    }
}

#[test]
fn verified_batch_check_fails_closed() {
    use wardens_protocol::validator::check_verified_batch;
    let mut f = fixture(3, 2, 2, 1, 2, 77);
    let vid = voter_id(f.voters[0].public_key().as_bytes());
    let pkgs: Vec<Vec<u8>> = (0..2)
        .map(|_| build_package(&f.verified, &vid, &[1], &mut f.rng).unwrap())
        .collect();
    let proof = |p: &[u8]| vec![p[HEADER_LEN]; 4];
    let proofs: Vec<Vec<u8>> = pkgs.iter().map(|p| proof(p)).collect();
    let v: &dyn wardens_protocol::validator::BallotValidator = &FirstEByte;
    let check = |pk: &[Vec<u8>], pr: &[Vec<u8>], v| check_verified_batch(&f.params, v, pk, pr);
    check(&pkgs, &proofs, Some(v)).unwrap();
    // No validator, a missing proof, a wrong proof, an altered e, a repeated package.
    assert!(check(&pkgs, &proofs, None).is_err());
    assert!(check(&pkgs, &proofs[..1], Some(v)).is_err());
    let mut wrong = proofs.clone();
    wrong[1][0] ^= 1;
    assert!(check(&pkgs, &wrong, Some(v)).is_err());
    let mut altered = pkgs.clone();
    altered[0][HEADER_LEN] ^= 1;
    assert!(check(&altered, &proofs, Some(v)).is_err());
    let twice = vec![pkgs[0].clone(), pkgs[0].clone()];
    let twice_proofs = vec![proofs[0].clone(), proofs[0].clone()];
    assert!(check(&twice, &twice_proofs, Some(v)).is_err());
}

#[test]
fn hold_markers_round_trip_and_never_parse_as_packages() {
    let mut f = fixture(3, 2, 2, 2, 1, 14);
    let vid = voter_id(f.voters[0].public_key().as_bytes());
    let bytes = build_package(&f.verified, &vid, &[1, 0], &mut f.rng).unwrap();
    let d = pkg_digest(&bytes);
    let m = hold_marker(&d);
    assert_eq!(m.len(), HOLD_MARKER_LEN);
    assert_eq!(hold_marker_target(&m), Some(d));
    assert_eq!(hold_marker_target(&bytes), None);
    assert_eq!(hold_marker_target(&m[..32]), None);
    assert_eq!(hold_marker_target(&[m.as_slice(), &[0]].concat()), None);
    let mut other = m.clone();
    other[0] = PACKAGE_VERSION;
    assert_eq!(hold_marker_target(&other), None);
    assert!(parse_package(&f.params, &m).is_err());
}

#[test]
fn ctx_binds_the_handle() {
    let mut f = fixture(3, 2, 2, 2, 1, 15);
    let opening = HandleOpening::random([7; 32], &mut f.rng);
    let t = opening.handle(&f.params.election_id);
    assert_eq!(
        t,
        wardens_crypto::handle(&f.params.election_id, &[7; 32], &opening.rho)
    );
    let bytes = build_package(&f.verified, &t, &[1, 0], &mut f.rng).unwrap();
    let pkg = parse_package(&f.params, &bytes).unwrap();
    assert_eq!(pkg.handle, t);
    let dk = KemDecapsKey::from_seed(&f.seeds[0]);
    open_share(&f.params, 1, &dk, &pkg).unwrap();
    // The same bytes with another handle open to nothing: ctx changed.
    let mut moved = pkg.clone();
    moved.handle[0] ^= 1;
    assert!(open_share(&f.params, 1, &dk, &moved).is_err());
    assert_eq!(format!("{opening:?}"), "HandleOpening(<redacted>)");
}
