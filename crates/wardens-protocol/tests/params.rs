//! D2 validation, census, canonical params, organizer signatures. AC-U8 (committee), AC-U4 decoders.
mod common;
use common::*;
use wardens_protocol::credential::CspPublicKey;
use wardens_protocol::error::ParamsError;
use wardens_protocol::params::*;

#[test]
fn params_validate_accepts_fixture() {
    let f = fixture(3, 2, 2, 1, 4, 1);
    f.params.validate(&f.trusted, Some(1_500)).unwrap();
    assert_eq!(f.params.index_of(&f.params.committee[2]), Some(3));
    assert_eq!(f.params.member(0), None);
    assert_eq!(f.params.member(4), None);
}

#[test]
fn committee_rejects_duplicate_member_a_a_b() {
    let f = fixture(3, 2, 2, 1, 2, 2);
    let mut p = f.params.clone();
    p.committee = vec![p.committee[0], p.committee[0], p.committee[1]];
    assert_eq!(
        p.validate(&f.trusted, None),
        Err(ParamsError::DuplicateMember)
    );
}

#[test]
fn trusted_set_rejects_duplicate_keys() {
    let pk = warden_sk(0).public_key();
    assert_eq!(
        TrustedWardens::from_public_keys([pk, pk]),
        Err(ParamsError::DuplicateKey)
    );
}

#[test]
fn committee_rejects_untrusted_member() {
    let f = fixture(3, 2, 2, 1, 2, 3);
    let partial =
        TrustedWardens::from_public_keys((0..2).map(|i| warden_sk(i).public_key())).unwrap();
    assert_eq!(
        f.params.validate(&partial, None),
        Err(ParamsError::UntrustedWarden)
    );
}

#[test]
fn params_bounds_are_enforced() {
    let f = fixture(3, 2, 2, 1, 2, 4);
    let t = &f.trusted;
    let check = |m: &dyn Fn(&mut ElectionParams), e: ParamsError| {
        let mut p = f.params.clone();
        m(&mut p);
        assert_eq!(p.validate(t, Some(1_500)), Err(e));
    };
    // Versions without public weights (1), ballot rules (2) or eligibility modes (4), and any
    // later one, are refused.
    check(&|p| p.version = 1, ParamsError::Version);
    check(&|p| p.version = 2, ParamsError::Version);
    check(&|p| p.version = 4, ParamsError::Version);
    check(&|p| p.version = PARAMS_VERSION + 1, ParamsError::Version);
    check(&|p| p.nu = 17, ParamsError::Nu);
    check(&|p| p.theta = 4, ParamsError::Theta);
    check(&|p| p.theta = 1, ParamsError::ThetaOneNotAllowed);
    check(&|p| p.quorum_q = 1, ParamsError::Quorum);
    check(&|p| p.quorum_q = 4, ParamsError::Quorum);
    check(&|p| p.num_fields = 0, ParamsError::NumFields);
    check(&|p| p.num_fields = MAX_FIELDS + 1, ParamsError::NumFields);
    check(&|p| p.flags = 0x04, ParamsError::Flags);
    check(&|p| p.max_value = 0, ParamsError::MaxValue);
    check(
        &|p| {
            p.eligibility = Eligibility::Census {
                root: [0; 32],
                size: 0,
            }
        },
        ParamsError::VoterCap,
    );
    check(
        &|p| {
            p.eligibility = Eligibility::Census {
                root: [0; 32],
                size: MAX_CENSUS + 1,
            }
        },
        ParamsError::VoterCap,
    );
    check(&|p| p.max_value = u64::MAX / 2, ParamsError::TallyOverflow);
    check(&|p| p.start = p.end, ParamsError::Window);
    check(
        &|p| p.end = p.start + MAX_ELECTION_DURATION + 1,
        ParamsError::Duration,
    );
    check(
        &|p| {
            p.start = i64::MAX as u64 - 10;
            p.end = i64::MAX as u64 + 1;
        },
        ParamsError::Duration,
    );
    check(
        &|p| {
            p.start = u64::MAX - 1;
            p.end = u64::MAX;
        },
        ParamsError::Duration,
    );
    check(&|p| p.end = 1_500, ParamsError::Expired);
    check(&|p| p.organizer_nonce[0] ^= 1, ParamsError::ElectionId);
    check(
        &|p| {
            p.committee.pop();
        },
        ParamsError::CommitteeSize,
    );
    let mut p = f.params.clone();
    p.theta = 1;
    p.quorum_q = 1;
    p.flags = FLAG_ALLOW_THETA_ONE;
    p.validate(t, None).unwrap();
}

#[test]
fn old_params_versions_are_refused() {
    let f = fixture(3, 2, 2, 1, 1, 30);
    assert_eq!(PARAMS_VERSION, 5);
    for version in [1u8, 2, 3, 4] {
        let mut p = f.params.clone();
        p.version = version;
        assert_eq!(p.validate(&f.trusted, None), Err(ParamsError::Version));
    }
}

#[test]
fn election_end_is_bounded_by_duration_and_i64() {
    let f = fixture(3, 2, 2, 1, 2, 4);
    let mut p = f.params.clone();
    p.end = p.start + MAX_ELECTION_DURATION;
    p.validate(&f.trusted, Some(1_500)).unwrap();
    p.end += 1;
    assert_eq!(p.validate(&f.trusted, None), Err(ParamsError::Duration));
    // The latest `cast_at`, `end + CLOCK_SKEW`, must fit an i64.
    let skew = wardens_protocol::package::CLOCK_SKEW;
    p.start = i64::MAX as u64 - skew - 100;
    p.end = i64::MAX as u64 - skew;
    p.validate(&f.trusted, None).unwrap();
    p.end += 1;
    assert_eq!(p.validate(&f.trusted, None), Err(ParamsError::Duration));
}

#[test]
fn census_root_requires_sorted_unique() {
    let a = CensusEntry::unit([1u8; 32]);
    let b = CensusEntry::unit([2u8; 32]);
    assert!(census_root(&[a, b]).is_ok());
    assert_eq!(census_root(&[b, a]), Err(ParamsError::CensusOrder));
    assert_eq!(census_root(&[a, a]), Err(ParamsError::CensusOrder));
    // A repeated id is refused whatever its weights.
    let heavier = CensusEntry { weight: 3, ..a };
    assert_eq!(census_root(&[a, heavier]), Err(ParamsError::CensusOrder));
    assert_eq!(census_root(&[]), Err(ParamsError::CensusSize));
    let f = fixture(3, 2, 2, 1, 3, 5);
    let census = unit_census(&f.census);
    f.params.check_census(&census).unwrap();
    assert_eq!(
        f.params.check_census(&census[..2]),
        Err(ParamsError::CensusMismatch)
    );
}

#[test]
fn census_weights_are_bound_by_the_root() {
    let a = CensusEntry::unit([1u8; 32]);
    let b = CensusEntry {
        voter_id: [2u8; 32],
        weight: 3,
    };
    assert_eq!(
        census_root(&[a, CensusEntry { weight: 0, ..b }]),
        Err(ParamsError::CensusWeight)
    );
    let top = CensusEntry {
        weight: MAX_CENSUS_WEIGHT,
        ..b
    };
    assert!(census_root(&[a, top]).is_ok());
    assert_eq!(
        census_root(&[
            a,
            CensusEntry {
                weight: MAX_CENSUS_WEIGHT + 1,
                ..b
            }
        ]),
        Err(ParamsError::CensusWeight)
    );
    let f = fixture(3, 2, 2, 1, 3, 5);
    let mut verified = f.params.clone();
    verified.flags |= FLAG_VERIFIED;
    let mut census = unit_census(&f.census);
    census[1].weight = 3;
    verified.eligibility = Eligibility::Census {
        root: census_root(&census).unwrap(),
        size: 3,
    };
    verified.check_census(&census).unwrap();
    // Same ids, one weight changed: another root.
    let mut changed = census.clone();
    changed[1].weight = 2;
    assert_eq!(
        verified.check_census(&changed),
        Err(ParamsError::CensusMismatch)
    );
    changed[1].weight = 0;
    assert_eq!(
        verified.check_census(&changed),
        Err(ParamsError::CensusWeight)
    );
    // An unverified election cannot bind a weight: anything but 1 is refused.
    let mut unverified = verified.clone();
    unverified.flags &= !FLAG_VERIFIED;
    assert_eq!(
        unverified.check_census(&census),
        Err(ParamsError::CensusWeight)
    );
    // At creation the weights are also bound by what the ballot proofs carry.
    for (max, want) in [
        (None, Ok(())),
        (Some(3), Ok(())),
        (Some(2), Err(ParamsError::AboveMaxWeight(2))),
    ] {
        assert_eq!(
            verified.check_creation_census(&census, max),
            want,
            "{max:?}"
        );
    }
    assert_eq!(
        verified.check_creation_census(&changed, None),
        Err(ParamsError::CensusWeight)
    );
    // A CSP election is created with no census.
    let mut csp = verified.clone();
    csp.eligibility = Eligibility::Csp {
        csp_pk: csp_key(9),
        max_voters: 3,
    };
    assert_eq!(csp.check_creation_census(&[], Some(1)), Ok(()));
    assert_eq!(
        csp.check_creation_census(&census[..1], None),
        Err(ParamsError::CensusMismatch)
    );
}

#[test]
fn canonical_params_round_trip_and_strict_decode() {
    let f = fixture(3, 2, 2, 2, 2, 6);
    let c = f.params.canonical();
    assert_eq!(
        c.len(),
        1 + 32 + 32 + 4 + 8 * 3 + 1 + 4 + 1952 + 1 + 32 + 4 + 32 + 32 * 3
    );
    assert_eq!(ElectionParams::decode_canonical(&c).unwrap(), f.params);
    assert!(ElectionParams::decode_canonical(&c[..c.len() - 1]).is_err());
    let mut long = c.clone();
    long.push(0);
    assert!(ElectionParams::decode_canonical(&long).is_err());
    // organizer_pk length prefix set to u32::MAX: rejected before reading the payload.
    let mut huge = c.clone();
    let off = 1 + 32 + 32 + 4 + 24 + 1;
    huge[off..off + 4].copy_from_slice(&u32::MAX.to_le_bytes());
    assert!(matches!(
        ElectionParams::decode_canonical(&huge),
        Err(wardens_protocol::error::DecodeError::LengthTooLarge { .. })
    ));
}

fn csp_key(seed: u8) -> CspPublicKey {
    CspPublicKey::from_user_key(
        &wardens_crypto::UserSigningKey::from_seed(&[seed; 32]).public_key(),
    )
}

/// CSP mode: `0x02 || csp_pk || max_voters` round-trips; the cap is `max_voters`, bounded like a
/// census size and in the tally overflow check; a CSP election has no census.
#[test]
fn csp_params_validate_and_round_trip() {
    let f = fixture(3, 2, 2, 1, 2, 8);
    let mut p = f.params.clone();
    p.eligibility = Eligibility::Csp {
        csp_pk: csp_key(9),
        max_voters: 1000,
    };
    p.validate(&f.trusted, Some(1_500)).unwrap();
    assert_eq!(p.voter_cap(), 1000);
    assert_eq!(p.csp_key(), Some(&csp_key(9)));
    assert_eq!(f.params.csp_key(), None);
    let c = p.canonical();
    let off = 1 + 32 + 32 + 4 + 24 + 1 + 4 + 1952;
    assert_eq!(c[off], ELIGIBILITY_CSP);
    assert_eq!(&c[off + 1..off + 1 + 1952], csp_key(9).as_bytes());
    assert_eq!(&c[off + 1953..off + 1957], &1000u32.to_le_bytes());
    assert_eq!(ElectionParams::decode_canonical(&c).unwrap(), p);
    assert_ne!(p.digest(), f.params.digest());
    assert_eq!(p.check_census(&[]), Err(ParamsError::CensusMismatch));
    let mut zero = p.clone();
    zero.eligibility = Eligibility::Csp {
        csp_pk: csp_key(9),
        max_voters: 0,
    };
    assert_eq!(zero.validate(&f.trusted, None), Err(ParamsError::VoterCap));
    let mut over = p.clone();
    over.eligibility = Eligibility::Csp {
        csp_pk: csp_key(9),
        max_voters: MAX_CENSUS + 1,
    };
    assert_eq!(over.validate(&f.trusted, None), Err(ParamsError::VoterCap));
    let mut wide = p.clone();
    wide.max_value = wardens_crypto::P / 1000 + 1;
    assert_eq!(
        wide.validate(&f.trusted, None),
        Err(ParamsError::TallyOverflow)
    );
}

/// An unknown eligibility tag, a CSP key one byte short or long, and truncation are refused.
#[test]
fn eligibility_decoding_is_strict() {
    let f = fixture(3, 2, 2, 1, 2, 9);
    let mut p = f.params.clone();
    p.eligibility = Eligibility::Csp {
        csp_pk: csp_key(9),
        max_voters: 7,
    };
    let c = p.canonical();
    let off = 1 + 32 + 32 + 4 + 24 + 1 + 4 + 1952;
    for tag in [0x00, 0x03, 0xff] {
        let mut bad = c.clone();
        bad[off] = tag;
        assert_eq!(
            ElectionParams::decode_canonical(&bad),
            Err(wardens_protocol::error::DecodeError::InvalidValue(
                "eligibility tag"
            )),
            "{tag}"
        );
    }
    let mut short = c.clone();
    short.remove(off + 1);
    assert!(ElectionParams::decode_canonical(&short).is_err());
    let mut long = c.clone();
    long.insert(off + 1, 0);
    assert!(ElectionParams::decode_canonical(&long).is_err());
    let census = f.params.canonical();
    assert_eq!(census[off], ELIGIBILITY_CENSUS);
    assert!(ElectionParams::decode_canonical(&census[..off + 1 + 32]).is_err());
}

#[test]
fn organizer_signatures_verify_and_reject() {
    let mut f = fixture(3, 2, 2, 1, 2, 7);
    let sig = sign_create(&f.params, &f.organizer, &mut f.rng).unwrap();
    f.params.verify_create_sig(&sig).unwrap();
    let mut p = f.params.clone();
    p.max_value += 1;
    assert!(p.verify_create_sig(&sig).is_err());
    // The ballot rules are signed and in the params digest.
    let mut p = f.params.clone();
    p.ballot_rules[0] ^= 1;
    assert!(p.verify_create_sig(&sig).is_err());
    assert_ne!(p.digest(), f.params.digest());
    assert_eq!(ElectionParams::decode_canonical(&p.canonical()).unwrap(), p);
    let start = f.params.start;
    let close = sign_close(&f.params.election_id, start, &f.organizer, &mut f.rng).unwrap();
    f.params.verify_close(&close, Some(start)).unwrap();
    assert!(
        f.params.verify_create_sig(&close.sig).is_err(),
        "tags separate create and close"
    );
}

/// ADV-08: the close binds `issued_at`. One signed before `start` is refused forever, one dated
/// past `now + CLOCK_SKEW` is refused, and the signature covers the time.
#[test]
fn a_close_issued_before_start_is_never_valid() {
    use wardens_protocol::error::ParamsError;
    use wardens_protocol::package::CLOCK_SKEW;
    use wardens_protocol::params::{SignedClose, close_body};
    use wardens_protocol::tags::sig as st;
    let mut f = fixture(3, 2, 2, 1, 1, 33);
    let (p, start) = (f.params.clone(), f.params.start);
    let early = sign_close(&p.election_id, start - 1, &f.organizer, &mut f.rng).unwrap();
    for now in [None, Some(start), Some(start + 10_000_000)] {
        assert_eq!(p.verify_close(&early, now), Err(ParamsError::CloseTime));
    }
    let ahead = sign_close(&p.election_id, start + 400, &f.organizer, &mut f.rng).unwrap();
    assert_eq!(
        p.verify_close(&ahead, Some(start + 400 - CLOCK_SKEW - 1)),
        Err(ParamsError::CloseTime)
    );
    p.verify_close(&ahead, Some(start + 400 - CLOCK_SKEW))
        .unwrap();
    // The time is signed: moving it breaks the signature.
    let moved = SignedClose {
        issued_at: start + 1,
        ..ahead.clone()
    };
    assert!(matches!(
        p.verify_close(&moved, None),
        Err(ParamsError::Signature(_))
    ));
    // The retired close tag over `election_id` alone does not verify as a close.
    let old = f
        .organizer
        .sign(st::CLOSE, &p.election_id, &mut f.rng)
        .unwrap();
    let old = SignedClose {
        issued_at: start,
        sig: old,
    };
    assert!(matches!(
        p.verify_close(&old, None),
        Err(ParamsError::Signature(_))
    ));
    assert_eq!(close_body(&p.election_id, 7)[32..], 7u64.to_le_bytes());
}

#[test]
fn warden_list_parses_and_rejects_bad_lines() {
    let pk = warden_sk(0).public_key();
    let hex: String = pk.as_bytes().iter().map(|b| format!("{b:02x}")).collect();
    let text = format!("# registry\n\n{hex} warden one\n");
    let list = parse_warden_list(&text).unwrap();
    assert_eq!(list, vec![(pk, "warden one".to_string())]);
    assert!(parse_warden_list(&hex[1..]).is_err());
    assert!(parse_warden_list(&format!("+{} x", &hex[1..])).is_err());
    let t = TrustedWardens::from_public_keys(list.into_iter().map(|(k, _)| k)).unwrap();
    assert!(t.contains(&warden_id(&pk)));
}

#[test]
fn verified_flag_is_known_and_signed() {
    let f = fixture(5, 3, 4, 1, 2, 4);
    assert!(!f.params.verified());
    let mut v = f.params.clone();
    v.flags |= wardens_protocol::params::FLAG_VERIFIED;
    v.validate(&f.trusted, None).unwrap();
    assert!(v.verified());
    // The flag is part of the signed params, so it changes the params digest.
    assert_ne!(v.digest(), f.params.digest());
}

#[test]
fn freeze_quorum_is_minimal_with_an_honest_overlap() {
    let f = fixture(3, 2, 2, 1, 2, 5);
    for (nu, theta, r) in [
        (3u8, 2u8, 3usize),
        (4, 2, 3),
        (5, 3, 4),
        (7, 4, 6),
        (9, 5, 7),
    ] {
        let mut p = f.params.clone();
        (p.nu, p.theta) = (nu, theta);
        assert_eq!(p.freeze_quorum(), r, "nu {nu} theta {theta}");
    }
    // For every valid (nu, theta): theta <= r <= nu, two quorums share more than theta - 1
    // wardens, and r - 1 would not.
    for nu in 1..=16u8 {
        for theta in 1..=nu {
            let mut p = f.params.clone();
            (p.nu, p.theta) = (nu, theta);
            let (r, nu, f) = (p.freeze_quorum(), usize::from(nu), usize::from(theta) - 1);
            assert!(usize::from(theta) <= r && r <= nu, "nu {nu} theta {theta}");
            assert!(2 * r > nu + f, "nu {nu} theta {theta}");
            assert!(2 * (r - 1) <= nu + f, "nu {nu} theta {theta}");
        }
    }
}

#[test]
fn creation_refuses_an_end_beyond_a_year_from_now() {
    let f = fixture(3, 2, 2, 1, 2, 4);
    let now = 1_500;
    let mut p = f.params.clone();
    p.end = now + MAX_ELECTION_DURATION;
    p.start = p.end - 100;
    p.validate(&f.trusted, Some(now)).unwrap();
    p.start += 1;
    p.end += 1;
    assert_eq!(
        p.validate(&f.trusted, Some(now)),
        Err(ParamsError::Duration)
    );
    // the bound is a creation-time check only
    p.validate(&f.trusted, None).unwrap();
}

#[test]
fn decode_canonical_refuses_another_params_version() {
    let f = fixture(3, 2, 2, 1, 2, 4);
    let mut c = f.params.canonical();
    for v in [0u8, 1, PARAMS_VERSION + 1, 0xFF] {
        c[0] = v;
        assert_eq!(
            ElectionParams::decode_canonical(&c),
            Err(wardens_protocol::error::DecodeError::InvalidValue(
                "version"
            ))
        );
    }
}

#[test]
fn census_root_is_h_of_the_canonical_list() {
    let entries: Vec<CensusEntry> = (0..300u32)
        .map(|i| {
            let mut id = [0u8; 32];
            id[..4].copy_from_slice(&i.to_be_bytes());
            CensusEntry {
                voter_id: id,
                weight: u64::from(i) + 1,
            }
        })
        .collect();
    let mut flat = 300u32.to_le_bytes().to_vec();
    for e in &entries {
        flat.extend_from_slice(&e.voter_id);
        flat.extend_from_slice(&e.weight.to_le_bytes());
    }
    assert_eq!(
        census_root(&entries).unwrap(),
        wardens_crypto::h(wardens_protocol::tags::hash::CENSUS, &[&flat])
    );
}

/// The lookup finds every entry's weight in any input order, a repeated id keeps its last
/// weight, and an id outside the census (below, between and above the entries) has none.
#[test]
fn census_lookup_matches_a_map() {
    let id = |b: u8| [b; 32];
    let entries = [(9, 3), (1, 1), (5, 7), (1, 4), (200, 2)].map(|(b, w)| CensusEntry {
        voter_id: id(b),
        weight: w,
    });
    let census = Census::new(entries);
    let map: std::collections::HashMap<_, _> =
        entries.iter().map(|e| (e.voter_id, e.weight)).collect();
    for b in 0..=255 {
        assert_eq!(census.weight(&id(b)), map.get(&id(b)).copied(), "id {b}");
    }
    assert_eq!(census.weight(&id(1)), Some(4));
    assert_eq!(Census::new([]).weight(&id(1)), None);
}
