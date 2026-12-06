//! D2 validation, census, canonical params, organizer signatures. AC-U8 (committee), AC-U4 decoders.
mod common;
use common::*;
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
    check(&|p| p.version = 1, ParamsError::Version);
    check(&|p| p.revotes.epoch_secs = 1, ParamsError::Revotes);
    check(&|p| p.nu = 17, ParamsError::Nu);
    check(&|p| p.theta = 4, ParamsError::Theta);
    check(&|p| p.theta = 1, ParamsError::ThetaOneNotAllowed);
    check(&|p| p.quorum_q = 1, ParamsError::Quorum);
    check(&|p| p.quorum_q = 4, ParamsError::Quorum);
    check(&|p| p.num_fields = 0, ParamsError::NumFields);
    check(&|p| p.num_fields = 17, ParamsError::NumFields);
    check(&|p| p.flags = 0x04, ParamsError::Flags);
    check(&|p| p.max_value = 0, ParamsError::MaxValue);
    check(&|p| p.census_size = 0, ParamsError::CensusSize);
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
fn election_end_is_bounded_by_duration_and_i64() {
    let f = fixture(3, 2, 2, 1, 2, 4);
    let mut p = f.params.clone();
    p.end = p.start + MAX_ELECTION_DURATION;
    p.validate(&f.trusted, Some(1_500)).unwrap();
    p.end += 1;
    assert_eq!(p.validate(&f.trusted, None), Err(ParamsError::Duration));
    p.start = i64::MAX as u64 - 100;
    p.end = i64::MAX as u64;
    p.validate(&f.trusted, None).unwrap();
    p.end += 1;
    assert_eq!(p.validate(&f.trusted, None), Err(ParamsError::Duration));
}

#[test]
fn census_root_requires_sorted_unique() {
    let a = [1u8; 32];
    let b = [2u8; 32];
    assert!(census_root(&[a, b]).is_ok());
    assert_eq!(census_root(&[b, a]), Err(ParamsError::CensusOrder));
    assert_eq!(census_root(&[a, a]), Err(ParamsError::CensusOrder));
    assert_eq!(census_root(&[]), Err(ParamsError::CensusSize));
    let f = fixture(3, 2, 2, 1, 3, 5);
    f.params.check_census(&f.census).unwrap();
    assert_eq!(
        f.params.check_census(&f.census[..2]),
        Err(ParamsError::CensusMismatch)
    );
}

#[test]
fn canonical_params_round_trip_and_strict_decode() {
    let f = fixture(3, 2, 2, 2, 2, 6);
    let c = f.params.canonical();
    assert_eq!(
        c.len(),
        1 + 32 + 32 + 4 + 8 * 3 + 1 + 4 + 1952 + 32 + 4 + 32 * 3 + 32 + 4 * 6
    );
    assert_eq!(ElectionParams::decode_canonical(&c).unwrap(), f.params);
    assert!(ElectionParams::decode_canonical(&c[..c.len() - 1]).is_err());
    let mut long = c.clone();
    long.push(0);
    assert!(ElectionParams::decode_canonical(&long).is_err());
    // A version 1 encoding (an older release's stored election) decodes without revote fields.
    let mut v1 = f.params.clone();
    v1.version = 1;
    let old = v1.canonical();
    assert_eq!(old.len(), c.len() - 32 - 4 * 6);
    assert_eq!(ElectionParams::decode_canonical(&old).unwrap(), v1);
    assert_eq!(v1.validate(&f.trusted, None), Err(ParamsError::Version));
    // organizer_pk length prefix set to u32::MAX: rejected before reading the payload.
    let mut huge = c.clone();
    let off = 1 + 32 + 32 + 4 + 24 + 1;
    huge[off..off + 4].copy_from_slice(&u32::MAX.to_le_bytes());
    assert!(matches!(
        ElectionParams::decode_canonical(&huge),
        Err(wardens_protocol::error::DecodeError::LengthTooLarge { .. })
    ));
}

#[test]
fn organizer_signatures_verify_and_reject() {
    let mut f = fixture(3, 2, 2, 1, 2, 7);
    let sig = sign_create(&f.params, &f.organizer, &mut f.rng).unwrap();
    f.params.verify_create_sig(&sig).unwrap();
    let mut p = f.params.clone();
    p.max_value += 1;
    assert!(p.verify_create_sig(&sig).is_err());
    let close = sign_close(&f.params.election_id, &f.organizer, &mut f.rng).unwrap();
    f.params.verify_close_sig(&close).unwrap();
    assert!(
        f.params.verify_create_sig(&close).is_err(),
        "tags separate create and close"
    );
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

fn revotes() -> RevoteParams {
    RevoteParams {
        dummy_root: dummy_root(&[[0xD0; 32], [0xD1; 32]]).unwrap(),
        dummy_count: 2,
        epoch_secs: 10,
        dummies_min: 1,
        dummies_max: 4,
        max_epoch_intake: 100,
        min_selected: 1,
    }
}

#[test]
fn verified_flag_is_known_and_signed() {
    let f = fixture(7, 3, 4, 1, 2, 4);
    assert!(!f.params.verified());
    let mut v = f.params.clone();
    v.flags |= wardens_protocol::params::FLAG_VERIFIED;
    v.revotes = revotes();
    v.validate(&f.trusted, None).unwrap();
    assert!(v.verified());
    // The flag and the revote params are signed, so they change the params digest.
    assert_ne!(v.digest(), f.params.digest());
    let mut w = v.clone();
    w.revotes.dummies_max += 1;
    assert_ne!(w.digest(), v.digest());
    assert_eq!(ElectionParams::decode_canonical(&v.canonical()).unwrap(), v);
}

#[test]
fn verified_params_need_the_liveness_margin_and_revote_params() {
    let f = fixture(7, 3, 4, 1, 2, 4);
    let mut v = f.params.clone();
    v.flags |= wardens_protocol::params::FLAG_VERIFIED;
    v.revotes = revotes();
    v.validate(&f.trusted, None).unwrap();
    let check = |m: &dyn Fn(&mut ElectionParams), e: ParamsError| {
        let mut p = v.clone();
        m(&mut p);
        assert_eq!(p.validate(&f.trusted, None), Err(e));
    };
    // nu >= 3 theta - 2: nu = 7 takes theta = 3, not theta = 4 (B12: 5/3 is refused too).
    check(&|p| p.theta = 4, ParamsError::LivenessMargin);
    check(
        &|p| p.revotes = RevoteParams::default(),
        ParamsError::Dummies,
    );
    check(&|p| p.revotes.dummy_count = 0, ParamsError::Dummies);
    check(
        &|p| p.revotes.dummy_count = MAX_DUMMIES + 1,
        ParamsError::Dummies,
    );
    check(&|p| p.revotes.epoch_secs = 0, ParamsError::Epoch);
    check(
        &|p| p.revotes.epoch_secs = MAX_EPOCH_SECS + 1,
        ParamsError::Epoch,
    );
    check(&|p| p.revotes.dummies_min = 0, ParamsError::Epoch);
    // M3: a fixed dummy count would make every batch's real count public.
    check(
        &|p| p.revotes.dummies_min = p.revotes.dummies_max,
        ParamsError::Epoch,
    );
    check(&|p| p.revotes.dummies_min = 5, ParamsError::Epoch);
    check(
        &|p| {
            p.revotes.dummies_min = MAX_EPOCH_DUMMIES + 1;
            p.revotes.dummies_max = MAX_EPOCH_DUMMIES + 1;
        },
        ParamsError::Epoch,
    );
    check(&|p| p.revotes.max_epoch_intake = 0, ParamsError::Epoch);
    check(
        &|p| p.revotes.max_epoch_intake = MAX_EPOCH_INTAKE + 1,
        ParamsError::Epoch,
    );
    // R6: census and dummies together within the selection's 2^20 rows.
    let mut at = v.clone();
    at.census_size = MAX_CENSUS;
    at.revotes.dummy_count = MAX_SELECTION_ROWS - MAX_CENSUS;
    at.validate(&f.trusted, None).unwrap();
    check(
        &|p| {
            p.census_size = MAX_CENSUS;
            p.revotes.dummy_count = MAX_SELECTION_ROWS - MAX_CENSUS + 1;
        },
        ParamsError::SelectionCap,
    );
    check(&|p| p.revotes.min_selected = 0, ParamsError::MinSelected);
    check(&|p| p.revotes.min_selected = 3, ParamsError::MinSelected);
    // The margin holds exactly at nu = 3 theta - 2.
    let g = fixture(4, 2, 3, 1, 2, 4);
    let mut p = g.params.clone();
    p.flags |= wardens_protocol::params::FLAG_VERIFIED;
    p.revotes = revotes();
    p.validate(&g.trusted, None).unwrap();
    p.nu = 3;
    p.quorum_q = 2;
    p.committee.pop();
    assert_eq!(
        p.validate(&g.trusted, None),
        Err(ParamsError::LivenessMargin)
    );
}

#[test]
fn dummy_list_is_sorted_unique_and_matches_its_root() {
    let a = [1u8; 32];
    let b = [2u8; 32];
    assert!(dummy_root(&[a, b]).is_ok());
    assert_ne!(dummy_root(&[a, b]).unwrap(), census_root(&[a, b]).unwrap());
    assert_eq!(dummy_root(&[b, a]), Err(ParamsError::DummyOrder));
    assert_eq!(dummy_root(&[a, a]), Err(ParamsError::DummyOrder));
    assert_eq!(dummy_root(&[]), Err(ParamsError::Dummies));
    let f = fixture(3, 2, 2, 1, 2, 5);
    let mut p = f.params.clone();
    p.revotes = revotes();
    p.check_dummies(&[[0xD0; 32], [0xD1; 32]]).unwrap();
    assert_eq!(
        p.check_dummies(&[[0xD0; 32]]),
        Err(ParamsError::DummyMismatch)
    );
    assert_eq!(
        p.check_dummies(&[[0xD0; 32], [0xD2; 32]]),
        Err(ParamsError::DummyMismatch)
    );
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
fn the_entry_cap_cannot_end_revoting() {
    // H1: (window epochs + the close margin) x (intake + most dummies) within 2^16 entries.
    let f = fixture(7, 3, 4, 1, 2, 4);
    let mut v = f.params.clone();
    v.flags |= wardens_protocol::params::FLAG_VERIFIED;
    v.revotes = revotes();
    // 1,000 s of 10 s epochs: 100 + 64 epochs, 2^16 / 164 = 399 entries per epoch.
    v.revotes.max_epoch_intake = 399 - v.revotes.dummies_max;
    assert_eq!(v.entry_capacity_needed(), 164 * 399);
    v.validate(&f.trusted, None).unwrap();
    v.revotes.max_epoch_intake += 1;
    assert_eq!(
        v.validate(&f.trusted, None),
        Err(ParamsError::EntryCapacity)
    );
    // Longer epochs make room again; a longer window takes it.
    v.revotes.epoch_secs = 20;
    v.validate(&f.trusted, None).unwrap();
    v.end += 20_000;
    assert_eq!(
        v.validate(&f.trusted, None),
        Err(ParamsError::EntryCapacity)
    );
}

#[test]
fn a_hubs_long_close_wait_adds_its_dummies_to_the_budget() {
    // L7: close epochs past the margin log only their dummies.
    let f = fixture(7, 3, 4, 1, 2, 4);
    let mut v = f.params.clone();
    v.flags |= wardens_protocol::params::FLAG_VERIFIED;
    v.revotes = revotes();
    v.revotes.epoch_secs = 10;
    let (base, d) = (v.entry_capacity_needed(), u64::from(v.revotes.dummies_max));
    assert_eq!(v.entry_capacity_with_close(0), base);
    assert_eq!(v.entry_capacity_with_close(630), base);
    assert_eq!(v.entry_capacity_with_close(631), base + d);
    assert_eq!(v.entry_capacity_with_close(3600), base + (361 - 64) * d);
}

#[test]
fn the_census_and_dummy_lists_must_be_disjoint() {
    // RH6: each list against its root, then no id in both, whatever the roots say.
    let f = fixture(7, 3, 4, 1, 3, 4);
    let mut v = f.params.clone();
    v.flags |= wardens_protocol::params::FLAG_VERIFIED;
    v.revotes = revotes();
    let dummies = vec![[0xD0; 32], [0xD1; 32]];
    v.check_rolls(&f.census, &dummies).unwrap();
    let mut both = vec![f.census[1], [0xD1; 32]];
    both.sort_unstable();
    v.revotes.dummy_root = dummy_root(&both).unwrap();
    v.check_census(&f.census).unwrap();
    v.check_dummies(&both).unwrap();
    assert_eq!(
        v.check_rolls(&f.census, &both),
        Err(ParamsError::DummyInCensus)
    );
    assert_eq!(
        v.check_rolls(&f.census, &dummies),
        Err(ParamsError::DummyMismatch),
        "the other list against the root"
    );
}
