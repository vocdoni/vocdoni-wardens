//! Election groups (SPEC.md "Election groups"), S2 AC1: the manifest's canonical form and every
//! refusal of its decoder, the amendment and the result, and pinned vectors of the roll, the
//! group id, the shard rule, the manifest digest, the amendment and the transcript. The same
//! vectors are checked through the wasm exports by the TypeScript conformance suite.
use rand::SeedableRng;
use rand::rngs::ChaCha20Rng;
use wardens_crypto::UserSigningKey;
use wardens_protocol::error::DecodeError;
use wardens_protocol::group::*;
use wardens_protocol::params::{
    ElectionParams, Eligibility, FLAG_ALLOW_THETA_ONE, FLAG_VERIFIED, PARAMS_VERSION,
    compute_election_id,
};
use wardens_protocol::state::{ElectionState, FailReason};

fn organizer() -> UserSigningKey {
    UserSigningKey::from_seed(&[7; 32])
}

fn rng() -> ChaCha20Rng {
    ChaCha20Rng::seed_from_u64(0x5eed)
}

fn common() -> GroupCommon {
    GroupCommon {
        nu: 3,
        theta: 2,
        quorum_q: 2,
        num_fields: 2,
        max_value: 1,
        flags: FLAG_VERIFIED,
        committee: vec![[0xa1; 32], [0xa2; 32], [0xa3; 32]],
        policy: vec![0x50; 8],
    }
}

fn shard(i: u8, size: u32) -> ShardEntry {
    ShardEntry {
        census_root: [i; 32],
        size,
        election_id: [0x10 + i; 32],
        params_digest: [0x20 + i; 32],
        urls: vec![format!("https://hub-{i}.example/")],
    }
}

/// A manifest with its group id recomputed after any edit.
fn sealed(mut m: GroupManifest) -> GroupManifest {
    m.group_id = m.compute_group_id();
    m
}

fn manifest() -> GroupManifest {
    sealed(GroupManifest {
        group_id: [0; 32],
        group_nonce: [0x11; 32],
        organizer_pk: organizer().public_key().as_bytes().to_vec(),
        start: 1_000,
        end: 2_000,
        rule: RULE_HASH,
        common: common(),
        shards: vec![shard(1, 1_000), shard(2, 1_500)],
    })
}

fn decode(m: &GroupManifest) -> Result<GroupManifest, GroupError> {
    GroupManifest::decode(&m.canonical(), UrlPolicy::default())
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

#[test]
fn manifest_round_trips() {
    let m = manifest();
    assert_eq!(decode(&m).unwrap(), m);
    assert_eq!(m.roll_size(), 2_500);
    assert_eq!(m.index_of(&[0x12; 32]), Some(1));
    assert_eq!(m.index_of(&[0x99; 32]), None);
}

#[test]
fn decoder_refuses_shard_counts_0_and_1025() {
    let mut m = manifest();
    m.shards.clear();
    assert_eq!(decode(&m), Err(GroupError::Shards));
    m.shards = (0..1025u32)
        .map(|i| ShardEntry {
            election_id: {
                let mut id = [0; 32];
                id[..4].copy_from_slice(&i.to_le_bytes());
                id
            },
            ..shard(1, 1_000)
        })
        .collect();
    assert_eq!(decode(&sealed(m)), Err(GroupError::Shards));
}

#[test]
fn decoder_refuses_a_repeated_election() {
    let mut m = manifest();
    m.shards[1].election_id = m.shards[0].election_id;
    assert_eq!(decode(&sealed(m)), Err(GroupError::DuplicateElection));
}

#[test]
fn decoder_refuses_csp_eligibility() {
    let m = manifest();
    let mut bytes = m.canonical();
    // version, group id, nonce, var(organizer_pk), start, end, rule, then eligibility.
    let at = 1 + 32 + 32 + 4 + m.organizer_pk.len() + 8 + 8 + 1;
    assert_eq!(bytes[at], 0x01);
    bytes[at] = 0x02;
    assert_eq!(
        GroupManifest::decode(&bytes, UrlPolicy::default()),
        Err(GroupError::Eligibility)
    );
}

#[test]
fn decoder_refuses_a_shard_under_1000_voters() {
    let mut m = manifest();
    m.shards[0].size = 999;
    assert_eq!(decode(&sealed(m)), Err(GroupError::ShardSize));
}

#[test]
fn decoder_refuses_a_small_district_shard() {
    let mut m = manifest();
    m.rule = RULE_DISTRICT;
    m.shards = vec![shard(1, 1_000), shard(2, 15_000)];
    // 1,000 · 8 · 2 = 16,000 >= 16,000: the floor holds.
    assert!(decode(&sealed(m.clone())).is_ok());
    m.shards[1].size = 15_001;
    assert_eq!(decode(&sealed(m.clone())), Err(GroupError::DistrictShard));
    // The hash rule has no floor beyond the 1,000 voters.
    m.rule = RULE_HASH;
    assert!(decode(&sealed(m)).is_ok());
}

#[test]
fn decoder_refuses_0_or_5_urls_and_http() {
    let mut m = manifest();
    m.shards[0].urls.clear();
    assert_eq!(decode(&sealed(m.clone())), Err(GroupError::UrlCount));
    m.shards[0].urls = (0..5).map(|i| format!("https://m{i}.example")).collect();
    assert_eq!(decode(&sealed(m.clone())), Err(GroupError::UrlCount));
    m.shards[0].urls = vec!["http://hub.example".into()];
    assert_eq!(
        decode(&sealed(m.clone())),
        Err(GroupError::Url("http://hub.example".into()))
    );
    // Loopback http only for a reader run with the dev flag.
    m.shards[0].urls = vec!["http://127.0.0.1:8700".into()];
    let m = sealed(m);
    assert!(matches!(decode(&m), Err(GroupError::Url(_))));
    let dev = UrlPolicy {
        loopback_http: true,
    };
    assert_eq!(GroupManifest::decode(&m.canonical(), dev).unwrap(), m);
}

#[test]
fn decoder_refuses_a_trailing_byte_and_a_wrong_group_id() {
    let m = manifest();
    let mut bytes = m.canonical();
    bytes.push(0);
    assert_eq!(
        GroupManifest::decode(&bytes, UrlPolicy::default()),
        Err(GroupError::Decode(DecodeError::TrailingBytes))
    );
    let mut wrong = m.clone();
    wrong.group_id[0] ^= 1;
    assert_eq!(decode(&wrong), Err(GroupError::GroupId));
    // Any roll change moves the id: a root, a size, the window, the common params.
    let mut moved = m.clone();
    moved.shards[0].census_root[0] ^= 1;
    assert_eq!(decode(&moved), Err(GroupError::GroupId));
    let mut moved = m.clone();
    moved.end += 1;
    assert_eq!(decode(&moved), Err(GroupError::GroupId));
    let mut moved = m;
    moved.common.theta = 3;
    assert_eq!(decode(&moved), Err(GroupError::GroupId));
}

#[test]
fn decoder_refuses_an_empty_window_and_an_unknown_rule() {
    let mut m = manifest();
    m.end = m.start;
    assert_eq!(decode(&sealed(m)), Err(GroupError::Window));
    let mut m = manifest();
    m.rule = 3;
    assert_eq!(decode(&sealed(m)), Err(GroupError::Rule));
}

#[test]
fn hub_urls_are_https_without_credentials_query_or_fragment() {
    let p = UrlPolicy::default();
    let dev = UrlPolicy {
        loopback_http: true,
    };
    for ok in [
        "https://hub.example",
        "https://hub.example:8443/api",
        "https://[2001:db8::1]/",
    ] {
        assert!(hub_url_ok(ok, p), "{ok}");
    }
    for bad in [
        "http://hub.example",
        "https://user@hub.example",
        "https://hub.example/?a=1",
        "https://hub.example/#x",
        "https://",
        "https://hub.example:x",
        "ftp://hub.example",
        "https://hub example",
    ] {
        assert!(!hub_url_ok(bad, p), "{bad}");
    }
    let long = format!("https://{}.example", "a".repeat(250));
    assert!(!hub_url_ok(&long, p));
    for ok in [
        "http://127.0.0.1:1",
        "http://localhost:80",
        "http://[::1]:9",
    ] {
        assert!(!hub_url_ok(ok, p) && hub_url_ok(ok, dev), "{ok}");
    }
    assert!(!hub_url_ok("http://10.0.0.1", dev));
    assert!(!hub_url_ok("http://127.0.0.1.example", dev));
}

#[test]
fn manifest_signature_is_checked_under_its_organizer() {
    let m = manifest();
    let obj = sign_manifest(&m, &organizer(), &mut rng()).unwrap();
    let (opened, digest) = open_manifest(&obj, UrlPolicy::default()).unwrap();
    assert_eq!(opened, m);
    assert_eq!(digest, manifest_digest(&m.canonical()));
    let mut bad = obj.clone();
    bad.sig[0] ^= 1;
    assert!(matches!(
        open_manifest(&bad, UrlPolicy::default()),
        Err(GroupError::Signature(_))
    ));
    // Another organizer's signature over the same bytes.
    let other = UserSigningKey::from_seed(&[8; 32]);
    let forged = SignedGroupObject {
        bytes: obj.bytes.clone(),
        sig: other
            .sign("organizer-request/group", &obj.bytes, &mut rng())
            .unwrap(),
    };
    assert!(open_manifest(&forged, UrlPolicy::default()).is_err());
    // An amendment signature does not stand for a manifest one.
    let cross = SignedGroupObject {
        bytes: obj.bytes.clone(),
        sig: organizer()
            .sign("organizer-request/group-amend", &obj.bytes, &mut rng())
            .unwrap(),
    };
    assert!(open_manifest(&cross, UrlPolicy::default()).is_err());
}

fn amend(m: &GroupManifest) -> GroupAmend {
    GroupAmend {
        group_id: m.group_id,
        manifest_digest: manifest_digest(&m.canonical()),
        index: 1,
        attempt: 1,
        prev_election_id: m.shards[1].election_id,
        prev_state: state_code(ElectionState::Failed(FailReason::TallyTimeout)),
        cause: AmendCause::Failed,
        election_id: [0x42; 32],
        params_digest: [0x43; 32],
        urls: vec!["https://hub-3.example".into()],
    }
}

#[test]
fn amendment_round_trips_and_is_bound_to_its_manifest() {
    let m = manifest();
    let d = manifest_digest(&m.canonical());
    let mut a = amend(&m);
    assert_eq!(
        GroupAmend::decode(&a.canonical(), UrlPolicy::default()).unwrap(),
        a
    );
    // A rerun runs on a hub the manifest lists.
    a.urls = vec!["https://hub-1.example/".into()];
    let obj = sign_amend(&a, &organizer(), &mut rng()).unwrap();
    assert_eq!(open_amend(&obj, &m, &d, UrlPolicy::default()).unwrap(), a);
    // Another manifest of the same group (other election ids) is another digest.
    let mut other = m.clone();
    other.shards[0].election_id = [0x77; 32];
    let od = manifest_digest(&other.canonical());
    assert_eq!(
        open_amend(&obj, &other, &od, UrlPolicy::default()),
        Err(GroupError::OtherGroup)
    );
    let mut out = a.clone();
    out.index = 2;
    let obj = sign_amend(&out, &organizer(), &mut rng()).unwrap();
    assert_eq!(
        open_amend(&obj, &m, &d, UrlPolicy::default()),
        Err(GroupError::Index)
    );
}

/// Groups are verified-only: a common part without `FLAG_VERIFIED` or with an empty policy is
/// refused by the decoder; the byte encoding is unchanged.
#[test]
fn common_decoder_refuses_a_stock_group() {
    let c = common();
    assert_eq!(GroupCommon::decode(&c.encode()), Ok(c.clone()));
    let stock = GroupCommon {
        flags: 0,
        ..c.clone()
    };
    assert_eq!(
        GroupCommon::decode(&stock.encode()),
        Err(DecodeError::InvalidValue("flags"))
    );
    let empty = GroupCommon {
        policy: Vec::new(),
        ..c
    };
    assert_eq!(
        GroupCommon::decode(&empty.encode()),
        Err(DecodeError::InvalidValue("policy"))
    );
}

#[test]
fn amendment_decoder_refuses_attempt_0_and_a_cause_that_does_not_fit() {
    let m = manifest();
    let p = UrlPolicy::default();
    let mut a = amend(&m);
    a.attempt = 0;
    assert_eq!(
        GroupAmend::decode(&a.canonical(), p),
        Err(GroupError::Attempt)
    );
    let mut a = amend(&m);
    a.prev_state = state_code(ElectionState::Finished);
    assert_eq!(
        GroupAmend::decode(&a.canonical(), p),
        Err(GroupError::Cause)
    );
    a.cause = AmendCause::ClosedEarly;
    assert!(GroupAmend::decode(&a.canonical(), p).is_ok());
    let mut a = amend(&m);
    a.prev_state = 9;
    assert_eq!(
        GroupAmend::decode(&a.canonical(), p),
        Err(GroupError::State)
    );
    let mut bytes = amend(&m).canonical();
    let cause_at = 1 + 32 + 32 + 2 + 2 + 32 + 1;
    bytes[cause_at] = 9;
    assert_eq!(GroupAmend::decode(&bytes, p), Err(GroupError::Cause));
    let mut a = amend(&m);
    a.election_id = a.prev_election_id;
    assert_eq!(
        GroupAmend::decode(&a.canonical(), p),
        Err(GroupError::DuplicateElection)
    );
}

#[test]
fn state_codes_round_trip() {
    for c in 1..=8 {
        assert_eq!(state_code(state_of_code(c).unwrap()), c);
    }
    assert_eq!(state_of_code(0), None);
    assert_eq!(state_of_code(9), None);
}

#[test]
fn signed_result_names_group_manifest_and_transcript() {
    let m = manifest();
    let d = manifest_digest(&m.canonical());
    let t = [0x5a; 32];
    let obj = sign_result(&m, &d, &t, &organizer(), &mut rng()).unwrap();
    assert_eq!(open_result(&obj, &m, &d).unwrap(), t);
    assert_eq!(open_result(&obj, &m, &[0; 32]), Err(GroupError::OtherGroup));
    let mut bad = obj;
    bad.bytes[70] ^= 1;
    assert!(matches!(
        open_result(&bad, &m, &d),
        Err(GroupError::Signature(_))
    ));
}

fn covered(tally: Vec<u64>) -> ShardRecord {
    ShardRecord {
        code: ShardCode::Covered,
        attempts: vec![([0x11; 32], 5)],
        covered: Some(CoveredShard {
            log_head: [1; 32],
            manifest_head: [2; 32],
            counted_digest: [3; 32],
            tally,
        }),
    }
}

#[test]
fn transcript_hashes_every_field_and_uncovered_shards_by_code() {
    let d = [0x33; 32];
    let base = vec![
        covered(vec![4, 6]),
        ShardRecord {
            code: ShardCode::Failed,
            attempts: vec![([0x12; 32], 7)],
            covered: None,
        },
    ];
    let t = group_transcript(&d, &base);
    let mut seen = vec![t];
    let mut variants = Vec::new();
    let mut v = base.clone();
    v[0].covered.as_mut().unwrap().tally[1] = 7;
    variants.push(v);
    let mut v = base.clone();
    v[0].covered.as_mut().unwrap().counted_digest[0] = 9;
    variants.push(v);
    let mut v = base.clone();
    v[1].attempts[0].1 = 8;
    variants.push(v);
    let mut v = base.clone();
    v[1].code = ShardCode::Unavailable;
    variants.push(v);
    let mut v = base.clone();
    v[1].attempts.push(([0x13; 32], 5));
    variants.push(v);
    for v in variants {
        let x = group_transcript(&d, &v);
        assert!(!seen.contains(&x));
        seen.push(x);
    }
    assert_ne!(group_transcript(&[0x34; 32], &base), t);
    // An uncovered shard's final state, if any was given, is not hashed.
    let mut v = base.clone();
    v[1].covered = covered(vec![1]).covered;
    assert_eq!(group_transcript(&d, &v), t);
}

#[test]
fn shard_params_are_checked_against_the_manifest_entry_and_common() {
    let org = organizer().public_key().as_bytes().to_vec();
    let nonce = [0x66; 32];
    let c = common();
    let params = ElectionParams {
        version: PARAMS_VERSION,
        election_id: compute_election_id(&org, &nonce),
        organizer_nonce: nonce,
        nu: c.nu,
        theta: c.theta,
        quorum_q: c.quorum_q,
        num_fields: c.num_fields,
        max_value: c.max_value,
        start: 1_000,
        end: 2_000,
        flags: FLAG_VERIFIED,
        organizer_pk: org,
        eligibility: Eligibility::Census {
            root: [1; 32],
            size: 1_000,
        },
        ballot_rules: [0; 32],
        committee: c.committee.clone(),
    };
    let mut m = manifest();
    m.shards[0].election_id = params.election_id;
    m.shards[0].params_digest = params.digest();
    let m = sealed(m);
    let d = params.digest();
    assert_eq!(check_shard_params(&m, 0, &params, &d, true), Ok(()));
    assert_eq!(
        check_shard_params(&m, 0, &params, &[0; 32], true),
        Err(ShardParamsFault::ParamsDigest)
    );
    let fault = |f: &dyn Fn(&mut ElectionParams), original| {
        let mut p = params.clone();
        f(&mut p);
        check_shard_params(&m, 0, &p, &p.digest(), original)
    };
    assert_eq!(
        fault(
            &|p| p.eligibility = Eligibility::Census {
                root: [1; 32],
                size: 1_001
            },
            true
        ),
        Err(ShardParamsFault::Census)
    );
    assert_eq!(
        fault(&|p| p.end = 2_001, true),
        Err(ShardParamsFault::Window)
    );
    assert_eq!(fault(&|p| p.theta = 3, true), Err(ShardParamsFault::Common));
    assert_eq!(
        fault(&|p| p.committee.reverse(), true),
        Err(ShardParamsFault::Common)
    );
    assert_eq!(
        fault(&|p| p.flags |= FLAG_ALLOW_THETA_ONE, true),
        Err(ShardParamsFault::Common)
    );
    // A rerun has its own window, nothing else: not even another flag.
    assert_eq!(
        fault(
            &|p| {
                p.start = 5_000;
                p.end = 9_000
            },
            false
        ),
        Ok(())
    );
    assert_eq!(
        fault(&|p| p.flags |= FLAG_ALLOW_THETA_ONE, false),
        Err(ShardParamsFault::Common)
    );
    assert_eq!(
        fault(&|p| p.max_value = 2, false),
        Err(ShardParamsFault::Common)
    );
    assert_eq!(
        fault(
            &|p| p.organizer_pk = UserSigningKey::from_seed(&[9; 32])
                .public_key()
                .as_bytes()
                .to_vec(),
            false
        ),
        Err(ShardParamsFault::OrganizerKey)
    );
}

#[test]
fn shard_rule_is_uniform_enough_and_keyed_by_the_nonce() {
    let m = manifest();
    let mut counts = [0u32; 2];
    for i in 0..4_000u32 {
        let mut v = [0u8; 32];
        v[..4].copy_from_slice(&i.to_le_bytes());
        counts[usize::from(m.shard_of(&v))] += 1;
    }
    assert!(
        counts.iter().all(|&c| (1_850..=2_150).contains(&c)),
        "{counts:?}"
    );
    let mut other = m.clone();
    other.group_nonce[0] ^= 1;
    let moved = (0..64u8)
        .filter(|&b| m.shard_of(&[b; 32]) != other.shard_of(&[b; 32]))
        .count();
    assert!(moved > 10, "{moved}");
}

/// Pinned values; `crates/wardens-sdk-wasm/examples/vectors` writes the same into `group.json`.
#[test]
fn group_vectors_are_pinned() {
    let m = manifest();
    let c = m.common.digest();
    assert_eq!(hex(&c), VECTOR_COMMON);
    assert_eq!(hex(&m.roll()), VECTOR_ROLL);
    assert_eq!(hex(&m.group_id), VECTOR_GROUP_ID);
    assert_eq!(
        hex(&manifest_digest(&m.canonical())),
        VECTOR_MANIFEST_DIGEST
    );
    let shards: Vec<u16> = (0..8u8).map(|b| m.shard_of(&[b; 32])).collect();
    assert_eq!(shards, VECTOR_SHARDS);
    assert_eq!(hex(&amend(&m).canonical()), VECTOR_AMEND);
    let d = manifest_digest(&m.canonical());
    let t = group_transcript(
        &d,
        &[
            covered(vec![4, 6]),
            ShardRecord {
                code: ShardCode::Failed,
                attempts: vec![([0x12; 32], 7)],
                covered: None,
            },
        ],
    );
    assert_eq!(hex(&t), VECTOR_TRANSCRIPT);
}

const VECTOR_COMMON: &str = "d0570bc61533e5a2b058452024de2f6368546f2290af6d10b21ff63cb5b22d05";
const VECTOR_ROLL: &str = "d26e11f0dcd3b2852dd996323509733e076e8997fa0010068de2f3ae08546507";
const VECTOR_GROUP_ID: &str = "73fdbd30b0a8847f2b04cd4bd8438b60cf6fc367c877ed7436df9629aa4a88f6";
const VECTOR_MANIFEST_DIGEST: &str =
    "14817f318d9de8ed99abff0cd8990c9d0ffaaa18a73a86bf8beb545d9433f7c3";
const VECTOR_SHARDS: [u16; 8] = [1, 0, 1, 0, 1, 1, 1, 1];
const VECTOR_AMEND: &str = concat!(
    "0173fdbd30b0a8847f2b04cd4bd8438b60cf6fc367c877ed7436df9629aa4a88",
    "f614817f318d9de8ed99abff0cd8990c9d0ffaaa18a73a86bf8beb545d9433f7",
    "c301000100121212121212121212121212121212121212121212121212121212",
    "1212121212070142424242424242424242424242424242424242424242424242",
    "4242424242424243434343434343434343434343434343434343434343434343",
    "43434343434343011500000068747470733a2f2f6875622d332e6578616d706c",
    "65",
);
const VECTOR_TRANSCRIPT: &str = "a36cc1d99e306839069b040fd42e32a5886c489e61a75a2f40f83dbe8b65b586";

/// R17 (gate G1): a shard is rerun at most `MAX_RERUNS` times, and only on a hub the manifest
/// lists.
#[test]
fn reruns_are_bounded_and_stay_on_the_manifest_hubs() {
    let m = manifest();
    let d = manifest_digest(&m.canonical());
    let p = UrlPolicy::default();
    let mut a = amend(&m);
    a.attempt = MAX_RERUNS;
    a.urls = vec!["https://hub-2.example/".into()];
    let obj = sign_amend(&a, &organizer(), &mut rng()).unwrap();
    assert_eq!(open_amend(&obj, &m, &d, p).unwrap(), a);
    a.attempt = MAX_RERUNS + 1;
    assert_eq!(
        GroupAmend::decode(&a.canonical(), p),
        Err(GroupError::Attempt)
    );
    let mut foreign = amend(&m);
    foreign.urls = vec![
        "https://hub-2.example/".into(),
        "https://elsewhere.example".into(),
    ];
    let obj = sign_amend(&foreign, &organizer(), &mut rng()).unwrap();
    assert_eq!(
        open_amend(&obj, &m, &d, p),
        Err(GroupError::ForeignHub("https://elsewhere.example".into()))
    );
}

/// The prefix-absorbing shard rule gives `shard_of` exactly (gate G11).
#[test]
fn the_shard_rule_stream_equals_shard_of() {
    let m = manifest();
    let rule = ShardRule::new(&m.organizer_pk, &m.group_nonce, 7);
    for b in 0..=255u8 {
        let v = [b; 32];
        assert_eq!(
            rule.of(&v),
            shard_of(&m.organizer_pk, &m.group_nonce, &v, 7)
        );
    }
}
