//! Election descriptions: building, the binding to the election's id and ballot policy, the
//! mode of every layout (AC12), every refusal of the document rules, ballot encoding per layout,
//! and the tally reading with its sum checks.
use rand::SeedableRng;
use rand::rngs::ChaCha20Rng;
use serde_json::{Value, json};
use wardens_ballot::mode::BallotMode;
use wardens_ballot::packing::{MAX_LANES, Packing, wardens_shape};
use wardens_ballot::params::{StarkElectionParams, ballot_rules};
use wardens_crypto::UserSigningKey;
use wardens_protocol::credential::CspPublicKey;
use wardens_protocol::params::{
    ElectionParams, Eligibility, FLAG_VERIFIED, MAX_CENSUS, PARAMS_VERSION, compute_election_id,
};
use wardens_sdk::metadata::{
    Access, Layout, LayoutKind, MetadataDraft, MetadataError, build_metadata, decode_tally,
    encode_answers, gate_url_ok, group_of, metadata_nonce, mode_of, parse_layout_spec,
    parse_metadata, validate_metadata,
};

fn draft(v: Value) -> MetadataDraft {
    serde_json::from_value(v).unwrap()
}

fn options(n: usize) -> Value {
    json!(
        (0..n)
            .map(|i| json!({"title": format!("Option {i}"), "description": ""}))
            .collect::<Vec<_>>()
    )
}

fn with_layout(layout: Value) -> Value {
    json!({
        "title": "Board 2027",
        "description": "Pick the chair.\nOne question.",
        "layout": layout,
        "access": "links"
    })
}

/// A single choice of Ana or Ben, with the blank option.
fn base() -> Value {
    with_layout(json!({"type": "single", "blank": true, "options": [
        {"title": "Ana", "description": "Ops"}, {"title": "Ben", "description": ""}
    ]}))
}

fn single(n: usize, blank: bool) -> Value {
    with_layout(json!({"type": "single", "options": options(n), "blank": blank}))
}

fn multiple(n: usize, min: u32, max: u32) -> Value {
    with_layout(json!({"type": "multiple", "options": options(n), "min": min, "max": max}))
}

fn ranked(n: usize) -> Value {
    with_layout(json!({"type": "ranked", "options": options(n)}))
}

fn yesno(k: usize) -> Value {
    with_layout(json!({"type": "yesno", "statements": options(k)}))
}

/// The policy of an election whose nonce is `nonce`, under `mode`, at voter cap 10.
fn policy_for(nonce: [u8; 32], mode: BallotMode, csp: bool) -> StarkElectionParams {
    let pk = UserSigningKey::from_seed(&[7; 32])
        .public_key()
        .as_bytes()
        .to_vec();
    let (num_fields, max_value) = wardens_shape(&mode, 1, 10).unwrap();
    let params = ElectionParams {
        version: PARAMS_VERSION,
        election_id: compute_election_id(&pk, &nonce),
        organizer_nonce: nonce,
        nu: 3,
        theta: 2,
        quorum_q: 2,
        num_fields,
        max_value,
        start: 1,
        end: 2,
        flags: FLAG_VERIFIED,
        organizer_pk: pk,
        eligibility: if csp {
            Eligibility::Csp {
                csp_pk: CspPublicKey::from_bytes(
                    UserSigningKey::from_seed(&[8; 32]).public_key().as_bytes(),
                )
                .unwrap(),
                max_voters: 10,
            }
        } else {
            Eligibility::Census {
                root: [1; 32],
                size: 10,
            }
        },
        ballot_rules: ballot_rules(&mode, 1, 10).unwrap(),
        committee: vec![[2; 32], [3; 32], [4; 32]],
    };
    StarkElectionParams::new(params, mode, 1).unwrap()
}

fn rng() -> ChaCha20Rng {
    ChaCha20Rng::seed_from_u64(1)
}

/// Raw document bytes of version `v` with a fixed salt, for the refusal cases.
fn doc_bytes_v(mut d: Value, v: u64) -> Vec<u8> {
    let m = d.as_object_mut().unwrap();
    m.insert("v".into(), json!(v));
    m.insert("salt".into(), json!("00112233445566778899aabbccddeeff"));
    serde_json::to_vec(&d).unwrap()
}

fn doc_bytes(d: Value) -> Vec<u8> {
    doc_bytes_v(d, 3)
}

#[test]
fn a_built_document_validates_against_its_policy() {
    let built = build_metadata(draft(base()), &mut rng()).unwrap();
    assert_eq!(built.nonce, metadata_nonce(&built.bytes));
    // Ana, Ben and the blank option, the last field.
    assert_eq!(built.layout.kind, LayoutKind::Single);
    assert_eq!((built.layout.choices, built.layout.num_fields), (2, 3));
    assert!(built.layout.blank);
    assert_eq!(built.mode, mode_of(&built.layout));
    let policy = policy_for(built.nonce, built.mode, false);
    let (doc, layout) = validate_metadata(&built.bytes, &policy).unwrap();
    assert_eq!(layout, built.layout);
    assert_eq!(doc.v, 3);
    assert_eq!(doc.salt.len(), 32);
    assert_eq!(doc.access, Access::Links);
    // Two builds of one draft never share bytes, so never an election id.
    let again = build_metadata(draft(base()), &mut ChaCha20Rng::seed_from_u64(2)).unwrap();
    assert_ne!(again.nonce, built.nonce);
}

#[test]
fn the_draft_takes_no_salt_or_version() {
    for key in ["salt", "v"] {
        let mut v = base();
        v.as_object_mut().unwrap().insert(key.into(), json!(1));
        assert!(serde_json::from_value::<MetadataDraft>(v).is_err(), "{key}");
    }
}

/// AC12: each layout's mode is a valid ballot mode whose packing fits 24 lanes at a voter cap of
/// 1 and of 10^6, for every size the layout allows.
#[test]
fn every_layout_mode_is_valid_and_fits_at_any_voter_cap() {
    let mut docs = Vec::new();
    for n in 2..=12 {
        docs.push(single(n, false));
        docs.push(single(n, true));
        docs.push(ranked(n));
        for (min, max) in [(0, 1), (0, n as u32), (1, 1), (n as u32, n as u32)] {
            docs.push(multiple(n, min, max));
        }
    }
    for k in 2..=64 {
        docs.push(yesno(k));
    }
    for d in docs {
        let (_, layout) = parse_metadata(&doc_bytes(d.clone())).unwrap();
        let mode = mode_of(&layout);
        assert_eq!(usize::from(mode.num_fields), layout.num_fields, "{d}");
        assert!(!mode.weighted && !mode.cost_from_weight && mode.cost_exponent == 1);
        mode.validate(1).unwrap_or_else(|e| panic!("{d}: {e}"));
        for cap in [1, MAX_CENSUS] {
            let packing = Packing::derive(&mode, 1, cap).unwrap();
            assert!(packing.lanes <= MAX_LANES, "{d} at {cap}");
        }
    }
    // The table of SPEC.md "Election metadata", row by row.
    let lay = |d| parse_metadata(&doc_bytes(d)).unwrap().1;
    let m = mode_of(&lay(single(4, true)));
    assert_eq!((m.num_fields, m.max_value, m.unique_values), (5, 1, false));
    assert_eq!((m.min_value_sum, m.max_value_sum), (1, 1));
    let m = mode_of(&lay(multiple(5, 0, 3)));
    assert_eq!((m.num_fields, m.max_value), (5, 1));
    assert_eq!((m.min_value_sum, m.max_value_sum), (0, 3));
    let m = mode_of(&lay(ranked(4)));
    assert_eq!((m.num_fields, m.max_value, m.unique_values), (4, 3, true));
    assert_eq!((m.min_value_sum, m.max_value_sum), (6, 6));
    let m = mode_of(&lay(yesno(7)));
    assert_eq!((m.num_fields, m.max_value), (7, 1));
    assert_eq!((m.min_value_sum, m.max_value_sum), (0, 7));
}

/// AC12: a policy whose mode differs from the layout's in any one field is refused, as are
/// another nonce and an access that does not fit the eligibility.
#[test]
fn validation_ties_the_document_to_the_policy() {
    for d in [base(), multiple(4, 1, 2), ranked(3), yesno(5)] {
        let built = build_metadata(draft(d), &mut rng()).unwrap();
        let ok = policy_for(built.nonce, built.mode, false);
        validate_metadata(&built.bytes, &ok).unwrap();
        let edits: [&dyn Fn(&mut BallotMode); 9] = [
            &|m| m.num_fields += 1,
            &|m| m.min_value += 1,
            &|m| m.max_value += 1,
            &|m| m.unique_values = !m.unique_values,
            &|m| m.cost_exponent += 1,
            &|m| m.max_value_sum += 1,
            &|m| m.min_value_sum ^= 1,
            &|m| m.cost_from_weight = !m.cost_from_weight,
            &|m| m.weighted = !m.weighted,
        ];
        for (i, edit) in edits.iter().enumerate() {
            let mut other = ok.clone();
            edit(&mut other.mode);
            assert_eq!(
                validate_metadata(&built.bytes, &other).unwrap_err(),
                MetadataError::Mode,
                "field {i}"
            );
        }
        let elsewhere = policy_for([0; 32], built.mode, false);
        assert_eq!(
            validate_metadata(&built.bytes, &elsewhere).unwrap_err(),
            MetadataError::NonceMismatch
        );
        let csp = policy_for(built.nonce, built.mode, true);
        assert_eq!(
            validate_metadata(&built.bytes, &csp).unwrap_err(),
            MetadataError::Access(Access::Links)
        );
    }
    // Open access needs CSP eligibility, and the reverse.
    let mut open = base();
    open["access"] = json!("open");
    open["gate"] = json!("https://gate.example");
    let built = build_metadata(draft(open), &mut rng()).unwrap();
    assert!(validate_metadata(&built.bytes, &policy_for(built.nonce, built.mode, true)).is_ok());
    assert_eq!(
        validate_metadata(&built.bytes, &policy_for(built.nonce, built.mode, false)).unwrap_err(),
        MetadataError::Access(Access::Open)
    );
}

#[test]
fn each_document_rule_refuses() {
    let mut cases: Vec<(&str, Value)> = Vec::new();
    let mut push = |name, d: Value, f: &dyn Fn(&mut Value)| {
        let mut v = d;
        f(&mut v);
        cases.push((name, v));
    };
    push("unknown key", base(), &|v| v["extra"] = json!(1));
    push("unknown layout key", base(), &|v| {
        v["layout"]["note"] = json!("")
    });
    push("unknown option key", base(), &|v| {
        v["layout"]["options"][0]["note"] = json!("")
    });
    push("old questions key", base(), &|v| {
        v["questions"] = json!([]);
    });
    push("no layout", base(), &|v| {
        v.as_object_mut().unwrap().remove("layout");
    });
    push("empty title", base(), &|v| v["title"] = json!(""));
    push("long title", base(), &|v| {
        v["title"] = json!("x".repeat(121))
    });
    push("newline in title", base(), &|v| v["title"] = json!("a\nb"));
    push("C1 control", base(), &|v| {
        v["description"] = json!("a\u{85}b")
    });
    push("bidi override", base(), &|v| {
        v["layout"]["options"][0]["title"] = json!("\u{202E}x")
    });
    push("bidi isolate", base(), &|v| {
        v["description"] = json!("\u{2066}x")
    });
    push("long description", base(), &|v| {
        v["description"] = json!("x".repeat(4001))
    });
    push("long option title", base(), &|v| {
        v["layout"]["options"][0]["title"] = json!("x".repeat(121))
    });
    push("one option", single(1, false), &|_| {});
    push("thirteen options", single(13, false), &|_| {});
    push("one ranked option", ranked(1), &|_| {});
    push("thirteen ranked options", ranked(13), &|_| {});
    push("one statement", yesno(1), &|_| {});
    push("65 statements", yesno(65), &|_| {});
    push("long statement", yesno(2), &|v| {
        v["layout"]["statements"][0]["title"] = json!("x".repeat(201))
    });
    push("min above max", multiple(3, 3, 2), &|_| {});
    push("max above options", multiple(3, 1, 4), &|_| {});
    push("max zero", multiple(3, 0, 0), &|_| {});
    push("multiple without min", multiple(3, 1, 2), &|v| {
        v["layout"].as_object_mut().unwrap().remove("min");
    });
    push("blank on multiple", multiple(3, 1, 2), &|v| {
        v["layout"]["blank"] = json!(true)
    });
    push("min on single", base(), &|v| v["layout"]["min"] = json!(1));
    push("blank on ranked", ranked(3), &|v| {
        v["layout"]["blank"] = json!(false)
    });
    push("blank on yesno", yesno(3), &|v| {
        v["layout"]["blank"] = json!(true)
    });
    push("options on yesno", yesno(3), &|v| {
        v["layout"]["options"] = options(2)
    });
    push("unknown type", base(), &|v| {
        v["layout"]["type"] = json!("budget")
    });
    push("groupSize 0", base(), &|v| v["groupSize"] = json!(0));
    push("groupSize 65", base(), &|v| v["groupSize"] = json!(65));
    push("open without gate", base(), &|v| {
        v["access"] = json!("open")
    });
    push("gate on links", base(), &|v| {
        v["gate"] = json!("https://gate.example")
    });
    push("http gate", base(), &|v| {
        v["access"] = json!("open");
        v["gate"] = json!("ftp://gate.example");
    });
    push("negative min", multiple(3, 1, 2), &|v| {
        v["layout"]["min"] = json!(-1)
    });
    push("fractional max", multiple(3, 1, 2), &|v| {
        v["layout"]["max"] = json!(1.5)
    });
    for (name, v) in cases {
        assert!(
            parse_metadata(&doc_bytes(v)).is_err(),
            "{name} was accepted"
        );
    }
    // The bases pass, so each refusal above is its own rule's.
    for d in [base(), multiple(3, 0, 2), ranked(3), yesno(3)] {
        assert!(parse_metadata(&doc_bytes(d)).is_ok());
    }
    let mut hinted = yesno(8);
    hinted["groupSize"] = json!(4);
    let (doc, layout) = parse_metadata(&doc_bytes(hinted)).unwrap();
    assert_eq!((doc.group_size, layout.group_size), (Some(4), Some(4)));
}

/// AC12: versions 1 and 2 (the stock elections' documents) are refused, as is any version but
/// 3 and 4.
#[test]
fn version_salt_bytes_and_keys_are_strict() {
    for v in [0, 1, 2, 5] {
        assert_eq!(
            parse_metadata(&doc_bytes_v(base(), v)).unwrap_err(),
            MetadataError::Version(v)
        );
    }
    // An old document of the questions shape is refused whatever its version.
    let old = json!({"title": "Board", "description": "", "access": "links", "questions": [
        {"title": "Chair", "description": "", "type": "single", "options": options(2)}
    ]});
    for v in [1, 3] {
        assert!(matches!(
            parse_metadata(&doc_bytes_v(old.clone(), v)),
            Err(MetadataError::Json(_))
        ));
    }
    // Version 4 is a shard's description: without its group it is refused.
    assert_eq!(
        parse_metadata(&doc_bytes_v(base(), 4)).unwrap_err(),
        MetadataError::Field {
            path: "group".into(),
            reason: "is required in version 4"
        }
    );
    for salt in [
        "00112233445566778899AABBCCDDEEFF",
        "0011",
        "zz112233445566778899aabbccddeeff",
    ] {
        let mut v: Value = serde_json::from_slice(&doc_bytes(base())).unwrap();
        v["salt"] = json!(salt);
        assert!(
            parse_metadata(&serde_json::to_vec(&v).unwrap()).is_err(),
            "{salt}"
        );
    }
    let good = doc_bytes(base());
    // A repeated key, a non-object, bytes that are not UTF-8 and an oversized document.
    let text = String::from_utf8(good.clone()).unwrap();
    let repeated = text.replacen("\"title\":", "\"title\":\"a\",\"title\":", 1);
    assert!(matches!(
        parse_metadata(repeated.as_bytes()),
        Err(MetadataError::Json(_))
    ));
    let repeated = text.replacen("\"type\":", "\"type\":\"ranked\",\"type\":", 1);
    assert!(matches!(
        parse_metadata(repeated.as_bytes()),
        Err(MetadataError::Json(_))
    ));
    assert!(matches!(
        parse_metadata(b"[1]"),
        Err(MetadataError::Json(_))
    ));
    let mut bad = good.clone();
    bad.insert(10, 0xFF);
    assert_eq!(parse_metadata(&bad).unwrap_err(), MetadataError::NotUtf8);
    let big = vec![b' '; 32 * 1024 + 1];
    assert_eq!(parse_metadata(&big).unwrap_err(), MetadataError::TooLarge);
}

#[test]
fn gate_urls() {
    for ok in [
        "https://gate.example",
        "https://gate.example:8443/base",
        "http://gate.example",
        "http://localhost.example",
        "http://localhost:8095",
        "http://127.0.0.1",
        "http://[::1]:80/x",
    ] {
        assert!(gate_url_ok(ok), "{ok}");
    }
    for bad in [
        "ftp://gate.example",
        "https://",
        "https://user@gate.example",
        "https://gate.example/?q",
        "https://gate.example/#x",
        "https://gate example",
        "https://gate.example:x",
        "https://:8080",
    ] {
        assert!(!gate_url_ok(bad), "{bad}");
    }
}

fn layout_of(d: Value) -> Layout {
    build_metadata(draft(d), &mut rng()).unwrap().layout
}

#[test]
fn answers_encode_per_layout() {
    let single = layout_of(base());
    assert_eq!(encode_answers(&single, &[1]).unwrap(), [0, 1, 0]);
    // The blank option is the last field.
    assert_eq!(encode_answers(&single, &[2]).unwrap(), [0, 0, 1]);
    for a in [&[][..], &[0, 1], &[3]] {
        assert!(encode_answers(&single, a).is_err(), "{a:?}");
    }
    let multiple = layout_of(multiple(4, 0, 2));
    assert_eq!(encode_answers(&multiple, &[0, 2]).unwrap(), [1, 0, 1, 0]);
    // `min = 0`: choosing none is a ballot.
    assert_eq!(encode_answers(&multiple, &[]).unwrap(), [0; 4]);
    for a in [&[0, 1, 2][..], &[0, 0], &[4]] {
        assert!(encode_answers(&multiple, a).is_err(), "{a:?}");
    }
    let at_least = layout_of(self::multiple(4, 1, 4));
    assert!(encode_answers(&at_least, &[]).is_err());
    // Ranked: Z, X, Y gives Z 2 points, X 1, Y 0.
    let ranked = layout_of(ranked(3));
    assert_eq!(encode_answers(&ranked, &[2, 0, 1]).unwrap(), [1, 0, 2]);
    for a in [&[0, 1][..], &[0, 1, 1], &[0, 1, 3]] {
        assert!(encode_answers(&ranked, a).is_err(), "{a:?}");
    }
    // Yes/no: the approved statements, any number of them.
    let yesno = layout_of(yesno(4));
    assert_eq!(encode_answers(&yesno, &[3, 0]).unwrap(), [1, 0, 0, 1]);
    assert_eq!(encode_answers(&yesno, &[]).unwrap(), [0; 4]);
    assert_eq!(encode_answers(&yesno, &[0, 1, 2, 3]).unwrap(), [1; 4]);
    for a in [&[4][..], &[1, 1]] {
        assert!(encode_answers(&yesno, a).is_err(), "{a:?}");
    }
    // Every encoded ballot meets its layout's mode.
    for (l, a) in [
        (&single, &[2][..]),
        (&multiple, &[1, 3]),
        (&ranked, &[1, 2, 0]),
        (&yesno, &[2]),
    ] {
        let votes = encode_answers(l, a).unwrap();
        wardens_ballot::mode::check_ballot(&mode_of(l), &votes, 1, 1).unwrap();
    }
}

/// `l`'s ballots of `answers` summed and packed as the wardens publish the tally.
fn lane_tally(l: &Layout, policy: &StarkElectionParams, answers: &[&[u32]]) -> Vec<u64> {
    let p = policy.packing();
    let mut lanes = vec![0u64; usize::from(p.lanes)];
    for a in answers {
        let votes = encode_answers(l, a).unwrap();
        for (t, v) in lanes
            .iter_mut()
            .zip(p.pack(&policy.mode, &votes, 1).unwrap())
        {
            *t += v;
        }
    }
    lanes
}

fn policy_of(l: &Layout) -> StarkElectionParams {
    policy_for([1; 32], mode_of(l), false)
}

#[test]
fn an_honest_tally_reads_with_shares_points_and_approvals() {
    // Single: Ben, Ben, Ana, blank.
    let l = layout_of(base());
    let p = policy_of(&l);
    let r = decode_tally(&l, &p, &lane_tally(&l, &p, &[&[1], &[1], &[0], &[2]]), 4).unwrap();
    assert!(r.consistent && r.blank);
    assert_eq!(r.kind, LayoutKind::Single);
    let values: Vec<u64> = r.options.iter().map(|o| o.value).collect();
    assert_eq!(values, [1, 2, 1]);
    assert_eq!(r.options[1].share, Some(0.5));
    assert!(r.options.iter().all(|o| o.not_approved.is_none()));
    // Multiple: value / ballots.
    let l = layout_of(multiple(3, 0, 2));
    let p = policy_of(&l);
    let r = decode_tally(&l, &p, &lane_tally(&l, &p, &[&[0, 2], &[0], &[], &[1]]), 4).unwrap();
    assert!(r.consistent);
    assert_eq!(r.options[0].share, Some(0.5));
    // Ranked: points, never a share.
    let l = layout_of(ranked(3));
    let p = policy_of(&l);
    let r = decode_tally(&l, &p, &lane_tally(&l, &p, &[&[2, 0, 1], &[0, 1, 2]]), 2).unwrap();
    assert!(r.consistent);
    assert!(r.options.iter().all(|o| o.share.is_none()));
    assert_eq!(r.options.iter().map(|o| o.value).sum::<u64>(), 2 * 3);
    // Yes/no: approvals and "did not approve", which is counted ballots minus approvals.
    let l = layout_of(yesno(3));
    let p = policy_of(&l);
    let r = decode_tally(&l, &p, &lane_tally(&l, &p, &[&[0, 2], &[2], &[]]), 3).unwrap();
    assert!(r.consistent);
    let read: Vec<(u64, Option<u64>)> = r
        .options
        .iter()
        .map(|o| (o.value, o.not_approved))
        .collect();
    assert_eq!(read, [(1, Some(2)), (0, Some(3)), (2, Some(1))]);
    assert_eq!(r.options[2].share, Some(2.0 / 3.0));
}

#[test]
fn a_tally_that_breaks_the_rules_is_inconsistent() {
    // Fields as values, packed: the reading checks the sums the proofs make hold.
    let packed =
        |p: &StarkElectionParams, fields: &[u64]| p.packing().pack(&p.mode, fields, 1).unwrap();
    let cases: Vec<(&str, Value, Vec<u64>)> = vec![
        ("single sum", base(), vec![1, 0, 0]),
        ("single field above C", base(), vec![3, 0, 0]),
        ("multiple above max", multiple(3, 0, 1), vec![1, 1, 1]),
        ("multiple below min", multiple(3, 2, 2), vec![1, 0, 0]),
        ("ranked sum", ranked(3), vec![2, 2, 1]),
        ("ranked field above C(n-1)", ranked(3), vec![5, 0, 1]),
        ("yesno field above C", yesno(3), vec![3, 0, 0]),
    ];
    for (name, d, fields) in cases {
        let l = layout_of(d);
        let p = policy_of(&l);
        let r = decode_tally(&l, &p, &packed(&p, &fields), 2).unwrap();
        assert!(!r.consistent, "{name}");
        assert!(r.options.iter().all(|o| o.share.is_none()), "{name}");
        assert!(r.options.iter().all(|o| o.not_approved.is_none()), "{name}");
    }
    // A total of 0 shows no shares and is consistent with no ballot.
    let l = layout_of(base());
    let p = policy_of(&l);
    let zero = vec![0; usize::from(p.packing().lanes)];
    let r = decode_tally(&l, &p, &zero, 0).unwrap();
    assert!(r.consistent && r.options.iter().all(|o| o.share.is_none()));
    // Another lane count, bits above the slots, or another policy's layout are refused.
    assert!(matches!(
        decode_tally(&l, &p, &[0; 25], 0),
        Err(MetadataError::TallyLength { .. })
    ));
    let mut high = zero.clone();
    high[0] = 1 << 62;
    assert!(matches!(
        decode_tally(&l, &p, &high, 0),
        Err(MetadataError::Tally(_))
    ));
    let other = policy_of(&layout_of(yesno(5)));
    assert!(decode_tally(&l, &other, &zero, 0).is_err());
}

/// The `<kind>:<n>` names tools pick a layout by give the document layouts' modes.
#[test]
fn layout_specs_name_a_layout_and_its_mode() {
    let (_, l) = parse_metadata(&doc_bytes(yesno(8))).unwrap();
    assert_eq!(mode_of(&parse_layout_spec("yesno:8").unwrap()), mode_of(&l));
    let (_, l) = parse_metadata(&doc_bytes(ranked(5))).unwrap();
    assert_eq!(
        mode_of(&parse_layout_spec("ranked:5").unwrap()),
        mode_of(&l)
    );
    let (_, l) = parse_metadata(&doc_bytes(multiple(6, 0, 6))).unwrap();
    assert_eq!(
        mode_of(&parse_layout_spec("multiple:6").unwrap()),
        mode_of(&l)
    );
    let (_, l) = parse_metadata(&doc_bytes(single(4, false))).unwrap();
    assert_eq!(
        mode_of(&parse_layout_spec("single:4").unwrap()),
        mode_of(&l)
    );
    for bad in [
        "yesno",
        "yesno:1",
        "yesno:65",
        "single:13",
        "budget:3",
        "ranked:x",
        "",
    ] {
        assert!(parse_layout_spec(bad).is_err(), "{bad}");
    }
}

fn group_ref() -> Value {
    json!({"id": "ab".repeat(32), "shard": 2, "shards": 4, "attempt": 0})
}

/// A shard's description (`v: 4`, SPEC.md "Election groups"): built with its group, read back,
/// bound to the policy like any other, and its group named by `group_of`.
#[test]
fn v4_document_carries_its_group_and_binds_like_v3() {
    let mut d = base();
    d["group"] = group_ref();
    let built = build_metadata(draft(d), &mut ChaCha20Rng::seed_from_u64(3)).unwrap();
    let (doc, _) = parse_metadata(&built.bytes).unwrap();
    assert_eq!(doc.v, 4);
    assert_eq!(group_of(&doc), Some(([0xab; 32], 2, 4, 0)));
    let policy = policy_for(built.nonce, built.mode, false);
    assert!(validate_metadata(&built.bytes, &policy).is_ok());
    // Without a group the same draft is version 3 and names no group.
    let built = build_metadata(draft(base()), &mut ChaCha20Rng::seed_from_u64(3)).unwrap();
    let (doc, _) = parse_metadata(&built.bytes).unwrap();
    assert_eq!((doc.v, group_of(&doc)), (3, None));
}

#[test]
fn v4_refusals() {
    let v4 = || {
        let mut v: Value = serde_json::from_slice(&doc_bytes(base())).unwrap();
        v["v"] = json!(4);
        v["group"] = group_ref();
        v
    };
    assert!(parse_metadata(&serde_json::to_vec(&v4()).unwrap()).is_ok());
    type Edit = Box<dyn Fn(&mut Value)>;
    let cases: Vec<(&str, Edit)> = vec![
        ("group in v3", Box::new(|v| v["v"] = json!(3))),
        ("group in v2", Box::new(|v| v["v"] = json!(2))),
        (
            "upper-case id",
            Box::new(|v| v["group"]["id"] = json!("AB".repeat(32))),
        ),
        ("short id", Box::new(|v| v["group"]["id"] = json!("ab"))),
        ("0 shards", Box::new(|v| v["group"]["shards"] = json!(0))),
        (
            "1025 shards",
            Box::new(|v| v["group"]["shards"] = json!(1025)),
        ),
        (
            "shard = shards",
            Box::new(|v| v["group"]["shard"] = json!(4)),
        ),
        (
            "negative attempt",
            Box::new(|v| v["group"]["attempt"] = json!(-1)),
        ),
        (
            "attempt over u16",
            Box::new(|v| v["group"]["attempt"] = json!(65536)),
        ),
        (
            "missing attempt",
            Box::new(|v| {
                v["group"].as_object_mut().unwrap().remove("attempt");
            }),
        ),
        (
            "unknown group key",
            Box::new(|v| v["group"]["rule"] = json!(1)),
        ),
        (
            "group not an object",
            Box::new(|v| v["group"] = json!("ab")),
        ),
        (
            "open access",
            Box::new(|v| {
                v["access"] = json!("open");
                v["gate"] = json!("https://gate.example");
            }),
        ),
    ];
    for (name, edit) in cases {
        let mut v = v4();
        edit(&mut v);
        assert!(
            parse_metadata(&serde_json::to_vec(&v).unwrap()).is_err(),
            "{name} was accepted"
        );
    }
    // Repeated keys, at the top and inside the group.
    let text = serde_json::to_string(&v4()).unwrap();
    let twice = text.replacen("\"group\":", "\"group\":{},\"group\":", 1);
    assert!(matches!(
        parse_metadata(twice.as_bytes()),
        Err(MetadataError::Json(_))
    ));
    let twice = text.replacen("\"shard\":2", "\"shard\":2,\"shard\":1", 1);
    assert!(matches!(
        parse_metadata(twice.as_bytes()),
        Err(MetadataError::Json(_))
    ));
}
