//! Election descriptions: building, the binding to the params, every refusal of the document
//! rules, the ballot layout and encoding per question type, and the tally sum checks.
use rand::SeedableRng;
use rand::rngs::ChaCha20Rng;
use serde_json::{Value, json};
use wardens_crypto::{P, UserSigningKey};
use wardens_protocol::credential::CspPublicKey;
use wardens_protocol::params::{ElectionParams, Eligibility, PARAMS_VERSION, compute_election_id};
use wardens_sdk::metadata::{
    Access, MetadataDraft, MetadataError, QuestionType, build_metadata, decode_tally,
    encode_answers, gate_url_ok, group_of, metadata_nonce, parse_metadata, validate_metadata,
};

fn draft(v: Value) -> MetadataDraft {
    serde_json::from_value(v).unwrap()
}

fn base() -> Value {
    json!({
        "title": "Board 2027",
        "description": "Pick the board.\nTwo questions.",
        "questions": [
            {"title": "Chair", "description": "", "type": "single",
             "options": [{"title": "Ana", "description": "Ops"}, {"title": "Ben", "description": ""}],
             "blank": true},
            {"title": "Projects", "description": "", "type": "multiple",
             "options": [{"title": "A", "description": ""}, {"title": "B", "description": ""},
                         {"title": "C", "description": ""}], "min": 1, "max": 2},
            {"title": "Order", "description": "", "type": "ranked",
             "options": [{"title": "X", "description": ""}, {"title": "Y", "description": ""},
                         {"title": "Z", "description": ""}]}
        ],
        "access": "links"
    })
}

fn params_for(nonce: [u8; 32], num_fields: u8, max_value: u64, csp: bool) -> ElectionParams {
    let pk = UserSigningKey::from_seed(&[7; 32])
        .public_key()
        .as_bytes()
        .to_vec();
    ElectionParams {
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
        flags: 0,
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
        ballot_rules: [0; 32],
        committee: vec![[2; 32], [3; 32], [4; 32]],
    }
}

fn rng() -> ChaCha20Rng {
    ChaCha20Rng::seed_from_u64(1)
}

/// Raw document bytes with a fixed salt, for the refusal cases.
fn doc_bytes(mut v: Value) -> Vec<u8> {
    let m = v.as_object_mut().unwrap();
    m.insert("v".into(), json!(1));
    m.insert("salt".into(), json!("00112233445566778899aabbccddeeff"));
    serde_json::to_vec(&v).unwrap()
}

#[test]
fn a_built_document_validates_against_its_params() {
    let built = build_metadata(draft(base()), &mut rng()).unwrap();
    assert_eq!(built.nonce, metadata_nonce(&built.bytes));
    // 2 + blank, 3, 3 options; ranked of 3 gives the largest value 2.
    assert_eq!(built.layout.num_fields, 9);
    assert_eq!(built.layout.max_value, 2);
    let params = params_for(built.nonce, 9, 2, false);
    let (doc, layout) = validate_metadata(&built.bytes, &params).unwrap();
    assert_eq!(layout, built.layout);
    assert_eq!(doc.v, 1);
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

#[test]
fn validation_ties_the_document_to_the_params() {
    let built = build_metadata(draft(base()), &mut rng()).unwrap();
    let ok = params_for(built.nonce, 9, 2, false);
    assert!(validate_metadata(&built.bytes, &ok).is_ok());
    let cases = [
        (
            params_for([0; 32], 9, 2, false),
            MetadataError::NonceMismatch,
        ),
        (
            params_for(built.nonce, 8, 2, false),
            MetadataError::NumFields { got: 9, params: 8 },
        ),
        (
            params_for(built.nonce, 9, 1, false),
            MetadataError::MaxValue { got: 2, params: 1 },
        ),
        (
            params_for(built.nonce, 9, 2, true),
            MetadataError::Access(Access::Links),
        ),
    ];
    for (params, want) in cases {
        assert_eq!(validate_metadata(&built.bytes, &params).unwrap_err(), want);
    }
    // Open access needs CSP eligibility, and the reverse.
    let mut open = base();
    open["access"] = json!("open");
    open["gate"] = json!("https://gate.example");
    let built = build_metadata(draft(open), &mut rng()).unwrap();
    assert!(validate_metadata(&built.bytes, &params_for(built.nonce, 9, 2, true)).is_ok());
    assert_eq!(
        validate_metadata(&built.bytes, &params_for(built.nonce, 9, 2, false)).unwrap_err(),
        MetadataError::Access(Access::Open)
    );
}

#[test]
fn each_document_rule_refuses() {
    let mut cases: Vec<(&str, Value)> = Vec::new();
    let mut push = |name, f: &dyn Fn(&mut Value)| {
        let mut v = base();
        f(&mut v);
        cases.push((name, v));
    };
    push("unknown key", &|v| v["extra"] = json!(1));
    push("unknown question key", &|v| {
        v["questions"][0]["note"] = json!("")
    });
    push("empty title", &|v| v["title"] = json!(""));
    push("long title", &|v| v["title"] = json!("x".repeat(121)));
    push("newline in title", &|v| v["title"] = json!("a\nb"));
    push("C1 control", &|v| v["description"] = json!("a\u{85}b"));
    push("bidi override", &|v| {
        v["questions"][0]["options"][0]["title"] = json!("\u{202E}x")
    });
    push("bidi isolate", &|v| v["description"] = json!("\u{2066}x"));
    push("long description", &|v| {
        v["description"] = json!("x".repeat(4001))
    });
    push("no questions", &|v| v["questions"] = json!([]));
    push("nine questions", &|v| {
        let q = v["questions"][0].clone();
        v["questions"] = json!(vec![q; 9]);
    });
    push("one option", &|v| {
        v["questions"][0]["options"] = json!([{"title": "A", "description": ""}])
    });
    push("thirteen options", &|v| {
        v["questions"][1]["options"] = json!(vec![json!({"title": "A", "description": ""}); 13])
    });
    push("min above max", &|v| {
        v["questions"][1]["min"] = json!(3);
        v["questions"][1]["max"] = json!(2);
    });
    push("max above options", &|v| {
        v["questions"][1]["max"] = json!(4)
    });
    push("min zero", &|v| v["questions"][1]["min"] = json!(0));
    push("min on single", &|v| v["questions"][0]["min"] = json!(1));
    push("max on ranked", &|v| v["questions"][2]["max"] = json!(1));
    push("blank on ranked", &|v| {
        v["questions"][2]["blank"] = json!(false)
    });
    push("unknown type", &|v| {
        v["questions"][0]["type"] = json!("budget")
    });
    push("open without gate", &|v| v["access"] = json!("open"));
    push("gate on links", &|v| {
        v["gate"] = json!("https://gate.example")
    });
    push("http gate", &|v| {
        v["access"] = json!("open");
        v["gate"] = json!("ftp://gate.example");
    });
    push("over 64 fields", &|v| {
        let q = json!({"title": "Q", "description": "", "type": "multiple",
            "options": vec![json!({"title": "A", "description": ""}); 12], "blank": true});
        v["questions"] = json!(vec![q; 5]);
    });
    push("negative min", &|v| v["questions"][1]["min"] = json!(-1));
    push("fractional max", &|v| v["questions"][1]["max"] = json!(1.5));
    for (name, v) in cases {
        assert!(
            parse_metadata(&doc_bytes(v)).is_err(),
            "{name} was accepted"
        );
    }
    // The same base passes, so each refusal above is its own rule's.
    assert!(parse_metadata(&doc_bytes(base())).is_ok());
}

#[test]
fn version_salt_bytes_and_keys_are_strict() {
    let mut v3: Value = serde_json::from_slice(&doc_bytes(base())).unwrap();
    v3["v"] = json!(3);
    assert_eq!(
        parse_metadata(&serde_json::to_vec(&v3).unwrap()).unwrap_err(),
        MetadataError::Version(3)
    );
    // Version 2 is a shard's description: without its group it is refused.
    let mut v2: Value = serde_json::from_slice(&doc_bytes(base())).unwrap();
    v2["v"] = json!(2);
    assert_eq!(
        parse_metadata(&serde_json::to_vec(&v2).unwrap()).unwrap_err(),
        MetadataError::Field {
            path: "group".into(),
            reason: "is required in version 2"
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

#[test]
fn answers_encode_per_question_type() {
    let built = build_metadata(draft(base()), &mut rng()).unwrap();
    let l = &built.layout;
    // Chair: Ben; Projects: A and C; Order: Z, X, Y.
    let votes = encode_answers(l, &[vec![1], vec![0, 2], vec![2, 0, 1]]).unwrap();
    assert_eq!(votes, [0, 1, 0, 1, 0, 1, 1, 0, 2]);
    // Blank on the single question.
    let votes = encode_answers(l, &[vec![2], vec![1], vec![0, 1, 2]]).unwrap();
    assert_eq!(votes, [0, 0, 1, 0, 1, 0, 2, 1, 0]);
    let refused: [&[Vec<u32>]; 8] = [
        &[vec![1], vec![0]],
        &[vec![0, 1], vec![0], vec![0, 1, 2]],
        &[vec![], vec![0], vec![0, 1, 2]],
        &[vec![3], vec![0], vec![0, 1, 2]],
        &[vec![0], vec![0, 1, 2], vec![0, 1, 2]],
        &[vec![0], vec![0, 0], vec![0, 1, 2]],
        &[vec![0], vec![0], vec![0, 1]],
        &[vec![0], vec![0], vec![0, 1, 1]],
    ];
    for a in refused {
        assert!(encode_answers(l, a).is_err(), "{a:?}");
    }
}

#[test]
fn the_blank_option_of_a_multiple_question_goes_alone() {
    let mut v = base();
    v["questions"][1]["blank"] = json!(true);
    let built = build_metadata(draft(v), &mut rng()).unwrap();
    let l = &built.layout;
    let votes = encode_answers(l, &[vec![0], vec![3], vec![0, 1, 2]]).unwrap();
    assert_eq!(&votes[3..7], &[0, 0, 0, 1]);
    assert!(encode_answers(l, &[vec![0], vec![0, 3], vec![0, 1, 2]]).is_err());
}

fn layout_and_params() -> (wardens_sdk::metadata::Layout, ElectionParams) {
    let built = build_metadata(draft(base()), &mut rng()).unwrap();
    let params = params_for(built.nonce, 9, 2, false);
    (built.layout, params)
}

#[test]
fn an_honest_tally_reads_with_shares_and_points() {
    let (l, params) = layout_and_params();
    // Four ballots: [Ben | A,C | Z,X,Y] x2, [Ana | B | X,Y,Z], [blank | A,B | Y,Z,X].
    let mut tally = vec![0u64; 9];
    for a in [
        [vec![1], vec![0, 2], vec![2, 0, 1]],
        [vec![1], vec![0, 2], vec![2, 0, 1]],
        [vec![0], vec![1], vec![0, 1, 2]],
        [vec![2], vec![0, 1], vec![1, 2, 0]],
    ] {
        for (t, v) in tally.iter_mut().zip(encode_answers(&l, &a).unwrap()) {
            *t += v;
        }
    }
    let r = decode_tally(&l, &params, &tally, 4).unwrap();
    assert!(r.iter().all(|q| q.consistent));
    assert_eq!(r[0].kind, QuestionType::Single);
    assert_eq!(
        r[0].options.iter().map(|o| o.value).collect::<Vec<_>>(),
        [1, 2, 1]
    );
    assert_eq!(r[0].options[1].share, Some(0.5));
    // Multiple: value / ballots.
    assert_eq!(r[1].options[0].share, Some(0.75));
    // Ranked: points, never a share.
    assert!(r[2].options.iter().all(|o| o.share.is_none()));
    assert_eq!(r[2].options.iter().map(|o| o.value).sum::<u64>(), 4 * 3);
}

#[test]
fn a_tally_that_breaks_the_rules_is_inconsistent() {
    let (l, params) = layout_and_params();
    // Two ballots: [Ana | A | X,Y,Z] and [Ben | B | Y,X,Z].
    let honest = [1u64, 1, 0, 1, 1, 0, 3, 3, 0];
    assert!(
        decode_tally(&l, &params, &honest, 2)
            .unwrap()
            .iter()
            .all(|q| q.consistent)
    );
    let cases: [(&str, [u64; 9], usize); 7] = [
        ("multiple field above C", [1, 1, 0, 3, 0, 0, 3, 3, 0], 1),
        ("single sum", [1, 0, 0, 1, 1, 0, 3, 3, 0], 0),
        ("field near p", [P - 1, 3, 0, 1, 1, 0, 3, 3, 0], 0),
        ("multiple above max", [1, 1, 0, 2, 2, 1, 3, 3, 0], 1),
        ("multiple below min", [1, 1, 0, 1, 0, 0, 3, 3, 0], 1),
        ("ranked sum", [1, 1, 0, 1, 1, 0, 3, 3, 1], 2),
        ("ranked field above C(n-1)", [1, 1, 0, 1, 1, 0, 5, 1, 0], 2),
    ];
    for (name, tally, q) in cases {
        let r = decode_tally(&l, &params, &tally, 2).unwrap();
        assert!(!r[q].consistent, "{name}");
        assert!(r[q].options.iter().all(|o| o.share.is_none()), "{name}");
    }
    // A question whose total is 0 shows no shares and is consistent with no ballot.
    let r = decode_tally(&l, &params, &[0; 9], 0).unwrap();
    assert!(
        r.iter()
            .all(|q| q.consistent && q.options.iter().all(|o| o.share.is_none()))
    );
    assert!(decode_tally(&l, &params, &[0; 8], 0).is_err());
}

fn group_ref() -> Value {
    json!({"id": "ab".repeat(32), "shard": 2, "shards": 4, "attempt": 0})
}

/// A shard's description (`v: 2`, SPEC.md "Election groups"): built with its group, read back,
/// bound to the params like any other, and its group named by `group_of`.
#[test]
fn v2_document_carries_its_group_and_binds_like_v1() {
    let mut d = base();
    d["group"] = group_ref();
    let built = build_metadata(draft(d), &mut ChaCha20Rng::seed_from_u64(3)).unwrap();
    let (doc, _) = parse_metadata(&built.bytes).unwrap();
    assert_eq!(doc.v, 2);
    assert_eq!(group_of(&doc), Some(([0xab; 32], 2, 4, 0)));
    let params = params_for(built.nonce, 9, 2, false);
    assert!(validate_metadata(&built.bytes, &params).is_ok());
    // Without a group the same draft is version 1 and names no group.
    let built = build_metadata(draft(base()), &mut ChaCha20Rng::seed_from_u64(3)).unwrap();
    let (doc, _) = parse_metadata(&built.bytes).unwrap();
    assert_eq!((doc.v, group_of(&doc)), (1, None));
}

#[test]
fn v2_refusals() {
    let v2 = || {
        let mut v: Value = serde_json::from_slice(&doc_bytes(base())).unwrap();
        v["v"] = json!(2);
        v["group"] = group_ref();
        v
    };
    assert!(parse_metadata(&serde_json::to_vec(&v2()).unwrap()).is_ok());
    type Edit = Box<dyn Fn(&mut Value)>;
    let cases: Vec<(&str, Edit)> = vec![
        ("group in v1", Box::new(|v| v["v"] = json!(1))),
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
        let mut v = v2();
        edit(&mut v);
        assert!(
            parse_metadata(&serde_json::to_vec(&v).unwrap()).is_err(),
            "{name} was accepted"
        );
    }
    // Repeated keys, at the top and inside the group.
    let text = serde_json::to_string(&v2()).unwrap();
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
