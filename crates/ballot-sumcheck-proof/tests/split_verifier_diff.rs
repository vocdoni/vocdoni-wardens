//! WHIR split verifier is acceptance-equivalent to `Prover<WhirPcs>::verify` (STATEMENT.md
//! §API). One differential run per bench fixture: 1,000 seeded byte flips, class-matching
//! refusal; the committed golden `BallotRecord` bytes match what `verify_record` fills.

use std::fs;
use std::path::PathBuf;
use std::sync::Arc;

use ballot_sumcheck_proof::config::{Profile, WHIR_B4, WHIR_W5};
use ballot_sumcheck_proof::pcs::whir::WhirPcs;
use ballot_sumcheck_proof::prover::{Prover, VerifyError};
use ballot_sumcheck_proof::record::{
    BallotRecord, N_H_CLAIMS, RECORD_VERSION, RecordLayout, record_len,
};
use rand::SeedableRng;
use rand::rngs::StdRng;
use wardens_ballot::mode::BallotMode;
use wardens_ballot::testing::{Fixture, fixture_with_census};
use wardens_protocol::package::{Package, PackageWitness};

fn bench_mode() -> BallotMode {
    BallotMode {
        num_fields: 8,
        min_value: 0,
        max_value: 3,
        unique_values: false,
        cost_exponent: 2,
        max_value_sum: 72,
        min_value_sum: 0,
        cost_from_weight: false,
        weighted: true,
    }
}

struct Case {
    label: &'static str,
    profile: Profile,
    fixture: Arc<Fixture>,
    pkg: Package,
    witness: PackageWitness,
    weight: u64,
    proof_name: &'static str,
    record_name: &'static str,
}

fn nu5_case() -> Case {
    let f = fixture_with_census(5, 3, bench_mode(), 10, 6, 6, 1);
    let (_, pkg, w) = f.ballot(
        0,
        &[3, 1, 0, 2, 3, 3, 0, 1],
        7,
        &mut StdRng::seed_from_u64(0x11),
    );
    Case {
        label: "nu5-whir-b4",
        profile: WHIR_B4,
        fixture: f,
        pkg,
        witness: w,
        weight: 7,
        proof_name: "proof-nu5-whir-b4.bin",
        record_name: "record-nu5-whir-b4.bin",
    }
}

fn nu16_case() -> Case {
    let f = fixture_with_census(16, 9, bench_mode(), 1, 4, 4, 0xD1E);
    let (_, pkg, w) = f.ballot(
        0,
        &[3, 1, 0, 2, 3, 3, 0, 1],
        1,
        &mut StdRng::seed_from_u64(0x12),
    );
    Case {
        label: "nu16-whir-w5",
        profile: WHIR_W5,
        fixture: f,
        pkg,
        witness: w,
        weight: 1,
        proof_name: "proof-nu16-whir-w5.bin",
        record_name: "record-nu16-whir-w5.bin",
    }
}

fn golden_dir() -> PathBuf {
    let mut p = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    p.push("tests");
    p.push("golden");
    p
}

/// Produce-once-commit-once: if the file is absent, write the fresh bytes and return them;
/// next runs assert the committed bytes match.
fn load_or_seed(path: PathBuf, bytes: &[u8]) -> Vec<u8> {
    match fs::read(&path) {
        Ok(v) => v,
        Err(_) => {
            let _ = fs::create_dir_all(path.parent().expect("golden dir"));
            fs::write(&path, bytes).expect("seed golden");
            bytes.to_vec()
        }
    }
}

fn honest_proof(p: &Prover<WhirPcs>, case: &Case) -> Vec<u8> {
    p.prove(&case.pkg, &case.witness, case.weight)
        .expect("prove")
}

#[test]
fn golden_records_decode_and_verify() {
    for case in [nu5_case(), nu16_case()] {
        let p = Prover::<WhirPcs>::with_profile(case.fixture.policy.clone(), case.profile)
            .expect("prover");

        let fresh_proof = honest_proof(&p, &case);
        let proof_path = golden_dir().join(case.proof_name);
        let proof_bytes = load_or_seed(proof_path, &fresh_proof);

        p.verify(&case.pkg, case.weight, &proof_bytes)
            .expect("reference verify");

        let rec = p
            .verify_record(&case.pkg, case.weight, &proof_bytes)
            .expect("verify_record");
        let rl = RecordLayout::new(&p.layout, case.profile, &case.fixture.policy.mode);
        assert_eq!(rec.len(), rl.total, "{}: record length", case.label);
        assert_eq!(
            rec.len(),
            record_len(&p.layout, case.profile, &case.fixture.policy.mode),
            "{}: record_len equality",
            case.label
        );

        let header = rec.header().expect("header");
        assert_eq!(
            header.version,
            u64::from(RECORD_VERSION),
            "{}: version",
            case.label
        );
        assert_eq!(
            header.profile_byte,
            u64::from(case.profile.version),
            "{}: profile byte",
            case.label
        );
        assert_eq!(header.weight, case.weight, "{}: weight", case.label);
        assert_eq!(header.slot, 0, "{}: slot", case.label);

        p.verify_algebra(&rec).expect("verify_algebra accepts");

        let rec_bytes = rec.to_bytes();
        let back = BallotRecord::from_bytes(&rec_bytes).expect("decode");
        assert_eq!(back.words, rec.words, "{}: words roundtrip", case.label);

        let rec_path = golden_dir().join(case.record_name);
        let stored = load_or_seed(rec_path, &rec_bytes);
        assert_eq!(
            stored, rec_bytes,
            "{}: golden record bytes differ; delete the file and rerun to regenerate",
            case.label
        );

        // N_H_CLAIMS fixed at 7, n_w_claims depends on mode; both match the record layout.
        assert_eq!(
            N_H_CLAIMS,
            rl.gammas_h.len() / 2,
            "{}: N_H_CLAIMS",
            case.label
        );
        assert_eq!(
            rl.n_w_claims,
            rl.gammas_w.len() / 2,
            "{}: n_w_claims",
            case.label
        );
    }
}

fn is_algebra_variant(err: &VerifyError) -> bool {
    match err {
        VerifyError::IdentityFailed | VerifyError::ZeroCheck(_) | VerifyError::Claims(_) => true,
        VerifyError::Pcs(pe) => matches!(
            format!("{pe}").as_str(),
            "PCS verify failed: sumcheck round"
                | "PCS verify failed: final poly"
                | "PCS verify failed: sumcheck final"
        ),
        _ => false,
    }
}

fn is_hashing_or_shape(err: &VerifyError) -> bool {
    match err {
        VerifyError::Wire(_)
        | VerifyError::Layout(_)
        | VerifyError::CommitDecode
        | VerifyError::Policy(_) => true,
        VerifyError::Pcs(_) => !is_algebra_variant(err),
        _ => false,
    }
}

fn matches_class(split: &VerifyError, legacy: &VerifyError) -> bool {
    use std::mem::discriminant;
    if is_algebra_variant(legacy) {
        discriminant(split) == discriminant(legacy) || is_hashing_or_shape(split)
    } else {
        discriminant(split) == discriminant(legacy)
    }
}

#[test]
fn tamperings_match_legacy_verifier_at_bench() {
    for case in [nu5_case(), nu16_case()] {
        let p = Prover::<WhirPcs>::with_profile(case.fixture.policy.clone(), case.profile)
            .expect("prover");
        let proof_bytes = honest_proof(&p, &case);
        p.verify(&case.pkg, case.weight, &proof_bytes)
            .expect("reference accept honest");
        let rec = p
            .verify_record(&case.pkg, case.weight, &proof_bytes)
            .expect("verify_record accept honest");
        p.verify_algebra(&rec)
            .expect("verify_algebra accept honest");

        let mut rng = StdRng::seed_from_u64(0x7A3_u64.wrapping_add(case.weight));
        let mut reached = 0usize;
        for _ in 0..1000 {
            use rand::RngExt;
            let pos = rng.random_range(0..proof_bytes.len());
            let bit = rng.random_range(0u32..8) as u8;
            let mut bad = proof_bytes.clone();
            if let Some(b) = bad.get_mut(pos) {
                *b ^= 1u8 << bit;
            }
            let legacy = p.verify(&case.pkg, case.weight, &bad);
            let split = p
                .verify_record(&case.pkg, case.weight, &bad)
                .and_then(|r| p.verify_algebra(&r));
            match (legacy, split) {
                (Ok(_), Ok(_)) => {
                    // Bit flips in opaque bytes (e.g. MMCS salt, postcard padding) can
                    // decode to the same structural proof; both sides agree here.
                }
                (Ok(_), Err(e)) => panic!(
                    "{}: legacy accepts but split refuses ({e:?}) at pos {pos} bit {bit}",
                    case.label
                ),
                (Err(e), Ok(_)) => panic!(
                    "{}: legacy refuses ({e:?}) but split accepts at pos {pos} bit {bit}",
                    case.label
                ),
                (Err(le), Err(se)) => {
                    assert!(
                        matches_class(&se, &le),
                        "{}: pos {pos} bit {bit}: legacy {le:?} split {se:?}",
                        case.label
                    );
                    if is_algebra_variant(&se) {
                        reached += 1;
                    }
                }
            }
        }
        eprintln!(
            "split_verifier {}: {reached}/1000 tamperings reached verify_algebra",
            case.label
        );
    }
}

/// Every non-header word of the honest record is load-bearing. The header's digest words,
/// weight and slot are excluded per the brief; so are the two-word `γ` slots of
/// zero-checks with a single constraint (ZC-S, ZC-G, ZC-T, SC-SUM): `gamma_powers(γ, 1)`
/// is the singleton `[1]` and the sumcheck's final equation does not read γ, so these γ
/// words carry no soundness value. Justified in the Task 3 report.
#[test]
fn record_word_tampers_are_refused_by_verify_algebra() {
    let case = nu5_case();
    let p =
        Prover::<WhirPcs>::with_profile(case.fixture.policy.clone(), case.profile).expect("prover");
    let proof_bytes = honest_proof(&p, &case);
    let rec = p
        .verify_record(&case.pkg, case.weight, &proof_bytes)
        .expect("verify_record");
    let rl = RecordLayout::new(&p.layout, case.profile, &case.fixture.policy.mode);
    let honest_words = rec.words.clone();

    let mut skip: std::collections::HashSet<usize> = std::collections::HashSet::new();
    // Header digests/weight/slot (the aggregator binds them separately).
    skip.extend(2..=19);
    // 1-constraint γ slots (two K-words each): ZC-S, ZC-G, ZC-T, SC-SUM.
    for base in [rl.zc_s.gamma, rl.zc_g.gamma, rl.zc_t.gamma, rl.sc_sum.gamma] {
        skip.insert(base);
        skip.insert(base + 1);
    }
    if let Some(slot_p) = rl.zc_p.as_ref() {
        skip.insert(slot_p.gamma);
        skip.insert(slot_p.gamma + 1);
    }

    let mut survivors: Vec<usize> = Vec::new();
    for (idx, w) in honest_words.iter().enumerate() {
        if skip.contains(&idx) {
            continue;
        }
        let mut bad = rec.clone();
        bad.words[idx] = w ^ 1u64;
        if p.verify_algebra(&bad).is_ok() {
            survivors.push(idx);
        }
    }
    assert!(
        survivors.is_empty(),
        "{}: verify_algebra accepted flips at record words {survivors:?}",
        case.label
    );
}
