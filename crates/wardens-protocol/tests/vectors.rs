//! AC-U4: committed test vectors for every row of the D3 hash and signature tables, generated
//! from fixed seeds with a deterministic RNG. Regenerate with
//! `WARDENS_REGEN_VECTORS=1 cargo test -p wardens-protocol --test vectors`.
use rand::SeedableRng;
use rand::rngs::ChaCha20Rng;
use wardens_crypto::lattice::{Matrix, OpeningSum};
use wardens_crypto::{
    KemDecapsKey, KemSeed, UserSigningKey, WardenSigningKey, ballot_ctx, h, signing_message,
};
use wardens_protocol::batch::*;
use wardens_protocol::body::{body_bytes, body_hash};
use wardens_protocol::ceremony::*;
use wardens_protocol::credential::{CspPublicKey, credential_tuple};
use wardens_protocol::freeze::{Freeze, FreezeAck, counted_set_digest, freeze_ack_body};
use wardens_protocol::package::*;
use wardens_protocol::params::Eligibility;
use wardens_protocol::params::*;
use wardens_protocol::proofs::{ProofsTree, leaf};
use wardens_protocol::session::*;
use wardens_protocol::tally::*;

const PATH: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/vectors/d3_v1.txt");

struct Out(Vec<String>);
impl Out {
    fn put(&mut self, name: &str, bytes: &[u8]) {
        self.0.push(format!("{name} {}", hex::encode(bytes)));
    }
    fn sig(&mut self, tag: &str, body: &[u8], sig: &[u8]) {
        self.put(&format!("sig.{tag}.message"), &signing_message(tag, body));
        self.put(
            &format!("sig.{tag}.sig_blake3"),
            blake3::hash(sig).as_bytes(),
        );
    }
}

fn generate() -> String {
    let mut rng = ChaCha20Rng::seed_from_u64(0x005E_EDD3);
    let wardens: Vec<WardenSigningKey> = (0..3)
        .map(|_| WardenSigningKey::generate(&mut rng))
        .collect();
    let trusted = TrustedWardens::from_public_keys(wardens.iter().map(|w| w.public_key())).unwrap();
    let organizer = UserSigningKey::from_seed(&[1; 32]);
    let voters = [
        UserSigningKey::from_seed(&[2; 32]),
        UserSigningKey::from_seed(&[3; 32]),
    ];
    let mut census: Vec<_> = voters
        .iter()
        .map(|v| CensusEntry::unit(voter_id(v.public_key().as_bytes())))
        .collect();
    census.sort_unstable();
    let organizer_pk = organizer.public_key().as_bytes().to_vec();
    let organizer_nonce = [0x42; 32];
    let params = ElectionParams {
        version: PARAMS_VERSION,
        election_id: compute_election_id(&organizer_pk, &organizer_nonce),
        organizer_nonce,
        nu: 3,
        theta: 2,
        quorum_q: 2,
        num_fields: 2,
        max_value: 10,
        start: 1_000,
        end: 2_000,
        flags: FLAG_VERIFIED,
        organizer_pk,
        eligibility: Eligibility::Census {
            root: census_root(&census).unwrap(),
            size: 2,
        },
        ballot_rules: [0x52; 32],
        committee: wardens.iter().map(|w| warden_id(&w.public_key())).collect(),
    };
    params.validate(&trusted, None).unwrap();
    let eid = params.election_id;
    let seeds: Vec<KemSeed> = (0..3).map(|_| KemSeed::generate(&mut rng)).collect();
    let keys: Vec<WardenElectionKey> = (0..3u8)
        .map(|i| {
            WardenElectionKey::create(
                &params,
                i + 1,
                &seeds[usize::from(i)],
                &wardens[usize::from(i)],
                &mut rng,
            )
            .unwrap()
        })
        .collect();
    let key_set = ElectionKeySet {
        params: params.clone(),
        keys: keys.clone(),
    };
    let vks = key_set.verify(&trusted, None).unwrap();
    let vid = voter_id(voters[0].public_key().as_bytes());
    let matrix = Matrix::for_election(&eid).unwrap();
    let package =
        build_package(&vks, &matrix, &vid, 1, vks.params.start, &[4, 9], &mut rng).unwrap();
    let parsed = parse_full_package(&params, &package).unwrap();
    let public = parsed.package.to_bytes();
    let pd = pkg_digest(&public);
    let env = BallotEnvelope::sign(&params, package.clone(), &voters[0], &mut rng).unwrap();
    let d_b = batch_digest(&eid, &[pd]);
    let head0 = log_head_next(&vks.genesis, 0, &d_b);
    let ack = CustodyAck::create(eid, 0, vks.genesis, d_b, 1, 1, &wardens[0], &mut rng).unwrap();
    let challenge = [0x5A; 32];
    let (_, session_sig) = answer_challenge(&challenge, &wardens[0], &mut rng).unwrap();
    let set = ExclusionSet::from_digests(eid, head0, [pd]);
    let abstain =
        Abstain::create(eid, 2, head0, set.exclusion_digest, &wardens[1], &mut rng).unwrap();
    let dk1 = KemDecapsKey::from_seed(&seeds[0]);
    let opening = check_full_share(&params, &matrix, 1, &dk1, &parsed).unwrap();
    let mut sum = OpeningSum::new(2);
    sum.add(&opening).unwrap();
    let logged = LoggedPackage {
        batch_no: 0,
        position: 0,
        voter_id: vid,
        digest: pd,
        cast_at: parsed.cast_at,
    };
    let counted = counted_set_digest(&eid, &[logged]);
    let partial = PartialResult::create(
        eid,
        1,
        head0,
        set.exclusion_digest,
        counted,
        &sum,
        &wardens[0],
        &mut rng,
    )
    .unwrap();
    let create_sig = sign_create(&params, &organizer, &mut rng).unwrap();
    let close = sign_close(&eid, params.start, &organizer, &mut rng).unwrap();

    let mut o = Out(vec![
        "# D3 test vectors v1 (nu=3, theta=2, q=2, nf=2, params v5, package v8). name hex".into(),
    ]);
    // Hash table rows.
    o.put("canonical_params", &params.canonical());
    o.put("election_id", &eid);
    o.put("params_digest", &vks.params_digest);
    o.put("warden_id.1", &params.committee[0]);
    o.put("voter_id.0", &vid);
    o.put("census_root", &census_root(&census).unwrap());
    o.put("g.1", &keys[0].g);
    let mut c1 = Vec::new();
    parsed.commitments[0].write(&mut c1);
    o.put("commitment.1", &c1);
    o.put("package", &package);
    o.put("kem_ct.1", &parsed.package.cds[0]);
    o.put("package_public", &public);
    o.put("pkg_digest", &pd);
    o.put("batch_digest", &d_b);
    o.put("key_set_digest", &vks.key_set_digest);
    o.put("log_head_genesis", &vks.genesis);
    o.put("log_head_0", &head0);
    o.put("exclusion_digest", &set.exclusion_digest);
    o.put("counted_set_digest", &counted);
    o.put(
        "partial_sums.1",
        &sum.s()
            .iter()
            .flat_map(|s| s.to_le_bytes())
            .collect::<Vec<u8>>(),
    );
    o.put(
        "partial_randomness_digest.1",
        &h("aggregate-randomness", &[&partial.randomness]),
    );
    // Signature table rows (message bytes M, plus a digest of the hedged signature).
    o.sig("organizer-request/create", &params.canonical(), &create_sig);
    o.sig(
        "organizer-request/close-at",
        &close_body(&eid, params.start),
        &close.sig,
    );
    o.sig("ballot", &pd, &env.voter_sig);
    o.sig(
        "session",
        &session_body(&challenge, &params.committee[0]),
        &session_sig,
    );
    o.sig(
        "key-ceremony",
        &key_ceremony_body(&eid, &vks.params_digest, 1, &keys[0].ek, &keys[0].g),
        &keys[0].sig,
    );
    o.sig("ack", &ack_body(&eid, 0, &vks.genesis, &d_b, 1), &ack.sig);
    o.sig(
        "abstain",
        &abstain_body(&eid, 2, &head0, &set.exclusion_digest),
        &abstain.sig,
    );
    o.sig(
        "partial-aggregate",
        &partial_body(
            &eid,
            1,
            &head0,
            &set.exclusion_digest,
            &counted,
            sum.s(),
            &partial.randomness,
        ),
        &partial.sig,
    );
    let csp = UserSigningKey::from_seed(&[4; 32]);
    let tuple = credential_tuple(&eid, &vid, 1);
    let csp_sig = csp
        .sign(
            wardens_protocol::tags::sig::CSP_CREDENTIAL,
            &tuple,
            &mut rng,
        )
        .unwrap();
    o.sig("csp-credential", &tuple, &csp_sig);
    let mut sums = CommitmentSums::new(&params);
    sums.add(&parsed).unwrap();
    // The protocol 12 freeze, which wardens no longer create: signed here directly.
    let legacy = Freeze {
        election_id: eid,
        batch_count: 1,
        manifest_head: head0,
        exclusion_digest: set.exclusion_digest,
        counted_set_digest: counted,
        sums_digest: sums.digest(&eid),
        proofs_root: None,
    };
    let legacy_body = freeze_ack_body(&legacy, 1);
    let legacy_ack = FreezeAck {
        freeze: legacy.clone(),
        index: 1,
        sig: wardens[0]
            .sign("freeze-ack-sums", &legacy_body, &mut rng)
            .unwrap(),
    };
    o.put("commitment_sums_digest", &legacy.sums_digest);
    o.sig("freeze-ack-sums", &legacy_body, &legacy_ack.sig);
    // Protocol 13: the body address of the envelope (public form, a stand-in proof) and the
    // proofs root, over the counted package and over three fixed leaves.
    let public_env = BallotEnvelope {
        package: public.clone(),
        validity_proof: Some(vec![0xB5; 64]),
        ..env.clone()
    };
    let body = body_bytes(&public_env).unwrap();
    let bh = body_hash(&body);
    o.put("body", &body);
    o.put("body_hash", &bh);
    o.put("proofs_leaf", &leaf(&pd, &bh));
    let three = ProofsTree::new((1..=3u8).map(|i| ([i; 32], [i + 0x10; 32])));
    o.put("proofs_root_3", &three.root());
    let freeze = Freeze {
        proofs_root: Some(ProofsTree::new([(pd, bh)]).root()),
        ..legacy.clone()
    };
    let freeze_ack = FreezeAck::create(freeze.clone(), 1, &wardens[0], &mut rng).unwrap();
    o.sig(
        "freeze-ack-proofs",
        &freeze_ack_body(&freeze, 1),
        &freeze_ack.sig,
    );

    // Every generated signature verifies.
    params.verify_create_sig(&create_sig).unwrap();
    params.verify_close(&close, Some(params.start)).unwrap();
    verify_session(
        &challenge,
        wardens[0].public_key().as_bytes(),
        &session_sig,
        &trusted,
    )
    .unwrap();
    ack.verify(&params, &trusted).unwrap();
    abstain.verify(&params, &trusted).unwrap();
    partial.verify(&params, &trusted).unwrap();
    legacy_ack.verify(&params, &trusted).unwrap();
    freeze_ack.verify(&params, &trusted).unwrap();
    CspPublicKey::from_user_key(&csp.public_key())
        .verify(&eid, &vid, 1, &csp_sig)
        .unwrap();
    o.0.push(String::new());
    o.0.join("\n")
}

#[test]
fn d3_vectors_match_committed_file() {
    let got = generate();
    if std::env::var_os("WARDENS_REGEN_VECTORS").is_some() {
        std::fs::write(PATH, &got).unwrap();
        return;
    }
    let want =
        std::fs::read_to_string(PATH).expect("missing vectors; run with WARDENS_REGEN_VECTORS=1");
    for (g, w) in got.lines().zip(want.lines()) {
        let name = w.split(' ').next().unwrap_or("");
        assert_eq!(g, w, "vector {name} changed");
    }
    assert_eq!(got.lines().count(), want.lines().count());
}

#[test]
fn d3_vector_decoders_reject_short_long_and_non_canonical() {
    let want = std::fs::read_to_string(PATH).unwrap();
    let get = |name: &str| -> Vec<u8> {
        let line = want
            .lines()
            .find(|l| l.starts_with(&format!("{name} ")))
            .unwrap();
        hex::decode(line.split(' ').nth(1).unwrap()).unwrap()
    };
    let canon = get("canonical_params");
    let params = ElectionParams::decode_canonical(&canon).unwrap();
    assert_eq!(params.canonical(), canon);
    assert!(ElectionParams::decode_canonical(&canon[..canon.len() - 1]).is_err());
    assert!(ElectionParams::decode_canonical(&[canon.as_slice(), &[0]].concat()).is_err());
    let pkg = get("package");
    let public = get("package_public");
    // Both forms give the same digest; each decoder refuses the other form.
    assert_eq!(pkg_digest(&public).to_vec(), get("pkg_digest"));
    assert_eq!(
        full_pkg_digest(&params, &pkg).unwrap().to_vec(),
        get("pkg_digest")
    );
    let full = parse_full_package(&params, &pkg).unwrap();
    assert_eq!(full.cds[0].to_vec(), get("kem_ct.1"));
    assert_eq!(kem_ct_digest(&full.cts[0]).to_vec(), get("kem_ct.1"));
    assert_eq!(parse_package(&params, &public).unwrap(), full.package);
    assert!(parse_package(&params, &pkg).is_err());
    assert!(parse_full_package(&params, &public).is_err());
    for form in [pkg.as_slice(), public.as_slice()] {
        assert!(parse_package(&params, &form[..form.len() - 1]).is_err());
        assert!(parse_full_package(&params, &form[..form.len() - 1]).is_err());
        assert!(parse_package(&params, &[form, &[0]].concat()).is_err());
        assert!(parse_full_package(&params, &[form, &[0]].concat()).is_err());
    }
    let layout = PackageLayout::new(&params);
    let mut nc = pkg.clone();
    let t0 = layout.t0_range(1).unwrap().start;
    nc[t0..t0 + 8].copy_from_slice(&u64::MAX.to_le_bytes());
    assert!(parse_full_package(&params, &nc).is_err());
    let mut nc = public.clone();
    let t0 = layout.public_t0_range(1).unwrap().start;
    nc[t0..t0 + 8].copy_from_slice(&u64::MAX.to_le_bytes());
    assert!(parse_package(&params, &nc).is_err());
}

const EID: [u8; 32] = [0x11; 32];
const VOTER_ID: [u8; 32] = [0x22; 32];
const NONCE: [u8; 32] = [0x33; 32];
const CTX: &str = "22570d8aba51b9577bae3e17a409ef441cdcaf9a00062e0a8df68b43e6f453b8";

#[test]
fn ballot_ctx_known_answer() {
    let ctx = ballot_ctx(&EID, &VOTER_ID, &NONCE);
    assert_eq!(hex::encode(ctx), CTX);
    // Independent of `wardens_crypto::h`: BLAKE3 derive-key with the context spelled out.
    let direct = blake3::derive_key(
        "vocdoni-wardens v1 ballot-ctx",
        &[EID, VOTER_ID, NONCE].concat(),
    );
    assert_eq!(ctx, direct);
}

#[test]
fn ballot_ctx_depends_on_every_field() {
    let base = ballot_ctx(&EID, &VOTER_ID, &NONCE);
    let mut other = [0x11; 32];
    other[31] ^= 1;
    assert_ne!(ballot_ctx(&other, &VOTER_ID, &NONCE), base);
    assert_ne!(ballot_ctx(&EID, &other, &NONCE), base);
    assert_ne!(ballot_ctx(&EID, &VOTER_ID, &other), base);
}
