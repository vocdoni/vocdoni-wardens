//! AC-U4: committed test vectors for every row of the D3 hash and signature tables, generated
//! from fixed seeds with a deterministic RNG. Regenerate with
//! `WARDENS_REGEN_VECTORS=1 cargo test -p wardens-protocol --test vectors`.
use rand::SeedableRng;
use rand::rngs::ChaCha20Rng;
use wardens_crypto::{KemDecapsKey, KemSeed, UserSigningKey, WardenSigningKey, signing_message};
use wardens_protocol::batch::*;
use wardens_protocol::ceremony::*;
use wardens_protocol::package::*;
use wardens_protocol::params::*;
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
        .map(|v| voter_id(v.public_key().as_bytes()))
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
        flags: 0,
        organizer_pk,
        census_root: census_root(&census).unwrap(),
        census_size: 2,
        committee: wardens.iter().map(|w| warden_id(&w.public_key())).collect(),
        revotes: RevoteParams::default(),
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
    let package = build_package(&vks, &vid, &[4, 9], &mut rng).unwrap();
    let pd = pkg_digest(&package);
    let env = BallotEnvelope::sign(package.clone(), &voters[0], &mut rng).unwrap();
    let d_b = batch_digest(&eid, &[pd]);
    let head0 = log_head_next(&vks.genesis, 0, &d_b);
    let ack = CustodyAck::create(eid, 0, vks.genesis, d_b, 1, 1, &wardens[0], &mut rng).unwrap();
    let challenge = [0x5A; 32];
    let (_, session_sig) = answer_challenge(&challenge, &wardens[0], &mut rng).unwrap();
    let report = ExclusionReport::create(eid, 2, head0, vec![pd], &wardens[1], &mut rng).unwrap();
    let set = ExclusionSet::from_reports(eid, head0, std::slice::from_ref(&report));
    let abstain =
        Abstain::create(eid, 2, head0, set.exclusion_digest, &wardens[1], &mut rng).unwrap();
    let parsed = parse_package(&params, &package).unwrap();
    let shares = open_share(&params, 1, &KemDecapsKey::from_seed(&seeds[0]), &parsed).unwrap();
    let partial = PartialResult::create(
        eid,
        1,
        head0,
        set.exclusion_digest,
        &shares,
        &wardens[0],
        &mut rng,
    )
    .unwrap();
    let create_sig = sign_create(&params, &organizer, &mut rng).unwrap();
    let flag_ack = FlagKeyAck::create(&params, 1, [0x6F; 32], &wardens[0], &mut rng).unwrap();
    let close_sig = sign_close(&eid, &organizer, &mut rng).unwrap();

    let mut o = Out(vec![
        "# D3 test vectors v1 (nu=3, theta=2, q=2, nf=2). name hex".into(),
    ]);
    // Hash table rows.
    o.put("canonical_params", &params.canonical());
    o.put("election_id", &eid);
    o.put("params_digest", &vks.params_digest);
    o.put("warden_id.1", &params.committee[0]);
    o.put("voter_id.0", &vid);
    o.put("census_root", &params.census_root);
    o.put("g.1", &keys[0].g);
    o.put("h.1", &parsed.h[0]);
    o.put("package", &package);
    o.put("pkg_digest", &pd);
    o.put("batch_digest", &d_b);
    o.put("key_set_digest", &vks.key_set_digest);
    o.put("log_head_genesis", &vks.genesis);
    o.put("log_head_0", &head0);
    o.put("exclusion_digest", &set.exclusion_digest);
    o.put(
        "partial_sums.1",
        &shares
            .iter()
            .flat_map(|s| s.to_le_bytes())
            .collect::<Vec<u8>>(),
    );
    // Signature table rows (message bytes M, plus a digest of the hedged signature).
    o.sig("organizer-request/create", &params.canonical(), &create_sig);
    o.sig("organizer-request/close", &eid, &close_sig);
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
        "exclusion-report",
        &exclusion_report_body(&eid, 2, &head0, &report.bad),
        &report.sig,
    );
    o.sig(
        "abstain",
        &abstain_body(&eid, 2, &head0, &set.exclusion_digest),
        &abstain.sig,
    );
    o.sig(
        "partial",
        &partial_body(&eid, 1, &head0, &set.exclusion_digest, &shares),
        &partial.sig,
    );

    o.sig(
        "flag-key",
        &flag_key_body(&eid, &vks.params_digest, 1, &flag_ack.tag),
        &flag_ack.sig,
    );

    // Every generated signature verifies.
    params.verify_create_sig(&create_sig).unwrap();
    params.verify_close_sig(&close_sig).unwrap();
    verify_session(
        &challenge,
        wardens[0].public_key().as_bytes(),
        &session_sig,
        &trusted,
    )
    .unwrap();
    ack.verify(&params, &trusted).unwrap();
    report.verify(&params, &trusted).unwrap();
    abstain.verify(&params, &trusted).unwrap();
    partial.verify(&params, &trusted).unwrap();
    flag_ack.verify(&params, &trusted).unwrap();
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
    assert_eq!(pkg_digest(&pkg).to_vec(), get("pkg_digest"));
    parse_package(&params, &pkg).unwrap();
    assert!(parse_package(&params, &pkg[..pkg.len() - 1]).is_err());
    assert!(parse_package(&params, &[pkg.as_slice(), &[0]].concat()).is_err());
    let mut nc = pkg.clone();
    nc[97..105].copy_from_slice(&u64::MAX.to_le_bytes());
    assert!(parse_package(&params, &nc).is_err());
}
