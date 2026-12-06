//! Smoke test of the production entry points: a hub and four wardens started from their CLI
//! arguments run one tiny verified election with a hidden revote, clocked epochs and dummy
//! ballots. One voter's ciphertext for warden 1 is bad, so every real proof system runs: ballot
//! and dummy proofs, complaints, zero packages, the selection and the tally proofs.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ballot::handle::HandleSecret;
use ballot::mode::BallotMode;
use ballot::packing::wardens_shape;
use ballot::params::{Level, StarkElectionParams};
use ballot::witness::VoterWitness;
use circuit::circuit::ElectionCircuit;
use circuit::config::ProverConfig;
use circuit::validator::StarkValidator;
use circuit::voter::build_ballot;
use clap::Parser;
use complaint::wardens::WardensComplaintVerifier;
use csp::{Allowlist, Credential, CspSigningKey, Issuer, MemoryStore};
use node::hub::HubArgs;
use node::policy::policy_file_name;
use node::warden::{Cli, Cmd, PolicyArgs, PolicyCmd, describe_policy, sign_policy_file};
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};
use selection::wardens::WardensSelectionVerifier;
use tally_poc::wardens::WardensTallyVerifier;
use wardens_crypto::{UserSigningKey, os_rng};
use wardens_node::identity;
use wardens_protocol::package::{
    BallotEnvelope, HandleOpening, PackageLayout, build_package_with_witness, parse_package,
    pkg_digest,
};
use wardens_protocol::params::{
    ElectionParams, FLAG_VERIFIED, PARAMS_VERSION, RevoteParams, TrustedWardens, census_root,
    compute_election_id, dummy_root, sign_close, sign_create, warden_id,
};
use wardens_protocol::state::ElectionState;
use wardens_protocol::wire::{
    AdmissionError, CloseElection, CreateElection, DummyMaterial, ErrorCode, PackageStatus,
    SubmitBatch,
};
use wardens_sdk::{
    BallotInclusion, EnrolledVoter, HubClient, RetryPolicy, SdkError, Sequencer, Verifiers,
    fetch_verified_election_data, verify_ballot_included, verify_rejection,
    verify_verified_election,
};
use zero::wardens::WardensZeroVerifier;

const NU: u8 = 4;
const THETA: u8 = 2;
const DUMMIES: u32 = 2;
const EPOCH_SECS: u32 = 4;
const WEIGHTS: [u64; 3] = [1, 2, 3];

fn mode() -> BallotMode {
    BallotMode {
        num_fields: 4,
        min_value: 0,
        max_value: 3,
        unique_values: false,
        cost_exponent: 1,
        max_value_sum: 12,
        min_value_sum: 1,
        cost_from_weight: false,
        weighted: true,
    }
}

async fn wait_until<T, Fut: Future<Output = Option<T>>>(
    what: &str,
    timeout: Duration,
    mut f: impl FnMut() -> Fut,
) -> T {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        if let Some(v) = f().await {
            return v;
        }
        assert!(tokio::time::Instant::now() < deadline, "timed out: {what}");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

fn s(p: &Path) -> String {
    p.to_str().expect("utf-8 path").to_owned()
}

/// Voter 2's ballot with `ct_1` swapped for a fresh encapsulation, proved after the edit: the
/// ballot proof is valid and warden 1 cannot open the package.
fn bad_ballot(
    circuit: &ElectionCircuit,
    keys: &wardens_protocol::ceremony::VerifiedKeySet,
    (voter, cred): &(EnrolledVoter, Credential),
    votes: &[u64],
    rng: &mut StdRng,
) -> BallotEnvelope {
    let p = circuit.params();
    let lanes = p.packing().pack(&p.mode, votes, cred.weight).expect("pack");
    let mut handle = HandleSecret {
        sk_v: *voter.secret(),
        rho: [0; 32],
    };
    rng.fill_bytes(&mut handle.rho);
    let t = handle.handle(&p.wardens.election_id);
    let (mut bytes, package) = build_package_with_witness(keys, &t, &lanes, rng).expect("package");
    let (ct, _) = keys.eks[0].encaps(rng);
    let r = PackageLayout::new(&p.wardens).ct_range(1).expect("index");
    bytes[r].copy_from_slice(ct.as_bytes());
    let pkg = parse_package(&p.wardens, &bytes).expect("parses");
    let cfg = ProverConfig::from_os().expect("prover config");
    let opening = HandleOpening {
        voter_id: handle.voter_id(),
        rho: handle.rho,
    };
    let witness = VoterWitness { package, handle };
    let proof = circuit.prove(&cfg, &pkg, &witness, cred).expect("proof");
    BallotEnvelope::verified(bytes, opening, proof)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn binaries_run_a_verified_election() {
    let work = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("node-smoke");
    let _ = std::fs::remove_dir_all(&work);
    std::fs::create_dir_all(&work).expect("work dir");

    // `warden-verified keygen` for each warden; the trusted list doubles as the hub registry.
    let mut list = String::new();
    let mut pks = Vec::new();
    for i in 1..=NU {
        let sk = identity::load_or_create(&work.join(format!("w{i}"))).expect("identity");
        let pk = sk.public_key();
        list.push_str(&format!("{} warden-{i}\n", hex::encode(pk.as_bytes())));
        pks.push(pk);
    }
    let trusted_file = work.join("trusted.txt");
    std::fs::write(&trusted_file, &list).expect("trusted");
    let trusted = TrustedWardens::from_public_keys(pks.iter().copied()).expect("trusted");

    let hub_policies = work.join("hub-policies");
    let args = HubArgs::try_parse_from([
        "wardens-hub-verified",
        "--listen",
        "127.0.0.1:0",
        "--data-dir",
        &s(&work.join("hub")),
        "--registry",
        &s(&trusted_file),
        "--policy-dir",
        &s(&hub_policies),
        "--policy-rescan-secs",
        "1",
        "--report-timeout-secs",
        "10",
        "--ready-deadline-secs",
        "60",
        "--tally-deadline-secs",
        "300",
        "--selection-deadline-secs",
        "120",
        "--partial-grace-secs",
        "2",
        "--reconnect-grace-secs",
        "2",
    ])
    .expect("hub args");
    let hub = node::hub::start(&args).await.expect("hub");
    let url = format!("http://{}", hub.addr());
    let mut wardens = Vec::new();
    for i in 1..=NU {
        let cli = Cli::try_parse_from([
            "warden-verified",
            "run",
            "--data-dir",
            &s(&work.join(format!("w{i}"))),
            "--hub",
            &url,
            "--trusted",
            &s(&trusted_file),
            "--policy-dir",
            &s(&work.join(format!("w{i}-policies"))),
            "--policy-rescan-secs",
            "1",
            "--complaint-threads",
            "1",
            "--progress-interval-secs",
            "1",
        ])
        .expect("warden args");
        let Cmd::Run(run) = cli.cmd else {
            panic!("run subcommand")
        };
        wardens.push(node::warden::start(&run).await.expect("warden"));
    }
    let client = HubClient::new(&url, Duration::from_secs(30)).expect("client");
    let mut committee: Vec<_> = pks.iter().map(warden_id).collect();
    committee.sort_unstable();
    let ids = &committee;
    let c = &client;
    wait_until(
        "wardens connected",
        Duration::from_secs(30),
        || async move {
            let r = c.wardens().await.ok()?;
            (ids.iter())
                .all(|w| r.wardens.iter().any(|x| x.warden_id == *w && x.connected))
                .then_some(())
        },
    )
    .await;

    // Organizer: eid, CSP credentials from an allowlist, census, params and policy.
    let mut rng = StdRng::seed_from_u64(0x5E_01);
    let mut organizer_seed = [0u8; 32];
    rng.fill_bytes(&mut organizer_seed);
    let organizer = UserSigningKey::from_seed(&organizer_seed);
    let organizer_pk = organizer.public_key().as_bytes().to_vec();
    let mut organizer_nonce = [0u8; 32];
    rng.fill_bytes(&mut organizer_nonce);
    let eid = compute_election_id(&organizer_pk, &organizer_nonce);
    let mut csp_seed = [0u8; 32];
    rng.fill_bytes(&mut csp_seed);
    let csp = Issuer::new(CspSigningKey::from_seed(&csp_seed), MemoryStore::new());
    let csv: String = (WEIGHTS.iter().enumerate())
        .map(|(i, w)| format!("v{i}@example.org,{w}\n"))
        .chain((0..DUMMIES).map(|j| format!("d{j}@example.org,1\n")))
        .collect();
    let allow = Allowlist::from_csv(eid, &csv).expect("allowlist");
    let voters: Vec<(EnrolledVoter, Credential)> = (0..WEIGHTS.len())
        .map(|i| {
            let mut sk_v = [0u8; 32];
            rng.fill_bytes(&mut sk_v);
            let voter = EnrolledVoter::new(sk_v);
            let vid = voter.voter_id();
            let cred =
                (csp.issue(&allow, &eid, &format!("v{i}@example.org"), &vid)).expect("credential");
            (voter, cred)
        })
        .collect();
    // Dummy voters, enrolled like anyone; their secrets go to the hub with the election.
    let dummies: Vec<DummyMaterial> = (0..DUMMIES)
        .map(|j| {
            let mut sk = [0u8; 32];
            rng.fill_bytes(&mut sk);
            let vid = wardens_crypto::voter_id_from_secret(&sk);
            let cred =
                (csp.issue(&allow, &eid, &format!("d{j}@example.org"), &vid)).expect("credential");
            DummyMaterial {
                sk,
                credential: cred.to_bytes(),
            }
        })
        .collect();
    let mut dummy_ids: Vec<_> = dummies.iter().map(DummyMaterial::voter_id).collect();
    dummy_ids.sort_unstable();
    let mut census: Vec<_> = voters.iter().map(|(_, c)| c.voter_id).collect();
    census.sort_unstable();
    let census_size = u32::try_from(census.len()).expect("census size");
    let (num_fields, max_value) = wardens_shape(&mode(), 3, census_size).expect("shape");
    let start = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_secs();
    let params = ElectionParams {
        version: PARAMS_VERSION,
        election_id: eid,
        organizer_nonce,
        nu: NU,
        theta: THETA,
        quorum_q: THETA,
        num_fields,
        max_value,
        start,
        end: start + 600,
        flags: FLAG_VERIFIED,
        organizer_pk,
        census_root: census_root(&census).expect("census root"),
        census_size,
        committee: committee.clone(),
        revotes: RevoteParams {
            dummy_root: dummy_root(&dummy_ids).expect("dummy root"),
            dummy_count: DUMMIES,
            epoch_secs: EPOCH_SECS,
            dummies_min: 1,
            dummies_max: 2,
            max_epoch_intake: 16,
            min_selected: 2,
        },
    };
    let policy = StarkElectionParams::new(params.clone(), csp.public_key(), mode(), 3, Level::L0)
        .expect("policy");
    let organizer_sig = sign_create(&params, &organizer, &mut os_rng()).expect("sign");
    let create = CreateElection {
        params: params.clone(),
        census,
        organizer_sig,
        dummies,
    };
    client.create_election(&create).await.expect("create");
    let key_set = wait_until("key set", Duration::from_secs(30), || async move {
        c.election(&eid).await.ok()?.key_set
    })
    .await;
    let keys = key_set.verify(&trusted, None).expect("key set");
    wait_until("election ready", Duration::from_secs(30), || async move {
        (c.election(&eid).await.ok()?.state == ElectionState::Ready).then_some(())
    })
    .await;

    let circuit = ElectionCircuit::new(policy.clone()).expect("circuit");
    // Voter 1 votes again in a later epoch; only its last ballot counts.
    let votes = [
        vec![1, 0, 2, 3],
        vec![3, 3, 0, 1],
        vec![3, 3, 3, 3],
        vec![0, 1, 1, 0],
    ];
    let mut envelopes: Vec<BallotEnvelope> = [(0, 0), (1, 1)]
        .iter()
        .map(|&(i, v)| {
            let (voter, cred) = &voters[i];
            build_ballot(&circuit, &keys, voter.secret(), &votes[v], cred, &mut rng)
                .expect("ballot")
        })
        .collect();
    envelopes.push(bad_ballot(&circuit, &keys, &voters[2], &votes[2], &mut rng));
    let (voter, cred) = &voters[1];
    let revote =
        build_ballot(&circuit, &keys, voter.secret(), &votes[3], cred, &mut rng).expect("revote");

    // No policy installed yet: the hub refuses every ballot of the election.
    let req = SubmitBatch {
        election_id: eid,
        envelopes: envelopes[..1].to_vec(),
    };
    match client.submit_batch(&req).await {
        Err(SdkError::Api(a)) => {
            assert_eq!(a.code, ErrorCode::BatchRejected, "{a:?}");
            assert_eq!(a.batch_errors, vec![(0, AdmissionError::InvalidProof)]);
        }
        other => panic!("expected BatchRejected, got {other:?}"),
    }

    // `warden-verified policy sign` with the organizer's key file, then install the signed file
    // everywhere; the watchers register it within a rescan.
    let (key_file, unsigned) = (work.join("organizer.key"), work.join("policy.bin"));
    std::fs::write(&key_file, hex::encode(organizer_seed)).expect("key file");
    std::fs::write(&unsigned, policy.encode()).expect("policy bytes");
    let signed_dir = work.join("signed");
    let cli = Cli::try_parse_from([
        "warden-verified",
        "policy",
        "sign",
        "--key",
        &s(&key_file),
        "--input",
        &s(&unsigned),
        "--out-dir",
        &s(&signed_dir),
    ])
    .expect("sign args");
    let Cmd::Policy(PolicyArgs {
        cmd:
            Some(PolicyCmd::Sign {
                key,
                input,
                out_dir,
            }),
        ..
    }) = cli.cmd
    else {
        panic!("policy sign subcommand")
    };
    let signed = sign_policy_file(&key, &input, &out_dir).expect("sign");
    assert_eq!(signed, signed_dir.join(policy_file_name(&eid)));
    let report = describe_policy(&signed).expect("describe");
    assert!(
        report.contains("(valid)") && report.contains("min selected   2"),
        "{report}"
    );
    let dirs = std::iter::once(hub_policies.clone())
        .chain((1..=NU).map(|i| work.join(format!("w{i}-policies"))));
    for d in dirs {
        std::fs::create_dir_all(&d).expect("policy dir");
        std::fs::copy(&signed, d.join(policy_file_name(&eid))).expect("install");
    }
    let validators: Vec<Arc<StarkValidator>> = std::iter::once(hub.validator.clone())
        .chain(wardens.iter().map(|w| w.validator.clone()))
        .collect();
    let vs = &validators;
    wait_until(
        "policies registered",
        Duration::from_secs(60),
        || async move { vs.iter().all(|v| v.get(&eid).is_some()).then_some(()) },
    )
    .await;

    let retry = RetryPolicy {
        attempts: 1,
        backoff: Duration::ZERO,
    };
    let r = Sequencer::new(client.clone(), trusted.clone())
        .submit_batch(&keys, envelopes.clone(), retry)
        .await
        .expect("submit");
    let bad = pkg_digest(&envelopes[2].package);
    assert_eq!(r.quarantined, vec![bad]);
    let logged: Vec<_> = r.batches.iter().flat_map(|b| b.digests.clone()).collect();
    assert!(
        (3..=4).contains(&logged.len()),
        "two ballots and the epoch's dummies"
    );
    let (index, proof) = wait_until("rejected", Duration::from_secs(120), || async move {
        match c.package_status(&eid, &bad).await.ok()? {
            PackageStatus::Rejected { index, proof } => Some((index, proof)),
            _ => None,
        }
    })
    .await;
    assert_eq!(index, 1);
    let cv = WardensComplaintVerifier;
    verify_rejection(&keys, &envelopes[2].package, index, &proof, &cv).expect("rejection verifies");
    let sequencer = Sequencer::new(client.clone(), trusted.clone());
    let r = sequencer
        .submit_batch(&keys, vec![revote.clone()], retry)
        .await
        .expect("revote");
    assert!(r.quarantined.is_empty());

    let organizer_sig = sign_close(&eid, &organizer, &mut os_rng()).expect("sign close");
    let close = CloseElection {
        election_id: eid,
        organizer_sig,
    };
    client.close(&close).await.expect("close");
    let r = wait_until("terminal", Duration::from_secs(180), || async move {
        let r = c.result(&eid).await.ok()?;
        r.state.is_terminal().then_some(r)
    })
    .await;
    assert_eq!(r.state, ElectionState::Finished, "{r:?}");
    let tally = r.result.expect("result").tally;
    let fields = (policy.packing())
        .decode_tally(mode().num_fields, &tally)
        .expect("decode");
    let want: Vec<u64> = (0..4)
        .map(|f| votes[0][f] * WEIGHTS[0] + votes[3][f] * WEIGHTS[1])
        .collect();
    assert_eq!(fields, want);

    let audit = StarkValidator::new();
    audit.register(policy.clone()).expect("register");
    let vs = Verifiers {
        tally: &WardensTallyVerifier,
        complaints: &cv,
        selection: &WardensSelectionVerifier,
        zero: &WardensZeroVerifier,
        validator: Some(&audit),
    };
    let out = verify_verified_election(&client, &eid, &trusted, &vs)
        .await
        .expect("verified election");
    assert_eq!((out.state, out.tally), (ElectionState::Finished, tally));
    let data = fetch_verified_election_data(&client, &eid, &trusted, false, &cv)
        .await
        .expect("fetch");
    let vs = Verifiers {
        validator: None,
        ..vs
    };
    for env in [&envelopes[1], &revote] {
        let r = verify_ballot_included(&trusted, &params, &pkg_digest(&env.package), &data, &vs);
        assert!(matches!(r, Ok(BallotInclusion::Included { .. })), "{r:?}");
    }

    for w in wardens {
        w.shutdown().await;
    }
    hub.shutdown().await;
}
