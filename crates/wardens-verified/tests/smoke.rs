//! Smoke test of the production entry points: a hub and three wardens started from their CLI
//! arguments run one tiny verified election. One voter's ciphertext for warden 1 is bad, so the
//! ballot validator, the complaint prover and verifier all run, and the auditor checks every
//! published aggregate opening.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use clap::Parser;
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};
use wardens_ballot::mode::BallotMode;
use wardens_ballot::packing::wardens_shape;
use wardens_ballot::params::{StarkElectionParams, ballot_rules};
use wardens_circuit::circuit::ElectionCircuit;
use wardens_circuit::config::ProverConfig;
use wardens_circuit::validator::StarkValidator;
use wardens_circuit::voter::build_ballot;
use wardens_complaint::wardens::WardensComplaintVerifier;
use wardens_crypto::{UserSigningKey, os_rng};
use wardens_hub::{HubConfig, RegisteredWarden};
use wardens_node::identity;
use wardens_protocol::WardenId;
use wardens_protocol::package::{
    BallotEnvelope, PackageLayout, build_package_with_witness, full_pkg_digest, parse_full_package,
};
use wardens_protocol::params::{
    CensusEntry, ElectionParams, Eligibility, FLAG_VERIFIED, PARAMS_VERSION, TrustedWardens,
    census_root, compute_election_id, parse_warden_list, sign_close, sign_create, voter_id,
    warden_id,
};
use wardens_protocol::state::{ElectionState, FailReason};
use wardens_protocol::validator::NoProofValidator;
use wardens_protocol::wire::{CloseElection, CreateElection, ErrorCode, PackageStatus};
use wardens_sdk::{
    HubClient, RetryPolicy, SdkError, Sequencer, verify_rejection, verify_verified_election,
};
use wardens_verified::hub::HubArgs;
use wardens_verified::policy::{policy_file_name, write_policy};
use wardens_verified::warden::{Cli, Cmd, VerifiedWarden, describe_policy};

const NU: u8 = 3;
const THETA: u8 = 2;
const WEIGHTS: [u64; 3] = [1, 2, 3];

fn mode() -> BallotMode {
    BallotMode {
        num_fields: 4,
        min_value: 0,
        max_value: 3,
        unique_values: false,
        cost_exponent: 1,
        max_value_sum: 12,
        min_value_sum: 0,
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
    sk: &UserSigningKey,
    weight: u64,
    votes: &[u64],
    rng: &mut StdRng,
) -> BallotEnvelope {
    let p = circuit.params();
    let lanes = p.packing().pack(&p.mode, votes, weight).expect("pack");
    let vid = voter_id(sk.public_key().as_bytes());
    let (mut bytes, witness) = build_package_with_witness(
        keys,
        circuit.matrix(),
        &vid,
        weight,
        keys.params.start,
        &lanes,
        rng,
    )
    .expect("package");
    let (ct, _) = keys.eks[0].encaps(rng);
    let r = PackageLayout::new(&p.wardens).ct_range(1).expect("index");
    bytes[r].copy_from_slice(ct.as_bytes());
    let pkg = parse_full_package(&p.wardens, &bytes)
        .expect("parses")
        .package;
    let cfg = ProverConfig::from_os().expect("prover config");
    let proof = circuit.prove(&cfg, &pkg, &witness, weight).expect("proof");
    let mut env = BallotEnvelope::sign(&p.wardens, bytes, sk, rng).expect("sign");
    env.validity_proof = Some(proof);
    env
}

/// `warden-verified keygen` for each warden; returns the trusted list file (which doubles as the
/// hub registry), the trusted set and the committee in ascending order.
fn keygen(work: &Path) -> (PathBuf, TrustedWardens, Vec<WardenId>) {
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
    let mut committee: Vec<WardenId> = pks.iter().map(warden_id).collect();
    committee.sort_unstable();
    (trusted_file, trusted, committee)
}

/// `warden-verified run` for each warden against `url`, policies in `<work>/w<i>-policies`.
async fn start_wardens(work: &Path, url: &str, trusted_file: &Path) -> Vec<VerifiedWarden> {
    let mut wardens = Vec::new();
    for i in 1..=NU {
        let cli = Cli::try_parse_from([
            "warden-verified",
            "run",
            "--data-dir",
            &s(&work.join(format!("w{i}"))),
            "--hub",
            url,
            "--trusted",
            &s(trusted_file),
            "--policy-dir",
            &s(&work.join(format!("w{i}-policies"))),
            "--policy-rescan-secs",
            "1",
            "--proving-slots",
            "1",
            "--progress-interval-secs",
            "1",
        ])
        .expect("warden args");
        let Cmd::Run(run) = cli.cmd else {
            panic!("run subcommand")
        };
        wardens.push(wardens_verified::warden::start(&run).await.expect("warden"));
    }
    wardens
}

async fn wait_connected(client: &HubClient, committee: &[WardenId]) {
    wait_until(
        "wardens connected",
        Duration::from_secs(30),
        || async move {
            let r = client.wardens().await.ok()?;
            (committee.iter())
                .all(|w| r.wardens.iter().any(|x| x.warden_id == *w && x.connected))
                .then_some(())
        },
    )
    .await;
}

/// An organizer's election: signed params, census, policy and voters.
struct Election {
    organizer: UserSigningKey,
    params: ElectionParams,
    create: CreateElection,
    policy: StarkElectionParams,
    voters: Vec<(UserSigningKey, u64)>,
}

/// One voter per weight; an unverified election (`flags` 0) needs every weight 1.
fn election(rng: &mut StdRng, committee: &[WardenId], weights: &[u64], flags: u8) -> Election {
    let organizer = UserSigningKey::generate(rng);
    let organizer_pk = organizer.public_key().as_bytes().to_vec();
    let mut organizer_nonce = [0u8; 32];
    rng.fill_bytes(&mut organizer_nonce);
    let voters: Vec<(UserSigningKey, u64)> = (weights.iter())
        .map(|&w| (UserSigningKey::generate(rng), w))
        .collect();
    let mut census: Vec<CensusEntry> = (voters.iter())
        .map(|(sk, weight)| CensusEntry {
            voter_id: voter_id(sk.public_key().as_bytes()),
            weight: *weight,
        })
        .collect();
    census.sort_unstable();
    let census_size = u32::try_from(census.len()).expect("census size");
    let (num_fields, max_value) = wardens_shape(&mode(), 3, census_size).expect("shape");
    let start = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_secs();
    let params = ElectionParams {
        version: PARAMS_VERSION,
        election_id: compute_election_id(&organizer_pk, &organizer_nonce),
        organizer_nonce,
        nu: NU,
        theta: THETA,
        quorum_q: THETA,
        num_fields,
        max_value,
        start,
        end: start + 600,
        flags,
        organizer_pk,
        eligibility: Eligibility::Census {
            root: census_root(&census).expect("census root"),
            size: census_size,
        },
        ballot_rules: ballot_rules(&mode(), 3, census_size).expect("rules"),
        committee: committee.to_vec(),
    };
    let policy = StarkElectionParams::new(params.clone(), mode(), 3).expect("policy");
    policy
        .check_census(&census)
        .expect("census within the policy");
    let organizer_sig = sign_create(&params, &organizer, &mut os_rng()).expect("sign");
    let create = CreateElection {
        params: params.clone(),
        census,
        organizer_sig,
    };
    Election {
        organizer,
        params,
        create,
        policy,
        voters,
    }
}

/// `CreateElection` of `e` gets `InvalidParams` with `why` in its detail.
async fn refused_at_creation(client: &HubClient, e: &Election, why: &str) {
    match client.create_election(&e.create).await {
        Err(SdkError::Api(a)) => {
            assert_eq!(a.code, ErrorCode::InvalidParams, "{a:?}");
            assert!(a.detail.contains(why), "{a:?}");
        }
        other => panic!("expected InvalidParams, got {other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn binaries_run_a_verified_election() {
    let work = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("node-smoke");
    let _ = std::fs::remove_dir_all(&work);
    std::fs::create_dir_all(&work).expect("work dir");
    let (trusted_file, trusted, committee) = keygen(&work);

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
        "120",
        "--partial-grace-secs",
        "2",
        "--reconnect-grace-secs",
        "2",
        "--allow-any-organizer",
    ])
    .expect("hub args");
    let hub = wardens_verified::hub::start(&args).await.expect("hub");
    let url = format!("http://{}", hub.addr());
    let wardens = start_wardens(&work, &url, &trusted_file).await;
    let client = HubClient::new(&url, Duration::from_secs(30)).expect("client");
    let c = &client;
    wait_connected(c, &committee).await;

    // Before its policy is registered the hub refuses to create an election, and it never
    // registers the policy of an unverified one.
    let mut rng = StdRng::seed_from_u64(0x5E_01);
    let e = election(&mut rng, &committee, &WEIGHTS, FLAG_VERIFIED);
    let plain = election(&mut rng, &committee, &[1, 1, 1], 0);
    write_policy(&hub_policies, &plain.policy).expect("write");
    refused_at_creation(c, &e, "not registered").await;
    tokio::time::sleep(Duration::from_millis(2500)).await;
    refused_at_creation(c, &plain, "not registered").await;
    let (eid, params, policy, voters) = (e.params.election_id, &e.params, &e.policy, &e.voters);

    // The organizer publishes the policy file; `warden-verified policy --file` shows the ballot
    // rules the signed params carry. Installed everywhere, the watchers register it.
    let published = write_policy(&work.join("published"), policy).expect("write");
    assert_eq!(published.file_name(), Some(policy_file_name(&eid).as_ref()));
    let cli = Cli::try_parse_from(["warden-verified", "policy", "--file", &s(&published)])
        .expect("policy args");
    let Cmd::Policy { file } = cli.cmd else {
        panic!("policy subcommand")
    };
    let report = describe_policy(&file).expect("describe");
    assert!(
        report.contains(&hex::encode(params.ballot_rules)),
        "{report}"
    );
    let dirs = std::iter::once(hub_policies.clone())
        .chain((1..=NU).map(|i| work.join(format!("w{i}-policies"))));
    for d in dirs {
        std::fs::create_dir_all(&d).expect("policy dir");
        std::fs::copy(&published, d.join(policy_file_name(&eid))).expect("install");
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

    client.create_election(&e.create).await.expect("create");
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
    let votes = [vec![1, 0, 2, 3], vec![3, 3, 0, 1], vec![3, 3, 3, 3]];
    let mut envelopes: Vec<BallotEnvelope> = (0..2)
        .map(|i| {
            let (sk, weight) = &voters[i];
            build_ballot(
                &circuit,
                &keys,
                sk,
                &votes[i],
                *weight,
                keys.params.start,
                &mut rng,
            )
            .expect("ballot")
        })
        .collect();
    let (sk, weight) = &voters[2];
    envelopes.push(bad_ballot(
        &circuit, &keys, sk, *weight, &votes[2], &mut rng,
    ));

    let retry = RetryPolicy {
        attempts: 1,
        backoff: Duration::ZERO,
    };
    let fates = Sequencer::new(client.clone(), trusted.clone())
        .submit_and_wait(&keys, envelopes.clone(), retry, Duration::from_secs(600))
        .await
        .expect("submit");
    let bad = full_pkg_digest(&keys.params, &envelopes[2].package).expect("digest");
    // The bad ballot is held at once; the other two are logged in one batch of two.
    assert!(
        matches!(fates[2], wardens_sdk::Fate::Quarantined { .. }),
        "{fates:?}"
    );
    for f in &fates[..2] {
        assert!(
            matches!(f, wardens_sdk::Fate::Logged { certificate, .. } if certificate.k == 2),
            "{f:?}"
        );
    }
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

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let close = sign_close(&eid, now, &e.organizer, &mut os_rng()).expect("sign close");
    let close = CloseElection {
        election_id: eid,
        close,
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
        .map(|f| votes[0][f] * WEIGHTS[0] + votes[1][f] * WEIGHTS[1])
        .collect();
    assert_eq!(fields, want);

    let audit = StarkValidator::new();
    audit.register(policy.clone()).expect("register");
    let out = verify_verified_election(&client, &eid, &trusted, &cv, Some(&audit))
        .await
        .expect("verified election");
    assert_eq!((out.state, out.tally), (ElectionState::Finished, tally));
    assert!(
        out.partials >= usize::from(THETA),
        "{} partials",
        out.partials
    );

    for w in wardens {
        w.shutdown().await;
    }
    hub.shutdown().await;
}

/// Behind a hub that creates any election, `warden-verified` keys neither an unverified one (its
/// policy file is refused) nor a verified one without a policy: both fail their key ceremony.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn verified_wardens_refuse_to_key_what_they_do_not_serve() {
    let work = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("node-smoke-refuse");
    let _ = std::fs::remove_dir_all(&work);
    std::fs::create_dir_all(&work).expect("work dir");
    let (trusted_file, _, committee) = keygen(&work);
    let text = std::fs::read_to_string(&trusted_file).expect("trusted");
    let registry = (parse_warden_list(&text).expect("list").into_iter())
        .map(|(slh_pk, display_name)| RegisteredWarden {
            slh_pk,
            display_name,
        })
        .collect();
    let listen = "127.0.0.1:0".parse().expect("listen");
    let mut cfg = HubConfig::with_defaults(listen, work.join("hub"), registry);
    cfg.validator = Some(Arc::new(NoProofValidator));
    cfg.complaint_verifier = Some(Arc::new(WardensComplaintVerifier));
    cfg.timeouts.ceremony_timeout = Duration::from_secs(3);
    cfg.allow_any_organizer = true;
    let hub = wardens_hub::run(cfg).await.expect("hub");
    let url = format!("http://{}", hub.addr);
    let wardens = start_wardens(&work, &url, &trusted_file).await;
    let client = HubClient::new(&url, Duration::from_secs(30)).expect("client");
    wait_connected(&client, &committee).await;

    let mut rng = StdRng::seed_from_u64(0x5E_02);
    let plain = election(&mut rng, &committee, &[1, 1, 1], 0);
    let unregistered = election(&mut rng, &committee, &WEIGHTS, FLAG_VERIFIED);
    for i in 1..=NU {
        write_policy(&work.join(format!("w{i}-policies")), &plain.policy).expect("write");
    }
    tokio::time::sleep(Duration::from_millis(2500)).await;
    for e in [&plain, &unregistered] {
        client.create_election(&e.create).await.expect("create");
    }
    for e in [&plain, &unregistered] {
        let (c, eid) = (&client, e.params.election_id);
        let info = wait_until("ceremony failed", Duration::from_secs(60), || async move {
            let info = c.election(&eid).await.ok()?;
            info.state.is_terminal().then_some(info)
        })
        .await;
        assert_eq!(
            info.state,
            ElectionState::Failed(FailReason::CeremonyTimeout)
        );
        assert!(info.key_set.is_none());
    }
    for w in wardens {
        w.shutdown().await;
    }
    hub.shutdown().await;
}
