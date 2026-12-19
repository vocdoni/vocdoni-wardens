//! Smoke test of the production entry points: a hub and three wardens started from their CLI
//! arguments run one tiny election. One voter's ciphertext for warden 1 is bad, so the
//! ballot validator, the complaint prover and verifier all run, and the auditor checks every
//! published aggregate opening.

use std::path::{Path, PathBuf};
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
use wardens_daemons::hub::HubArgs;
use wardens_daemons::policy::describe_stored;
use wardens_daemons::warden::{Cli, Cmd, Warden};
use wardens_node::identity;
use wardens_protocol::WardenId;
use wardens_protocol::package::{
    BallotEnvelope, PackageLayout, build_package_with_witness, full_pkg_digest, parse_full_package,
};
use wardens_protocol::params::{
    CensusEntry, ElectionParams, Eligibility, FLAG_VERIFIED, PARAMS_VERSION, TrustedWardens,
    census_root, compute_election_id, sign_close, sign_create, voter_id, warden_id,
};
use wardens_protocol::state::ElectionState;
use wardens_protocol::wire::{CloseElection, CreateElection, ErrorCode, PackageStatus};
use wardens_sdk::{
    HubClient, RetryPolicy, SdkError, Sequencer, verify_rejection, verify_verified_election,
};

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

/// `warden keygen` for each warden; returns the trusted list file (which doubles as the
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

/// `warden run` for each warden against `url`.
async fn start_wardens(work: &Path, url: &str, trusted_file: &Path) -> Vec<Warden> {
    let mut wardens = Vec::new();
    for i in 1..=NU {
        let cli = Cli::try_parse_from([
            "warden",
            "run",
            "--data-dir",
            &s(&work.join(format!("w{i}"))),
            "--hub",
            url,
            "--trusted",
            &s(trusted_file),
            "--proving-slots",
            "1",
            "--progress-interval-secs",
            "1",
        ])
        .expect("warden args");
        let Cmd::Run(run) = cli.cmd else {
            panic!("run subcommand")
        };
        wardens.push(wardens_daemons::warden::start(&run).await.expect("warden"));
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

/// One voter per weight.
fn election(rng: &mut StdRng, committee: &[WardenId], weights: &[u64]) -> Election {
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
        flags: FLAG_VERIFIED,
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
        policy: policy.encode(),
    };
    Election {
        organizer,
        params,
        create,
        policy,
        voters,
    }
}

/// `create` gets `InvalidParams` with `why` in its detail.
async fn refused_at_creation(client: &HubClient, create: &CreateElection, why: &str) {
    match client.create_election(create).await {
        Err(SdkError::Api(a)) => {
            assert_eq!(a.code, ErrorCode::InvalidParams, "{a:?}");
            assert!(a.detail.contains(why), "{a:?}");
        }
        other => panic!("expected InvalidParams, got {other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn binaries_run_an_election() {
    let work = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("node-smoke");
    let _ = std::fs::remove_dir_all(&work);
    std::fs::create_dir_all(&work).expect("work dir");
    let (trusted_file, trusted, committee) = keygen(&work);

    let args = HubArgs::try_parse_from([
        "wardens-hub",
        "--listen",
        "127.0.0.1:0",
        "--data-dir",
        &s(&work.join("hub")),
        "--registry",
        &s(&trusted_file),
        "--report-timeout-secs",
        "10",
        "--ready-deadline-secs",
        "60",
        "--tally-deadline-secs",
        "120",
        "--reconnect-grace-secs",
        "2",
        "--allow-any-organizer",
    ])
    .expect("hub args");
    let hub = wardens_daemons::hub::start(&args).await.expect("hub");
    let url = format!("http://{}", hub.addr());
    let wardens = start_wardens(&work, &url, &trusted_file).await;
    let client = HubClient::new(&url, Duration::from_secs(30)).expect("client");
    let c = &client;
    wait_connected(c, &committee).await;

    // The hub creates an election only with its own policy, and registers it.
    let mut rng = StdRng::seed_from_u64(0x5E_01);
    let e = election(&mut rng, &committee, &WEIGHTS);
    let other = election(&mut rng, &committee, &WEIGHTS);
    let foreign = CreateElection {
        policy: other.policy.encode(),
        ..e.create.clone()
    };
    refused_at_creation(c, &foreign, "policy").await;
    assert!(hub.validator.get(&e.params.election_id).is_none());
    let (eid, params, policy, voters) = (e.params.election_id, &e.params, &e.policy, &e.voters);
    client.create_election(&e.create).await.expect("create");
    let key_set = wait_until("key set", Duration::from_secs(30), || async move {
        c.election(&eid).await.ok()?.key_set
    })
    .await;
    let keys = key_set.verify(&trusted, None).expect("key set");
    // Every warden keyed it with the hub-served policy, registered and stored: `warden policy`
    // prints the ballot rules the signed params carry.
    assert!(hub.validator.get(&eid).is_some());
    for (i, w) in (1..=NU).zip(&wardens) {
        assert!(w.validator.get(&eid).is_some(), "warden {i}");
        let cli = Cli::try_parse_from([
            "warden",
            "policy",
            "--data-dir",
            &s(&work.join(format!("w{i}"))),
            "--election",
            &hex::encode(eid),
        ])
        .expect("policy args");
        let Cmd::Policy { data_dir, election } = cli.cmd else {
            panic!("policy subcommand")
        };
        let report = describe_stored(&data_dir, &election).expect("describe");
        assert!(
            report.contains(&hex::encode(params.ballot_rules)),
            "{report}"
        );
    }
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
