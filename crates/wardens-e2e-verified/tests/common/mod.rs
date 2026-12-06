//! Shared e2e harness: a real hub with a `StarkValidator` and ν warden nodes in this process,
//! and the election setup in the order of spec F5 (eid, CSP issuance, census, policy).
// Each test binary uses its own subset of the harness.
#![allow(dead_code)]

use std::collections::HashMap;
use std::future::Future;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use ballot::handle::{HandleSecret, voter_id_from_secret};
use ballot::mode::BallotMode;
use ballot::packing::wardens_shape;
use ballot::params::{Level, StarkElectionParams};
use ballot::witness::VoterWitness;
use circuit::circuit::ElectionCircuit;
use circuit::config::ProverConfig;
use circuit::validator::StarkValidator;
use circuit::voter::build_ballot;
use complaint::wardens::{WardensComplaintProver, WardensComplaintVerifier};
use csp::{
    Allowlist, CapturingSender, Credential, CspSigningKey, EmailOtp, Issuer, MemoryStore,
    OtpConfig, SystemClock,
};
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};
use tally_poc::wardens::{WardensTallyProver, WardensTallyVerifier};
use wardens_crypto::{UserSigningKey, os_rng};
use wardens_hub::{HubConfig, HubHandle, HubTimeouts, RegisteredWarden};
use wardens_node::hooks::NodeHooks;
use wardens_node::{WardenConfig, WardenHandle, identity};
use wardens_protocol::ceremony::VerifiedKeySet;
use wardens_protocol::complaint::ComplaintProver;
use wardens_protocol::package::{BallotEnvelope, build_package_with_witness, parse_package};
use wardens_protocol::params::{
    ElectionParams, FLAG_VERIFIED, PARAMS_VERSION, TrustedWardens, census_root,
    compute_election_id, sign_close, sign_create, warden_id,
};
use wardens_protocol::state::ElectionState;
use wardens_protocol::tally_proof::TallyProver;
use wardens_protocol::wire::{
    AdmissionError, BatchCommittedResponse, CloseElection, CreateElection, ErrorCode,
    ResultResponse, SubmitBatch,
};
use wardens_protocol::{ElectionId, WardenId};
use wardens_sdk::{HubClient, RetryPolicy, SdkError, Sequencer, VerifiedOutcome, verify_election};

const POLL: Duration = Duration::from_millis(100);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);

/// Short hub timeouts, as the wardens e2e happy path uses.
pub fn timeouts() -> HubTimeouts {
    HubTimeouts {
        ack_timeout: Duration::from_secs(20),
        ceremony_timeout: Duration::from_secs(30),
        report_timeout: Duration::from_secs(10),
        ready_deadline: Duration::from_secs(60),
        tally_deadline: Duration::from_secs(120),
        partial_grace: Duration::from_millis(300),
        tick: Duration::from_millis(200),
        auth_timeout: Duration::from_secs(60),
        transfer_idle: Duration::from_secs(60),
        transfer_deadline: Duration::from_secs(900),
        quarantine_timeout: Duration::from_secs(120),
        nack_grace: Duration::from_secs(10),
        reconnect_grace: Duration::from_secs(2),
        progress_stall: Duration::from_secs(60),
        max_tally_deadline: Duration::from_secs(24 * 3600),
    }
}

pub fn now_s() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_secs()
}

/// Polls `f` every [`POLL`] until it yields a value; panics after `timeout`.
pub async fn wait_until<T, F, Fut>(what: &str, timeout: Duration, mut f: F) -> T
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Option<T>>,
{
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        if let Some(v) = f().await {
            return v;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for {what}"
        );
        tokio::time::sleep(POLL).await;
    }
}

/// What a cluster changes from the plain one of `full.rs` (`Setup::default()`).
#[derive(Default)]
pub struct Setup {
    /// Verified mode: elections carry `FLAG_VERIFIED`, the hub checks tally proofs with the real
    /// verifier, and every warden has its own `StarkValidator` and the real tally prover.
    pub verified: bool,
    /// Tally provers that replace the real one, by committee index.
    pub provers: Vec<(u8, Arc<dyn TallyProver>)>,
    /// Complaint provers that replace the real one, by committee index.
    pub complaint_provers: Vec<(u8, Arc<dyn ComplaintProver>)>,
    /// Committee indexes whose node adds 1 to field 0 of its sums before signing (test hook).
    pub tamper_partial: Vec<u8>,
    /// Committee indexes whose Ready also lists the first final package, which opens (test hook).
    pub list_openable: Vec<u8>,
    /// Committee indexes that NACK the first package of their first verified offer, which
    /// opens (test hook).
    pub nack_openable: Vec<u8>,
    /// The hub flips one bit of the first package's `e` in every custody offer (test hook).
    pub alter_offered_e: bool,
    /// The hub appends batch 0's first package and proof to every later offer (test hook).
    pub replay_logged: bool,
    /// Hub timeouts instead of [`timeouts`].
    pub timeouts: Option<HubTimeouts>,
}

pub struct Cluster {
    hub: HubHandle,
    wardens: Vec<WardenHandle>,
    /// Each warden's config, kept so a stopped warden restarts on the same data dir.
    configs: Vec<(WardenId, WardenConfig)>,
    pub validator: Arc<StarkValidator>,
    /// One per warden; each registers the election policy itself.
    warden_validators: Vec<Arc<StarkValidator>>,
    verified: bool,
    pub hub_db: PathBuf,
    pub trusted: TrustedWardens,
    pub client: HubClient,
    /// Warden ids in ascending order: committee index `k + 1` is `committee[k]`.
    pub committee: Vec<WardenId>,
}

/// One voter: envelope signing key, enrolment secret and the CSP credential of its voter_id
/// (allowlist identifier `email(i)`).
pub struct Voter {
    pub sk: UserSigningKey,
    pub sk_v: [u8; 32],
    pub cred: Credential,
}

/// A fresh enrolment secret and its voter_id.
pub fn enrol(rng: &mut StdRng) -> ([u8; 32], [u8; 32]) {
    let mut sk_v = [0u8; 32];
    rng.fill_bytes(&mut sk_v);
    (sk_v, voter_id_from_secret(&sk_v))
}

pub struct Election {
    pub policy: StarkElectionParams,
    pub keys: VerifiedKeySet,
    pub circuit: Arc<ElectionCircuit>,
    pub voters: Vec<Voter>,
    /// The election's CSP, kept to issue credentials after the census is fixed.
    pub csp: Issuer<MemoryStore>,
    organizer: UserSigningKey,
}

/// Allowlist identifier of voter `i`.
pub fn email(i: usize) -> String {
    format!("voter-{i}@example.org")
}

impl Election {
    pub fn id(&self) -> ElectionId {
        self.policy.wardens.election_id
    }
}

impl Cluster {
    /// Starts the hub (with a `StarkValidator`) and `nu` warden nodes under a fresh
    /// `CARGO_TARGET_TMPDIR/<name>` and waits until every warden is connected.
    pub async fn start(name: &str, nu: u8) -> Cluster {
        Self::start_with(name, nu, Setup::default()).await
    }

    /// [`Cluster::start`] with the changes of `setup`.
    pub async fn start_with(name: &str, nu: u8, setup: Setup) -> Cluster {
        let work = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(name);
        // A hub db left by an earlier run would resume elections nobody registered.
        let _ = std::fs::remove_dir_all(&work);
        let mut keys = Vec::new();
        let mut dirs = Vec::new();
        for i in 1..=nu {
            let dir = work.join(format!("warden-{i}"));
            std::fs::create_dir_all(&dir).expect("warden dir");
            keys.push(
                identity::load_or_create(&dir)
                    .expect("warden key")
                    .public_key(),
            );
            dirs.push(dir);
        }
        let trusted = TrustedWardens::from_public_keys(keys.iter().copied()).expect("trusted");
        let registry = (keys.iter().enumerate())
            .map(|(i, pk)| RegisteredWarden {
                slh_pk: *pk,
                display_name: format!("warden-{}", i + 1),
            })
            .collect();
        let validator = Arc::new(StarkValidator::new());
        let listen = "127.0.0.1:0".parse().expect("listen address");
        let mut cfg = HubConfig::with_defaults(listen, work.join("hub"), registry);
        cfg.timeouts = setup.timeouts.unwrap_or_else(timeouts);
        cfg.validator = Some(validator.clone());
        if setup.verified {
            cfg.tally_verifier = Some(Arc::new(WardensTallyVerifier));
            cfg.complaint_verifier = Some(Arc::new(WardensComplaintVerifier));
        }
        cfg.alter_offered_e = setup.alter_offered_e;
        cfg.replay_logged = setup.replay_logged;
        let hub_db = cfg.db_path();
        let hub = wardens_hub::run(cfg).await.expect("hub");
        let url = format!("http://{}", hub.addr);
        let mut committee: Vec<WardenId> = keys.iter().map(warden_id).collect();
        committee.sort_unstable();
        let mut wardens = Vec::new();
        let mut configs = Vec::new();
        let mut warden_validators = Vec::new();
        for (dir, pk) in dirs.into_iter().zip(&keys) {
            let pos = committee.iter().position(|w| *w == warden_id(pk));
            let index = u8::try_from(pos.expect("in committee") + 1).expect("index");
            let mut cfg = WardenConfig::with_defaults(url.clone(), dir, trusted.clone());
            if setup.verified {
                let v = Arc::new(StarkValidator::new());
                cfg.validator = Some(v.clone());
                warden_validators.push(v);
                let prover = setup.provers.iter().find(|(i, _)| *i == index);
                cfg.tally_prover = Some(match prover {
                    Some((_, p)) => p.clone(),
                    None => Arc::new(WardensTallyProver),
                });
                let prover = setup.complaint_provers.iter().find(|(i, _)| *i == index);
                cfg.complaint_prover = Some(match prover {
                    Some((_, p)) => p.clone(),
                    None => Arc::new(WardensComplaintProver),
                });
                cfg.complaint_verifier = Some(Arc::new(WardensComplaintVerifier));
                // One proof at a time per warden bounds memory on CI runners; a short progress
                // period keeps a warden still proving at the close inside `report_timeout`.
                cfg.complaint_threads = 1;
                cfg.timeouts.progress_interval = Duration::from_secs(1);
            }
            cfg.hooks = NodeHooks {
                tamper_partial: setup.tamper_partial.contains(&index),
                list_openable: setup.list_openable.contains(&index),
                nack_openable: setup.nack_openable.contains(&index),
                ..NodeHooks::default()
            };
            configs.push((warden_id(pk), cfg.clone()));
            wardens.push(wardens_node::run(cfg).await.expect("warden"));
        }
        let client = HubClient::new(&url, Duration::from_secs(30)).expect("client");
        let c = Cluster {
            hub,
            wardens,
            configs,
            validator,
            warden_validators,
            verified: setup.verified,
            hub_db,
            trusted,
            client,
            committee,
        };
        let (client, ids) = (&c.client, &c.committee);
        wait_until("wardens connected", CONNECT_TIMEOUT, || async move {
            let r = client.wardens().await.ok()?;
            (ids.iter())
                .all(|w| r.wardens.iter().any(|x| x.warden_id == *w && x.connected))
                .then_some(())
        })
        .await;
        c
    }

    pub async fn shutdown(self) {
        for w in self.wardens {
            w.shutdown().await;
        }
        self.hub.shutdown().await;
    }

    /// Shuts committee member `index` down and waits until the hub sees it disconnected.
    pub async fn stop_warden(&mut self, index: u8) {
        let id = self.committee[usize::from(index) - 1];
        let pos = self.wardens.iter().position(|w| w.warden_id == id);
        self.wardens.remove(pos.expect("running")).shutdown().await;
        let client = &self.client;
        wait_until("warden disconnected", CONNECT_TIMEOUT, || async move {
            let r = client.wardens().await.ok()?;
            (r.wardens.iter())
                .any(|x| x.warden_id == id && !x.connected)
                .then_some(())
        })
        .await;
    }

    /// Starts committee member `index` again from its data dir and waits until it is connected.
    pub async fn restart_warden(&mut self, index: u8) {
        let id = self.committee[usize::from(index) - 1];
        let (_, cfg) = (self.configs.iter().find(|(w, _)| *w == id)).expect("config");
        self.wardens
            .push(wardens_node::run(cfg.clone()).await.expect("warden"));
        let client = &self.client;
        wait_until("warden reconnected", CONNECT_TIMEOUT, || async move {
            let r = client.wardens().await.ok()?;
            (r.wardens.iter())
                .any(|x| x.warden_id == id && x.connected)
                .then_some(())
        })
        .await;
    }

    /// Creates an election in the F5 order (eid, CSP credentials with voter `i` at `weights[i]`,
    /// sorted census, params and policy, validator registration, `CreateElection`) and waits for
    /// the verified key set and the `Ready` state. Odd voters prove their address by email code,
    /// even ones are issued from the allowlist directly.
    pub async fn create_election(
        &self,
        rng: &mut StdRng,
        theta: u8,
        mode: BallotMode,
        max_weight: u64,
        level: Level,
        weights: &[u64],
    ) -> Election {
        let organizer = UserSigningKey::generate(rng);
        let organizer_pk = organizer.public_key().as_bytes().to_vec();
        let mut organizer_nonce = [0u8; 32];
        rng.fill_bytes(&mut organizer_nonce);
        let eid = compute_election_id(&organizer_pk, &organizer_nonce);

        let mut csp_seed = [0u8; 32];
        rng.fill_bytes(&mut csp_seed);
        let csp = Issuer::new(CspSigningKey::from_seed(&csp_seed), MemoryStore::new());
        let csv: String = (weights.iter().enumerate())
            .map(|(i, w)| format!("{},{w}\n", email(i)))
            .collect();
        let allow = Arc::new(Allowlist::from_csv(eid, &csv).expect("allowlist"));
        let outbox = CapturingSender::new();
        let otp = {
            let allow = allow.clone();
            let eligible = move |addr: &str| allow.weight_of(addr);
            EmailOtp::new(
                eid,
                eligible,
                outbox.clone(),
                OtpConfig::default(),
                SystemClock,
            )
        };
        let voters: Vec<Voter> = (0..weights.len())
            .map(|i| {
                let sk = UserSigningKey::generate(rng);
                let (sk_v, vid) = enrol(rng);
                let cred = if i % 2 == 1 {
                    otp.send_code(&email(i)).expect("send code");
                    let (to, code) = outbox.sent().pop().expect("code sent");
                    assert_eq!(to, email(i));
                    csp.issue(&otp, &eid, &(email(i), code), &vid)
                } else {
                    csp.issue(&*allow, &eid, &email(i), &vid)
                }
                .expect("credential");
                assert_eq!(cred.weight, weights[i]);
                Voter { sk, sk_v, cred }
            })
            .collect();

        let mut census: Vec<_> = voters.iter().map(|v| v.cred.voter_id).collect();
        census.sort_unstable();
        let census_size = u32::try_from(census.len()).expect("census size");
        let (num_fields, max_value) =
            wardens_shape(&mode, max_weight, census_size).expect("wardens shape");
        let start = now_s();
        let params = ElectionParams {
            version: PARAMS_VERSION,
            election_id: eid,
            organizer_nonce,
            nu: u8::try_from(self.committee.len()).expect("nu"),
            theta,
            quorum_q: theta,
            num_fields,
            max_value,
            start,
            end: start + 600,
            flags: if self.verified { FLAG_VERIFIED } else { 0 },
            organizer_pk,
            census_root: census_root(&census).expect("census root"),
            census_size,
            committee: self.committee.clone(),
        };
        let policy =
            StarkElectionParams::new(params.clone(), csp.public_key(), mode, max_weight, level)
                .expect("policy");
        self.validator.register(policy.clone()).expect("register");
        for v in &self.warden_validators {
            v.register(policy.clone()).expect("register at a warden");
        }
        let circuit = self.validator.get(&eid).expect("registered");

        let organizer_sig = sign_create(&params, &organizer, &mut os_rng()).expect("sign");
        (self.client)
            .create_election(&CreateElection {
                params: params.clone(),
                census,
                organizer_sig,
            })
            .await
            .expect("create election");
        let client = &self.client;
        let key_set = wait_until("key set", CONNECT_TIMEOUT, || async move {
            client.election(&eid).await.ok()?.key_set
        })
        .await;
        let keys = key_set.verify(&self.trusted, None).expect("key set");
        assert_eq!(keys.params, params);
        wait_until("election ready", CONNECT_TIMEOUT, || async move {
            (client.election(&eid).await.ok()?.state == ElectionState::Ready).then_some(())
        })
        .await;
        Election {
            policy,
            keys,
            circuit,
            voters,
            csp,
            organizer,
        }
    }

    /// Submits one batch through the SDK sequencer, which checks the custody certificate.
    pub async fn submit(
        &self,
        e: &Election,
        envelopes: Vec<BallotEnvelope>,
    ) -> BatchCommittedResponse {
        let retry = RetryPolicy {
            attempts: 1,
            backoff: Duration::ZERO,
        };
        Sequencer::new(self.client.clone(), self.trusted.clone())
            .submit_batch(&e.keys, envelopes, retry)
            .await
            .expect("submit batch")
    }

    /// Submits a batch the hub must reject and returns its per-position admission errors.
    pub async fn reject(
        &self,
        e: &Election,
        envelopes: Vec<BallotEnvelope>,
    ) -> Vec<(u32, AdmissionError)> {
        let req = SubmitBatch {
            election_id: e.id(),
            envelopes,
        };
        match self.client.submit_batch(&req).await {
            Err(SdkError::Api(a)) => {
                assert_eq!(a.code, ErrorCode::BatchRejected, "{a:?}");
                a.batch_errors
            }
            other => panic!("expected BatchRejected, got {other:?}"),
        }
    }

    pub async fn close(&self, e: &Election) -> ElectionState {
        let organizer_sig = sign_close(&e.id(), &e.organizer, &mut os_rng()).expect("sign close");
        (self.client)
            .close(&CloseElection {
                election_id: e.id(),
                organizer_sig,
            })
            .await
            .expect("close")
            .state
    }

    pub async fn wait_terminal(&self, e: &Election, timeout: Duration) -> ResultResponse {
        let (client, eid) = (&self.client, e.id());
        wait_until("terminal state", timeout, || async move {
            let r = client.result(&eid).await.ok()?;
            r.state.is_terminal().then_some(r)
        })
        .await
    }

    /// The SDK's independent verification of the whole election against the trusted set.
    pub async fn verify(&self, e: &Election) -> VerifiedOutcome {
        verify_election(&self.client, &e.id(), &self.trusted)
            .await
            .expect("verify election")
    }
}

/// Runs `f` over `jobs` on scoped threads, at most one per available core at a time (bounds
/// memory on small CI runners), and returns the results in input order.
fn on_cores<T: Sync, R: Send>(jobs: &[T], f: impl Fn(&T) -> R + Sync) -> Vec<R> {
    let width = std::thread::available_parallelism().map_or(1, |n| n.get());
    tokio::task::block_in_place(|| {
        let mut out = Vec::with_capacity(jobs.len());
        for chunk in jobs.chunks(width) {
            std::thread::scope(|s| {
                let handles: Vec<_> = chunk.iter().map(|j| s.spawn(|| f(j))).collect();
                out.extend(
                    handles
                        .into_iter()
                        .map(|h| h.join().expect("prover thread")),
                );
            });
        }
        out
    })
}

/// Builds and proves `(voter, votes)` ballots on [`on_cores`], each with its build time.
/// Package randomness comes from `seed`; proving salts and blinding from the OS.
pub fn build_ballots(
    e: &Election,
    ballots: &[(usize, Vec<u64>)],
    seed: u64,
) -> Vec<(BallotEnvelope, Duration)> {
    let jobs: Vec<_> = ballots.iter().zip(seed..).collect();
    on_cores(&jobs, |&((i, votes), seed)| {
        let v = &e.voters[*i];
        let mut rng = StdRng::seed_from_u64(seed);
        let t = Instant::now();
        let env = build_ballot(
            &e.circuit, &e.keys, &v.sk, &v.sk_v, votes, &v.cred, &mut rng,
        )
        .unwrap_or_else(|err| panic!("ballot of voter {i}: {err}"));
        (env, t.elapsed())
    })
}

/// Edits the package bytes of a ballot before it is proved.
pub type Edit = Box<dyn Fn(&mut [u8], &mut StdRng) + Send + Sync>;

/// [`build_ballots`] with each package edited between building and proving. The ballot STARK
/// binds the package bytes but not that `ct_i` encapsulates `K_i`, so an edited ciphertext
/// keeps a valid proof.
pub fn build_edited_ballots(
    e: &Election,
    ballots: &[(usize, Vec<u64>, Edit)],
    seed: u64,
) -> Vec<BallotEnvelope> {
    let jobs: Vec<_> = ballots.iter().zip(seed..).collect();
    on_cores(&jobs, |&((i, votes, edit), seed)| {
        let (v, p) = (&e.voters[*i], &e.policy);
        let mut rng = StdRng::seed_from_u64(seed);
        let lanes = (p.packing().pack(&p.mode, votes, v.cred.weight)).expect("pack");
        let mut handle = HandleSecret {
            sk_v: v.sk_v,
            rho: [0; 32],
        };
        rng.fill_bytes(&mut handle.rho);
        let t = handle.handle(&e.id());
        let (mut bytes, package) =
            build_package_with_witness(&e.keys, &t, &lanes, &mut rng).expect("package");
        let witness = VoterWitness { package, handle };
        edit(&mut bytes, &mut rng);
        let pkg = parse_package(&p.wardens, &bytes).expect("edited package parses");
        let cfg = ProverConfig::from_os().expect("prover config");
        let proof = (e.circuit.prove(&cfg, &pkg, &witness, &v.cred)).expect("ballot proof");
        e.circuit
            .verify(&pkg, &proof)
            .expect("valid for the edited package");
        let mut env = BallotEnvelope::sign(bytes, &v.sk, &mut rng).expect("sign");
        env.validity_proof = Some(proof);
        env
    })
}

/// Per-field tally of the last ballot of each voter, each value times the credential weight
/// when the mode is weighted.
pub fn expected_tally(e: &Election, ballots: &[(usize, Vec<u64>)]) -> Vec<u64> {
    let last: HashMap<usize, &Vec<u64>> = ballots.iter().map(|(i, v)| (*i, v)).collect();
    let mut tally = vec![0u64; usize::from(e.policy.mode.num_fields)];
    for (i, votes) in last {
        let w = if e.policy.mode.weighted {
            e.voters[i].cred.weight
        } else {
            1
        };
        for (t, v) in tally.iter_mut().zip(votes) {
            *t += w * v;
        }
    }
    tally
}
