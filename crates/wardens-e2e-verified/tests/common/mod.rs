//! Shared e2e harness: a real hub and ν warden nodes in this process with every real proof system
//! (ballot STARK and dummies, selection, zero, tally and complaint proofs), and the verified
//! election setup in the order of spec F5 (eid, CSP issuance, census and dummies, policy).
// Each test binary uses its own subset of the harness.
#![allow(dead_code)]

use std::collections::HashMap;
use std::future::Future;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use ballot::handle::HandleSecret;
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
use node::dummy::StarkDummyProver;
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};
use selection::wardens::{WardensSelectionProver, WardensSelectionVerifier};
use tally_poc::wardens::{WardensTallyProver, WardensTallyVerifier};
use wardens_crypto::{Digest, UserSigningKey, os_rng};
use wardens_hub::dummy::DummyProver;
use wardens_hub::hooks::{FreezeAttack, HubHooks};
use wardens_hub::{HubConfig, HubHandle, HubTimeouts, RegisteredWarden};
use wardens_node::hooks::NodeHooks;
use wardens_node::{WardenConfig, WardenHandle, identity};
use wardens_protocol::ceremony::VerifiedKeySet;
use wardens_protocol::complaint::ComplaintProver;
use wardens_protocol::package::{
    BallotEnvelope, HandleOpening, build_package_with_witness, parse_package,
};
use wardens_protocol::params::{
    ElectionParams, FLAG_VERIFIED, PARAMS_VERSION, RevoteParams, TrustedWardens, census_root,
    compute_election_id, dummy_root, sign_close, sign_create, warden_id,
};
use wardens_protocol::selection::{SelectionProver, SelectionVerifier};
use wardens_protocol::state::ElectionState;
use wardens_protocol::tally_proof::TallyProver;
use wardens_protocol::validator::BallotValidator;
use wardens_protocol::wire::{
    AdmissionError, BatchCommittedResponse, CloseElection, CreateElection, DummyMaterial,
    ErrorCode, ResultResponse, SubmitBatch,
};
use wardens_protocol::zero::ZeroProver;
use wardens_protocol::{ElectionId, VoterId, WardenId};
use wardens_sdk::{EnrolledVoter, HubClient, RetryPolicy, SdkError, Sequencer, Verifiers};
use zero::wardens::{WardensZeroProver, WardensZeroVerifier};

const POLL: Duration = Duration::from_millis(100);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(60);

/// Short hub timeouts, as the wardens e2e happy path uses.
pub fn timeouts() -> HubTimeouts {
    HubTimeouts {
        ack_timeout: Duration::from_secs(20),
        ceremony_timeout: Duration::from_secs(60),
        report_timeout: Duration::from_secs(10),
        ready_deadline: Duration::from_secs(60),
        tally_deadline: Duration::from_secs(180),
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
        selection_deadline: Duration::from_secs(120),
    }
}

pub fn now_s() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_secs()
}

pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_millis() as u64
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

/// What a cluster changes from the default one (`Setup::default()`).
#[derive(Default)]
pub struct Setup {
    /// Tally provers that replace the real one, by committee index.
    pub provers: Vec<(u8, Arc<dyn TallyProver>)>,
    /// Complaint provers that replace the real one, by committee index.
    pub complaint_provers: Vec<(u8, Arc<dyn ComplaintProver>)>,
    /// Committee indexes whose node adds 1 to field 0 of its sums before signing (test hook).
    pub tamper_partial: Vec<u8>,
    /// Committee indexes whose Ready also lists the first final package, which opens (test hook).
    pub list_openable: Vec<u8>,
    /// Committee indexes that NACK the first package of their first verified offer, which
    /// opens (test hook), or the package `lie_about` names once it is set.
    pub nack_openable: Vec<u8>,
    pub lie_about: Arc<Mutex<Option<Digest>>>,
    /// The hub flips one bit of the first package's `e` in every custody offer (test hook).
    pub alter_offered_e: bool,
    /// The hub appends batch 0's first package and proof to every later offer (test hook).
    pub replay_logged: bool,
    /// A dishonest hub's freeze or selection (test hook).
    pub freeze_attack: Option<FreezeAttack>,
    /// Epochs end only on the clock; by default a submission also ends its epoch at once, so
    /// tests sequence batches without waiting (hub test hook `epoch_per_submission`).
    pub clocked_epochs: bool,
    /// Seeds the hub's epoch draws (hub test hook `epoch_seed`).
    pub epoch_seed: Option<u64>,
    /// Hub timeouts instead of [`timeouts`].
    pub timeouts: Option<HubTimeouts>,
    /// Provers that replace the real ones (the benchmark wraps them with timers).
    pub dummy_prover: Option<Arc<dyn DummyProver>>,
    pub selection_prover: Option<Arc<dyn SelectionProver>>,
    pub zero_prover: Option<Arc<dyn ZeroProver>>,
    /// Zero provers that replace the real one, by committee index.
    pub zero_provers: Vec<(u8, Arc<dyn ZeroProver>)>,
    /// A selection verifier that replaces the wardens' real one (the hub keeps its own).
    pub warden_selection_verifier: Option<Arc<dyn SelectionVerifier>>,
    /// More validators that every election's policy is registered with before it is created
    /// (a replacement dummy prover's).
    pub validators: Vec<Arc<StarkValidator>>,
}

pub struct Cluster {
    hub: HubHandle,
    wardens: Vec<WardenHandle>,
    /// Each warden's config, kept so a stopped warden restarts on the same data dir.
    configs: Vec<(WardenId, WardenConfig)>,
    pub validator: Arc<StarkValidator>,
    /// One per warden; each registers the election policy itself.
    warden_validators: Vec<Arc<StarkValidator>>,
    pub hub_db: PathBuf,
    pub trusted: TrustedWardens,
    pub client: HubClient,
    /// Warden ids in ascending order: committee index `k + 1` is `committee[k]`.
    pub committee: Vec<WardenId>,
}

/// One voter: the SDK keystore's enrolment secret and the CSP credential of its voter_id
/// (allowlist identifier `email(i)`).
pub struct Voter {
    pub enrolled: EnrolledVoter,
    pub cred: Credential,
}

/// Hidden-revote params of an election (README "Hidden revotes"): `dummies` dummy voters, each
/// epoch `dummies_min..=dummies_max` dummy ballots.
#[derive(Clone, Copy, Debug)]
pub struct Revotes {
    pub dummies: u32,
    pub epoch_secs: u32,
    pub dummies_min: u32,
    pub dummies_max: u32,
    pub max_epoch_intake: u32,
    pub min_selected: u32,
}

impl Default for Revotes {
    /// One or two dummy ballots per epoch (the params need `dummies_max > dummies_min`) among three
    /// dummy voters; epochs of an hour, so only submissions and the close end them.
    fn default() -> Self {
        Revotes {
            dummies: 3,
            epoch_secs: 3600,
            dummies_min: 1,
            dummies_max: 2,
            max_epoch_intake: 64,
            min_selected: 1,
        }
    }
}

pub struct Election {
    pub policy: StarkElectionParams,
    pub keys: VerifiedKeySet,
    pub circuit: Arc<ElectionCircuit>,
    pub voters: Vec<Voter>,
    /// The sorted dummy voter ids.
    pub dummies: Vec<VoterId>,
    /// The election's CSP, kept to issue credentials after the census is fixed.
    pub csp: Issuer<MemoryStore>,
    organizer: UserSigningKey,
}

/// An election whose `CreateElection` went out; [`Election`] without the key set.
pub struct Posted {
    pub policy: StarkElectionParams,
    pub circuit: Arc<ElectionCircuit>,
    pub voters: Vec<Voter>,
    pub dummies: Vec<VoterId>,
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

    /// An auditor's own `StarkValidator`, so ballot validity does not rest on the wardens.
    pub fn auditor(&self) -> StarkValidator {
        let v = StarkValidator::new();
        v.register(self.policy.clone()).expect("register");
        v
    }
}

/// The real verifiers of a verified election, with `validator` re-checking every ballot proof.
pub fn verifiers(validator: Option<&dyn BallotValidator>) -> Verifiers<'_> {
    Verifiers {
        tally: &WardensTallyVerifier,
        complaints: &WardensComplaintVerifier,
        selection: &WardensSelectionVerifier,
        zero: &WardensZeroVerifier,
        validator,
    }
}

impl Cluster {
    /// Starts the hub and `nu` warden nodes, every real proof system injected, under a fresh
    /// `CARGO_TARGET_TMPDIR/<name>`, and waits until every warden is connected.
    pub async fn start(name: &str, nu: u8) -> Cluster {
        Self::start_with(name, nu, Setup::default()).await
    }

    /// [`Cluster::start`] with the changes of `setup`.
    pub async fn start_with(name: &str, nu: u8, setup: Setup) -> Cluster {
        // Examples (the benchmark) have no CARGO_TARGET_TMPDIR.
        let tmp = option_env!("CARGO_TARGET_TMPDIR").map(PathBuf::from);
        let work =
            (tmp.unwrap_or_else(|| std::env::temp_dir().join("wardens-stark-e2e"))).join(name);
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
        cfg.tally_verifier = Some(Arc::new(WardensTallyVerifier));
        cfg.complaint_verifier = Some(Arc::new(WardensComplaintVerifier));
        cfg.dummy_prover = Some(match &setup.dummy_prover {
            Some(p) => p.clone(),
            None => Arc::new(StarkDummyProver::new(validator.clone())),
        });
        cfg.selection_prover = Some(match &setup.selection_prover {
            Some(p) => p.clone(),
            None => Arc::new(WardensSelectionProver),
        });
        cfg.selection_verifier = Some(Arc::new(WardensSelectionVerifier));
        cfg.zero_verifier = Some(Arc::new(WardensZeroVerifier));
        cfg.hooks = HubHooks {
            epoch_per_submission: !setup.clocked_epochs,
            epoch_seed: setup.epoch_seed,
            ..HubHooks::default()
        };
        cfg.alter_offered_e = setup.alter_offered_e;
        cfg.replay_logged = setup.replay_logged;
        cfg.freeze_attack = setup.freeze_attack;
        let hub_db = cfg.db_path();
        let hub = wardens_hub::run(cfg).await.expect("hub");
        let url = format!("http://{}", hub.addr);
        let mut committee: Vec<WardenId> = keys.iter().map(warden_id).collect();
        committee.sort_unstable();
        let mut wardens = Vec::new();
        let mut configs = Vec::new();
        let mut warden_validators = setup.validators.clone();
        for (dir, pk) in dirs.into_iter().zip(&keys) {
            let pos = committee.iter().position(|w| *w == warden_id(pk));
            let index = u8::try_from(pos.expect("in committee") + 1).expect("index");
            let mut cfg = WardenConfig::with_defaults(url.clone(), dir, trusted.clone());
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
            let zero = setup.zero_provers.iter().find(|(i, _)| *i == index);
            cfg.zero_prover = Some(match (zero, &setup.zero_prover) {
                (Some((_, p)), _) | (None, Some(p)) => p.clone(),
                (None, None) => Arc::new(WardensZeroProver),
            });
            cfg.zero_verifier = Some(Arc::new(WardensZeroVerifier));
            cfg.selection_verifier = Some(match &setup.warden_selection_verifier {
                Some(v) => v.clone(),
                None => Arc::new(WardensSelectionVerifier),
            });
            // One proof at a time per warden bounds memory on CI runners; a short progress
            // period keeps a warden still proving at the close inside `report_timeout`.
            cfg.complaint_threads = 1;
            cfg.timeouts.progress_interval = Duration::from_secs(1);
            cfg.hooks = NodeHooks {
                tamper_partial: setup.tamper_partial.contains(&index),
                list_openable: setup.list_openable.contains(&index),
                nack_openable: setup.nack_openable.contains(&index),
                lie_about: setup.lie_about.clone(),
                ..NodeHooks::default()
            };
            configs.push((warden_id(pk), cfg.clone()));
            wardens.push(wardens_node::run(cfg).await.expect("warden"));
        }
        let client = HubClient::new(&url, Duration::from_secs(60)).expect("client");
        let c = Cluster {
            hub,
            wardens,
            configs,
            validator,
            warden_validators,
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

    /// Creates a verified election in the F5 order (voter `i` at `weights[i]`, dummies at weight 1,
    /// their secrets in `CreateElection.dummies`) and waits for `Ready`, zero packages in. Odd
    /// voters prove their address by email code, even ones come from the allowlist directly.
    #[allow(clippy::too_many_arguments)]
    pub async fn create_election(
        &self,
        rng: &mut StdRng,
        theta: u8,
        mode: BallotMode,
        max_weight: u64,
        level: Level,
        weights: &[u64],
        revotes: Revotes,
    ) -> Election {
        let c = (self.post_election(rng, theta, mode, max_weight, level, weights, revotes)).await;
        let (client, eid) = (&self.client, c.policy.wardens.election_id);
        // The hub serves the key set once the ceremony (zero packages included) is done.
        let key_set = wait_until("key set", CONNECT_TIMEOUT, || async move {
            client.election(&eid).await.ok()?.key_set
        })
        .await;
        let keys = key_set.verify(&self.trusted, None).expect("key set");
        assert_eq!(keys.params, c.policy.wardens);
        wait_until("election ready", CONNECT_TIMEOUT, || async move {
            (client.election(&eid).await.ok()?.state == ElectionState::Ready).then_some(())
        })
        .await;
        Election {
            policy: c.policy,
            keys,
            circuit: c.circuit,
            voters: c.voters,
            dummies: c.dummies,
            csp: c.csp,
            organizer: c.organizer,
        }
    }

    /// [`Cluster::create_election`] up to the `CreateElection` request, waiting for nothing.
    #[allow(clippy::too_many_arguments)]
    pub async fn post_election(
        &self,
        rng: &mut StdRng,
        theta: u8,
        mode: BallotMode,
        max_weight: u64,
        level: Level,
        weights: &[u64],
        revotes: Revotes,
    ) -> Posted {
        let organizer = UserSigningKey::generate(rng);
        let organizer_pk = organizer.public_key().as_bytes().to_vec();
        let mut organizer_nonce = [0u8; 32];
        rng.fill_bytes(&mut organizer_nonce);
        let eid = compute_election_id(&organizer_pk, &organizer_nonce);

        let mut csp_seed = [0u8; 32];
        rng.fill_bytes(&mut csp_seed);
        let csp = Issuer::new(CspSigningKey::from_seed(&csp_seed), MemoryStore::new());
        let dummy_email = |j: u32| format!("dummy-{j}@example.org");
        let csv: String = (weights.iter().enumerate())
            .map(|(i, w)| format!("{},{w}\n", email(i)))
            .chain((0..revotes.dummies).map(|j| format!("{},1\n", dummy_email(j))))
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
                let mut sk_v = [0u8; 32];
                rng.fill_bytes(&mut sk_v);
                let enrolled = EnrolledVoter::new(sk_v);
                let vid = enrolled.voter_id();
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
                Voter { enrolled, cred }
            })
            .collect();
        // The organizer enrols the dummy voters like anyone and hands their secrets to the hub.
        let materials: Vec<DummyMaterial> = (0..revotes.dummies)
            .map(|j| {
                let mut sk = [0u8; 32];
                rng.fill_bytes(&mut sk);
                let vid = wardens_crypto::voter_id_from_secret(&sk);
                let cred = (csp.issue(&*allow, &eid, &dummy_email(j), &vid)).expect("credential");
                DummyMaterial {
                    sk,
                    credential: cred.to_bytes(),
                }
            })
            .collect();
        let mut dummies: Vec<VoterId> = materials.iter().map(DummyMaterial::voter_id).collect();
        dummies.sort_unstable();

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
            end: start + 3600,
            flags: FLAG_VERIFIED,
            organizer_pk,
            census_root: census_root(&census).expect("census root"),
            census_size,
            committee: self.committee.clone(),
            revotes: RevoteParams {
                dummy_root: dummy_root(&dummies).expect("dummy root"),
                dummy_count: revotes.dummies,
                epoch_secs: revotes.epoch_secs,
                dummies_min: revotes.dummies_min,
                dummies_max: revotes.dummies_max,
                max_epoch_intake: revotes.max_epoch_intake,
                min_selected: revotes.min_selected,
            },
        };
        let policy =
            StarkElectionParams::new(params.clone(), csp.public_key(), mode, max_weight, level)
                .expect("policy");
        self.validator.register(policy.clone()).expect("register");
        for v in &self.warden_validators {
            v.register(policy.clone()).expect("register at a warden");
        }
        let circuit = self.validator.get(&eid).expect("registered");
        // The organizer checks every dummy before the election exists (the hub cannot refuse later).
        for m in &materials {
            node::dummy::check_dummy(&policy, m).expect("dummy material");
        }

        let organizer_sig = sign_create(&params, &organizer, &mut os_rng()).expect("sign");
        (self.client)
            .create_election(&CreateElection {
                params: params.clone(),
                census,
                organizer_sig,
                dummies: materials,
            })
            .await
            .expect("create election");
        Posted {
            policy,
            circuit,
            voters,
            dummies,
            csp,
            organizer,
        }
    }

    /// Submits one batch through the SDK sequencer, which checks the custody certificates.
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
        self.wait_terminal_of(&e.id(), timeout).await
    }

    pub async fn wait_terminal_of(&self, eid: &ElectionId, timeout: Duration) -> ResultResponse {
        let (client, eid) = (&self.client, *eid);
        wait_until("terminal state", timeout, || async move {
            let r = client.result(&eid).await.ok()?;
            r.state.is_terminal().then_some(r)
        })
        .await
    }

    /// Logged entries (ballots and dummies) of `e`, in log order.
    pub async fn logged(&self, e: &Election) -> usize {
        let log = self.client.log(&e.id()).await.expect("log");
        let mut n = 0;
        for b in &log.entries {
            n += (self.client.batch_packages(&e.id(), b.batch_no).await)
                .expect("packages")
                .packages
                .len();
        }
        n
    }
}

/// Runs `f` over `jobs` on scoped threads, at most one per available core (or
/// `E2E_PROVE_THREADS`) at a time, which bounds memory, and returns the results in input order.
fn on_cores<T: Sync, R: Send>(jobs: &[T], f: impl Fn(&T) -> R + Sync) -> Vec<R> {
    let cores = std::thread::available_parallelism().map_or(1, |n| n.get());
    let cap = std::env::var("E2E_PROVE_THREADS")
        .ok()
        .and_then(|v| v.parse().ok());
    let width = cap.unwrap_or(cores).clamp(1, cores);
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
            &e.circuit,
            &e.keys,
            v.enrolled.secret(),
            votes,
            &v.cred,
            &mut rng,
        )
        .unwrap_or_else(|err| panic!("ballot of voter {i}: {err}"));
        (env, t.elapsed())
    })
}

/// [`build_ballots`] without the timings.
pub fn envelopes(e: &Election, ballots: &[(usize, Vec<u64>)], seed: u64) -> Vec<BallotEnvelope> {
    (build_ballots(e, ballots, seed).into_iter())
        .map(|(env, _)| env)
        .collect()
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
            sk_v: *v.enrolled.secret(),
            rho: [0; 32],
        };
        rng.fill_bytes(&mut handle.rho);
        let t = handle.handle(&e.id());
        let (mut bytes, package) =
            build_package_with_witness(&e.keys, &t, &lanes, &mut rng).expect("package");
        let opening = HandleOpening {
            voter_id: handle.voter_id(),
            rho: handle.rho,
        };
        let witness = VoterWitness { package, handle };
        edit(&mut bytes, &mut rng);
        let pkg = parse_package(&p.wardens, &bytes).expect("edited package parses");
        let cfg = ProverConfig::from_os().expect("prover config");
        let proof = (e.circuit.prove(&cfg, &pkg, &witness, &v.cred)).expect("ballot proof");
        e.circuit
            .verify(&pkg, &proof)
            .expect("valid for the edited package");
        BallotEnvelope::verified(bytes, opening, proof)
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
