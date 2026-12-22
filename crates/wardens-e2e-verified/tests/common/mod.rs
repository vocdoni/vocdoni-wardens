//! Shared e2e harness: a real hub and ν warden nodes in this process, all with the ballot and
//! complaint proofs, and the verified election setup in order (eid, weighted census, policy
//! sent with `CreateElection`).

use std::collections::HashMap;
use std::future::Future;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};
use wardens_ballot::mode::BallotMode;
use wardens_ballot::packing::wardens_shape;
use wardens_ballot::params::{StarkElectionParams, ballot_rules};
use wardens_circuit::circuit::ElectionCircuit;
use wardens_circuit::config::ProverConfig;
use wardens_circuit::validator::StarkValidator;
use wardens_circuit::voter::build_ballot;
use wardens_complaint::wardens::{WardensComplaintProver, WardensComplaintVerifier};
use wardens_crypto::{UserSigningKey, WardenSigningKey, os_rng};
use wardens_hub::hooks::{HubCrashPoint, HubHooks};
use wardens_hub::{HubConfig, HubHandle, HubTimeouts, RegisteredWarden};
use wardens_node::hooks::NodeHooks;
use wardens_node::{Proofs, WardenConfig, WardenHandle, identity};
use wardens_protocol::batch::CustodyCertificate;
use wardens_protocol::ceremony::VerifiedKeySet;
use wardens_protocol::complaint::ComplaintProver;
use wardens_protocol::credential::{CspPublicKey, credential_tuple};
use wardens_protocol::package::{
    BallotEnvelope, Package, PackageWitness, build_package_with_witness, full_pkg_digest,
    parse_full_package,
};
use wardens_protocol::params::{
    CensusEntry, ElectionParams, Eligibility, FLAG_VERIFIED, PARAMS_VERSION, TrustedWardens,
    census_root, compute_election_id, sign_close, sign_create, voter_id, warden_id,
};
use wardens_protocol::state::ElectionState;
use wardens_protocol::tags;
use wardens_protocol::tally::LoggedPackage;
use wardens_protocol::wire::{
    AdmissionError, CloseElection, CreateElection, ResultResponse, SubmitBatch, SubmitOutcome,
};
use wardens_protocol::{Digest, ElectionId, VoterId, WardenId};
use wardens_sdk::{Fate, HubClient, RetryPolicy, Sequencer};

/// A submission once its envelopes left the hub's queue (SPEC.md "Ingest queue"): the
/// certificate of the batch that logged them (the last, if several), and the packages held, or
/// refused for lack of quarantine room, instead.
#[derive(Clone, Debug)]
pub struct Committed {
    pub certificate: CustodyCertificate,
    pub quarantined: Vec<Digest>,
    pub refused: Vec<Digest>,
}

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
        offer_backoff: Duration::from_millis(500),
        offer_backoff_max: Duration::from_secs(5),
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

/// What a cluster changes from the honest one (`Setup::default()`).
#[derive(Default)]
pub struct Setup {
    /// Complaint provers that replace the real one, by committee index.
    pub complaint_provers: Vec<(u8, Arc<dyn ComplaintProver>)>,
    /// Committee indexes whose node adds 1 to `S[0]` of its aggregate opening before signing
    /// (test hook).
    pub tamper_partial: Vec<u8>,
    /// Committee indexes whose node adds 1 to `R[0]` of its aggregate opening before signing
    /// (test hook).
    pub tamper_partial_r: Vec<u8>,
    /// Committee indexes whose Ready also lists the first final package, which opens (test hook).
    pub list_openable: Vec<u8>,
    /// Committee indexes that NACK the first package of their first verified offer, which
    /// opens (test hook).
    pub nack_openable: Vec<u8>,
    /// The hub flips one bit of the first package's `cd_1` in every custody offer (test hook).
    pub alter_offered_cd: bool,
    /// The hub appends batch 0's first package and proof to every later offer (test hook).
    pub replay_logged: bool,
    /// Hub timeouts instead of [`timeouts`].
    pub timeouts: Option<HubTimeouts>,
    /// Where the hub stops as if it crashed (test hook).
    pub hub_crash_at: Option<HubCrashPoint>,
    /// No purge at the hub, so a test reads what a finished election recorded (test hook).
    pub hold_purge: bool,
}

pub struct Cluster {
    hub: HubHandle,
    wardens: Vec<WardenHandle>,
    /// Each warden's config, kept so a stopped warden restarts on the same data dir.
    configs: Vec<(WardenId, WardenConfig)>,
    /// The hub's; it registers each policy at `CreateElection`.
    pub validator: Arc<StarkValidator>,
    /// One per warden; each registers the hub-served policy at its key ceremony.
    warden_validators: Vec<Arc<StarkValidator>>,
    pub hub_db: PathBuf,
    pub trusted: TrustedWardens,
    /// The trusted list as a file of the README format holds it: `<slh_pk hex> <name>` lines.
    pub trusted_list: String,
    pub hub_url: String,
    pub client: HubClient,
    /// Warden ids in ascending order: committee index `k + 1` is `committee[k]`.
    pub committee: Vec<WardenId>,
}

/// One voter: signing key and census weight.
pub struct Voter {
    pub sk: UserSigningKey,
    pub weight: u64,
}

pub struct Election {
    pub policy: StarkElectionParams,
    pub keys: VerifiedKeySet,
    pub circuit: Arc<ElectionCircuit>,
    pub voters: Vec<Voter>,
    organizer: UserSigningKey,
    /// CSP mode: the key that signs each voter's credential at its weight (no census).
    pub csp: Option<UserSigningKey>,
}

impl Election {
    pub fn id(&self) -> ElectionId {
        self.policy.wardens.election_id
    }

    /// The CSP's credential signature for voter `i` at `weight`.
    pub fn credential(&self, i: usize, weight: u64) -> Vec<u8> {
        let vid = voter_id(self.voters[i].sk.public_key().as_bytes());
        let tuple = credential_tuple(&self.id(), &vid, weight);
        let csp = self.csp.as_ref().expect("CSP mode");
        csp.sign(tags::sig::CSP_CREDENTIAL, &tuple, &mut os_rng())
            .expect("credential")
    }

    /// The census weight of voter `id`, as a warden or auditor looks it up.
    pub fn weight_of(&self, id: &VoterId) -> u64 {
        (self.voters.iter())
            .find(|v| voter_id(v.sk.public_key().as_bytes()) == *id)
            .map(|v| v.weight)
            .expect("census voter")
    }
}

impl Cluster {
    /// Starts the hub and `nu` warden nodes, each with its own `StarkValidator` and the real
    /// complaint proofs, under a fresh `CARGO_TARGET_TMPDIR/<name>`, with the changes
    /// of `setup`, and waits until every warden is connected.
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
        let trusted_list: String = (keys.iter().enumerate())
            .map(|(i, pk)| {
                let hex: String = pk.as_bytes().iter().map(|b| format!("{b:02x}")).collect();
                format!("{hex} warden-{}\n", i + 1)
            })
            .collect();
        let registry = (keys.iter().enumerate())
            .map(|(i, pk)| RegisteredWarden {
                slh_pk: *pk,
                display_name: format!("warden-{}", i + 1),
            })
            .collect();
        let validator = Arc::new(StarkValidator::new());
        let listen = "127.0.0.1:0".parse().expect("listen address");
        let mut cfg = HubConfig::with_defaults(
            listen,
            work.join("hub"),
            registry,
            validator.clone(),
            Arc::new(WardensComplaintVerifier),
        );
        cfg.timeouts = setup.timeouts.unwrap_or_else(timeouts);
        cfg.allow_any_organizer = true;
        // Ballots are admitted in small batches one after the other: no interval between them.
        cfg.batch_interval = std::time::Duration::ZERO;
        cfg.alter_offered_cd = setup.alter_offered_cd;
        cfg.replay_logged = setup.replay_logged;
        cfg.hold_purge = setup.hold_purge;
        cfg.hooks = HubHooks {
            crash_at: setup.hub_crash_at,
        };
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
            let v = Arc::new(StarkValidator::new());
            warden_validators.push(v.clone());
            let prover = setup.complaint_provers.iter().find(|(i, _)| *i == index);
            let proofs = Proofs {
                validator: v,
                complaint_prover: match prover {
                    Some((_, p)) => p.clone(),
                    None => Arc::new(WardensComplaintProver),
                },
                complaint_verifier: Arc::new(WardensComplaintVerifier),
            };
            let mut cfg = WardenConfig::with_defaults(url.clone(), dir, trusted.clone(), proofs);
            // One proof at a time per warden bounds memory on CI runners; a short progress
            // period keeps a warden still proving at the close inside `report_timeout`.
            cfg.proving_slots = 1;
            cfg.timeouts.progress_interval = Duration::from_secs(1);
            cfg.hooks = NodeHooks {
                tamper_partial: setup.tamper_partial.contains(&index),
                tamper_partial_r: setup.tamper_partial_r.contains(&index),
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
            hub_db,
            trusted,
            trusted_list,
            hub_url: url,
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

    /// Committee member `index`'s config.
    fn config(&self, index: u8) -> &WardenConfig {
        let id = self.committee[usize::from(index) - 1];
        let (_, cfg) = (self.configs.iter().find(|(w, _)| *w == id)).expect("config");
        cfg
    }

    /// Committee member `index`'s database, read only.
    pub fn warden_db(&self, index: u8) -> rusqlite::Connection {
        let path = self.config(index).data_dir.join(wardens_node::DB_FILE);
        let flags = rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY;
        let db = rusqlite::Connection::open_with_flags(path, flags).expect("warden db");
        db.busy_timeout(Duration::from_secs(10))
            .expect("busy timeout");
        db
    }

    /// Committee member `index`'s signing key, as a dishonest warden would use it.
    pub fn warden_key(&self, index: u8) -> WardenSigningKey {
        identity::load_or_create(&self.config(index).data_dir).expect("warden key")
    }

    /// Starts committee member `index` again from its data dir and waits until it is connected.
    pub async fn restart_warden(&mut self, index: u8) {
        let id = self.committee[usize::from(index) - 1];
        let cfg = self.config(index).clone();
        self.wardens
            .push(wardens_node::run(cfg).await.expect("warden"));
        let client = &self.client;
        wait_until("warden reconnected", CONNECT_TIMEOUT, || async move {
            let r = client.wardens().await.ok()?;
            (r.wardens.iter())
                .any(|x| x.warden_id == id && x.connected)
                .then_some(())
        })
        .await;
    }

    /// Creates an election in order (eid, census with voter `i` at `weights[i]`, sorted
    /// by voter id, params and policy, the policy's census check, validator registration,
    /// `CreateElection`) and waits for the verified key set and the `Ready` state.
    pub async fn create_election(
        &self,
        rng: &mut StdRng,
        theta: u8,
        mode: BallotMode,
        max_weight: u64,
        weights: &[u64],
    ) -> Election {
        self.create(rng, theta, mode, max_weight, weights, None)
            .await
    }

    /// [`Cluster::create_election`] in CSP mode with `max_voters`: no census, and each voter's
    /// ballots carry a credential at its weight.
    pub async fn create_csp_election(
        &self,
        rng: &mut StdRng,
        theta: u8,
        mode: BallotMode,
        max_weight: u64,
        weights: &[u64],
        max_voters: u32,
    ) -> Election {
        self.create(rng, theta, mode, max_weight, weights, Some(max_voters))
            .await
    }

    async fn create(
        &self,
        rng: &mut StdRng,
        theta: u8,
        mode: BallotMode,
        max_weight: u64,
        weights: &[u64],
        csp_max: Option<u32>,
    ) -> Election {
        let organizer = UserSigningKey::generate(rng);
        let organizer_pk = organizer.public_key().as_bytes().to_vec();
        let mut organizer_nonce = [0u8; 32];
        rng.fill_bytes(&mut organizer_nonce);
        let eid = compute_election_id(&organizer_pk, &organizer_nonce);

        let voters: Vec<Voter> = (weights.iter())
            .map(|&weight| Voter {
                sk: UserSigningKey::generate(rng),
                weight,
            })
            .collect();
        let mut census: Vec<CensusEntry> = (voters.iter())
            .map(|v| CensusEntry {
                voter_id: voter_id(v.sk.public_key().as_bytes()),
                weight: v.weight,
            })
            .collect();
        census.sort_unstable();
        let csp = csp_max.map(|_| UserSigningKey::generate(rng));
        let census_size = u32::try_from(census.len()).expect("census size");
        let cap = csp_max.unwrap_or(census_size);
        let (num_fields, max_value) = wardens_shape(&mode, max_weight, cap).expect("wardens shape");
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
            flags: FLAG_VERIFIED,
            organizer_pk,
            eligibility: match (&csp, csp_max) {
                (Some(k), Some(max_voters)) => Eligibility::Csp {
                    csp_pk: CspPublicKey::from_user_key(&k.public_key()),
                    max_voters,
                },
                _ => Eligibility::Census {
                    root: census_root(&census).expect("census root"),
                    size: census_size,
                },
            },
            ballot_rules: ballot_rules(&mode, max_weight, cap).expect("ballot rules"),
            committee: self.committee.clone(),
        };
        let policy = StarkElectionParams::new(params.clone(), mode, max_weight).expect("policy");
        if csp.is_some() {
            census.clear();
        } else {
            policy
                .check_census(&census)
                .expect("census within the policy");
        }
        let organizer_sig = sign_create(&params, &organizer, &mut os_rng()).expect("sign");
        (self.client)
            .create_election(&CreateElection {
                params: params.clone(),
                census,
                organizer_sig,
                policy: policy.encode(),
            })
            .await
            .expect("create election");
        // The hub registered the policy it was sent; the prover shares its circuit.
        let circuit = self.validator.get(&eid).expect("registered");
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
        for v in &self.warden_validators {
            assert!(v.get(&eid).is_some(), "a warden keyed without the policy");
        }
        Election {
            policy,
            keys,
            circuit,
            voters,
            organizer,
            csp,
        }
    }

    /// Queues one request through the SDK sequencer and waits until each envelope left the
    /// queue; a logged one's certificate is checked against the trusted list.
    pub async fn submit(&self, e: &Election, envelopes: Vec<BallotEnvelope>) -> Committed {
        let retry = RetryPolicy {
            attempts: 1,
            backoff: Duration::ZERO,
        };
        let digests: Vec<Digest> = (envelopes.iter())
            .map(|x| full_pkg_digest(&e.keys.params, &x.package).expect("digest"))
            .collect();
        let fates = Sequencer::new(self.client.clone(), self.trusted.clone())
            .submit_and_wait(&e.keys, envelopes, retry, Duration::from_secs(600))
            .await
            .expect("submit batch");
        let (mut last, mut quarantined, mut refused) = (None, Vec::new(), Vec::new());
        for (d, f) in digests.iter().zip(fates) {
            match f {
                Fate::Logged {
                    batch_no,
                    certificate,
                    ..
                } => {
                    if last
                        .as_ref()
                        .is_none_or(|(n, _): &(u32, CustodyCertificate)| batch_no > *n)
                    {
                        last = Some((batch_no, certificate));
                    }
                }
                Fate::Refused(AdmissionError::QuarantineFull) => refused.push(*d),
                Fate::Quarantined { .. } | Fate::Rejected { .. } | Fate::Unknown => {
                    quarantined.push(*d)
                }
                Fate::Refused(e) => panic!("refused: {e:?}"),
            }
        }
        Committed {
            certificate: last.expect("a logged batch").1,
            quarantined,
            refused,
        }
    }

    /// Sends envelopes the hub must refuse and returns their per-position admission errors.
    pub async fn reject(
        &self,
        e: &Election,
        envelopes: Vec<BallotEnvelope>,
    ) -> Vec<(u32, AdmissionError)> {
        let req = SubmitBatch {
            election_id: e.id(),
            envelopes,
        };
        let r = self.client.submit(&req).await.expect("answered");
        (0u32..)
            .zip(r.outcomes)
            .map(|(pos, o)| match o {
                SubmitOutcome::Refused { error } => (pos, error),
                o => panic!("{pos}: expected a refusal, got {o:?}"),
            })
            .collect()
    }

    /// Queues envelopes the committee refuses and waits until an offer of them failed (SPEC.md
    /// "Ingest queue": the hub keeps them queued and offers them again, split).
    pub async fn refused_by_custody(&self, e: &Election, envelopes: Vec<BallotEnvelope>) {
        let req = SubmitBatch {
            election_id: e.id(),
            envelopes,
        };
        let r = self.client.submit(&req).await.expect("answered");
        assert!(
            r.outcomes
                .iter()
                .all(|o| matches!(o, SubmitOutcome::Queued { .. })),
            "{r:?}"
        );
        let (client, id) = (self.client.clone(), e.id());
        wait_until("a refused offer", Duration::from_secs(120), || {
            let client = client.clone();
            async move {
                let q = client.queue(&id).await.ok()?;
                (q.failed_offers >= 1).then_some(())
            }
        })
        .await;
    }

    pub async fn close(&self, e: &Election) -> ElectionState {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_secs();
        let close = sign_close(&e.id(), now, &e.organizer, &mut os_rng()).expect("sign close");
        (self.client)
            .close(&CloseElection {
                election_id: e.id(),
                close,
            })
            .await
            .expect("close")
            .state
    }

    /// Every logged package in log order, with its bytes.
    pub async fn logged(&self, e: &Election) -> Vec<(LoggedPackage, Vec<u8>)> {
        let mut out = Vec::new();
        let log = self.client.log(&e.id()).await.expect("log");
        for entry in log.entries {
            let b = (self.client.batch_packages(&e.id(), entry.batch_no).await).expect("batch");
            for (pos, env) in b.envelopes.into_iter().enumerate() {
                let pkg = served(e, &env.package);
                let lp = LoggedPackage {
                    batch_no: entry.batch_no,
                    position: u32::try_from(pos).expect("position"),
                    voter_id: pkg.voter_id,
                    digest: pkg.digest(),
                    cast_at: pkg.cast_at,
                };
                out.push((lp, env.package));
            }
        }
        out
    }

    pub async fn wait_terminal(&self, e: &Election, timeout: Duration) -> ResultResponse {
        let (client, eid) = (&self.client, e.id());
        wait_until("terminal state", timeout, || async move {
            let r = client.result(&eid).await.ok()?;
            r.state.is_terminal().then_some(r)
        })
        .await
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
        let mut env = build_ballot(
            &e.circuit,
            &e.keys,
            &v.sk,
            votes,
            v.weight,
            e.keys.params.start,
            &mut rng,
        )
        .unwrap_or_else(|err| panic!("ballot of voter {i}: {err}"));
        if e.csp.is_some() {
            env.csp_sig = Some(e.credential(*i, v.weight));
        }
        (env, t.elapsed())
    })
}

/// Edits the package bytes of a ballot, and its witness, before it is proved.
pub type Edit = Box<dyn Fn(&mut [u8], &mut PackageWitness, &mut StdRng) + Send + Sync>;

/// [`build_ballots`] with each package edited between building and proving. The ballot STARK
/// binds the package bytes but not that `ct_i` encapsulates the key `seed_i` derives from, so
/// an edited ciphertext or commitment keeps a valid proof.
pub fn build_edited_ballots(
    e: &Election,
    ballots: &[(usize, Vec<u64>, Edit)],
    seed: u64,
) -> Vec<BallotEnvelope> {
    let jobs: Vec<_> = ballots.iter().zip(seed..).collect();
    on_cores(&jobs, |&((i, votes, edit), seed)| {
        let (v, p) = (&e.voters[*i], &e.policy);
        let mut rng = StdRng::seed_from_u64(seed);
        let lanes = (p.packing().pack(&p.mode, votes, v.weight)).expect("pack");
        let vid = voter_id(v.sk.public_key().as_bytes());
        let matrix = e.circuit.matrix();
        let (mut bytes, mut witness) = build_package_with_witness(
            &e.keys,
            matrix,
            &vid,
            v.weight,
            e.keys.params.start,
            &lanes,
            &mut rng,
        )
        .expect("package");
        edit(&mut bytes, &mut witness, &mut rng);
        let pkg = (parse_full_package(&p.wardens, &bytes).expect("edited package parses")).package;
        let cfg = ProverConfig::from_os().expect("prover config");
        let proof = (e.circuit.prove(&cfg, &pkg, &witness, v.weight)).expect("ballot proof");
        e.circuit
            .verify(&pkg, v.weight, &proof)
            .expect("valid for the edited package");
        let mut env = BallotEnvelope::sign(&p.wardens, bytes, &v.sk, &mut rng).expect("sign");
        env.validity_proof = Some(proof);
        env
    })
}

/// The receipt of a ballot built for `e`: `pkgDigest` of its package's public form.
pub fn receipt(e: &Election, package: &[u8]) -> Digest {
    full_pkg_digest(&e.policy.wardens, package).expect("digest")
}

/// A package as the voter built it (full form), parsed into its public form.
pub fn built(e: &Election, package: &[u8]) -> Package {
    (parse_full_package(&e.policy.wardens, package).expect("package")).package
}

/// A package as the hub serves it (the public form), parsed.
pub fn served(e: &Election, package: &[u8]) -> Package {
    wardens_protocol::package::parse_package(&e.policy.wardens, package).expect("package")
}

/// Per-field tally of the last ballot of each voter, each value times the census weight when
/// the mode is weighted.
pub fn expected_tally(e: &Election, ballots: &[(usize, Vec<u64>)]) -> Vec<u64> {
    let last: HashMap<usize, &Vec<u64>> = ballots.iter().map(|(i, v)| (*i, v)).collect();
    let mut tally = vec![0u64; usize::from(e.policy.mode.num_fields)];
    for (i, votes) in last {
        let w = if e.policy.mode.weighted {
            e.voters[i].weight
        } else {
            1
        };
        for (t, v) in tally.iter_mut().zip(votes) {
            *t += w * v;
        }
    }
    tally
}
