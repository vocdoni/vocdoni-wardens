//! Shared hub test helpers: hub start-up under `CARGO_TARGET_TMPDIR`, deterministic warden
//! identities, an HTTP client and an organizer/voter fixture.
#![allow(dead_code)]
pub mod fake_warden;

use std::path::PathBuf;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use rand::SeedableRng;
use rand::rngs::ChaCha20Rng;
use serde::Serialize;
use serde::de::DeserializeOwned;
use wardens_crypto::{UserSigningKey, WardenPublicKey, WardenSigningKey};
use wardens_hub::{HubConfig, HubHandle, HubTimeouts, RegisteredWarden};
use wardens_protocol::ceremony::VerifiedKeySet;
use wardens_protocol::package::{BallotEnvelope, HandleOpening, build_package};
use wardens_protocol::params::{
    ElectionParams, FLAG_VERIFIED, PARAMS_VERSION, RevoteParams, TrustedWardens, census_root,
    compute_election_id, dummy_root, sign_close, sign_create, voter_id, warden_id,
};
use wardens_protocol::state::ElectionState;
use wardens_protocol::wire::{
    ApiError, CloseElection, CreateElection, DummyMaterial, ElectionInfo, SubmitBatch, decode,
    encode, routes,
};
use wardens_protocol::{ElectionId, VoterId, WardenId};

#[allow(unused_imports)]
pub use fake_warden::{Behavior, FakeWarden, Tally};

pub fn rng(seed: u64) -> ChaCha20Rng {
    ChaCha20Rng::seed_from_u64(seed)
}

/// A fresh, empty directory under `CARGO_TARGET_TMPDIR` (inside `target/`).
pub fn tmpdir(name: &str) -> PathBuf {
    let d = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join("wardens-hub-tests")
        .join(name);
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// Eight warden identities, generated once per test binary.
fn warden_key_bytes() -> &'static Vec<Vec<u8>> {
    static KEYS: OnceLock<Vec<Vec<u8>>> = OnceLock::new();
    KEYS.get_or_init(|| {
        let mut r = rng(0x3A_B0B);
        (0..8)
            .map(|_| WardenSigningKey::generate(&mut r).to_bytes().to_vec())
            .collect()
    })
}

pub fn warden_sk(i: usize) -> WardenSigningKey {
    WardenSigningKey::from_bytes(&warden_key_bytes()[i]).unwrap()
}

pub fn warden_pk(i: usize) -> WardenPublicKey {
    warden_sk(i).public_key()
}

pub fn wid(i: usize) -> WardenId {
    warden_id(&warden_pk(i))
}

/// Wardens `0..n` as the hub registry.
pub fn registered(n: usize) -> Vec<RegisteredWarden> {
    (0..n)
        .map(|i| RegisteredWarden {
            slh_pk: warden_pk(i),
            display_name: format!("warden-{i}"),
        })
        .collect()
}

pub fn trusted(n: usize) -> TrustedWardens {
    TrustedWardens::from_public_keys((0..n).map(warden_pk)).unwrap()
}

/// Short timeouts; tests override what they exercise.
pub fn fast_timeouts() -> HubTimeouts {
    HubTimeouts {
        ack_timeout: Duration::from_secs(20),
        ceremony_timeout: Duration::from_secs(60),
        report_timeout: Duration::from_secs(60),
        tally_deadline: Duration::from_secs(120),
        partial_grace: Duration::from_millis(500),
        tick: Duration::from_millis(100),
        auth_timeout: Duration::from_secs(30),
        ready_deadline: Duration::from_secs(60),
        transfer_idle: Duration::from_secs(60),
        transfer_deadline: Duration::from_secs(900),
        quarantine_timeout: Duration::from_secs(120),
        nack_grace: Duration::from_millis(300),
        reconnect_grace: Duration::from_secs(2),
        progress_stall: Duration::from_secs(60),
        max_tally_deadline: Duration::from_secs(24 * 3600),
        selection_deadline: Duration::from_secs(600),
    }
}

/// The stand-in ballot proof of these tests' dummy ballots (`vec![1]`, as voters attach).
pub fn dummy_prover() -> Arc<dyn wardens_hub::dummy::DummyProver> {
    Arc::new(wardens_hub::dummy::ZeroVoteDummies::new(|_, _| vec![1]))
}

pub fn hub_config(dir: &std::path::Path, n_wardens: usize) -> HubConfig {
    let mut c = HubConfig::with_defaults(
        "127.0.0.1:0".parse().unwrap(),
        dir.to_path_buf(),
        registered(n_wardens),
    );
    c.timeouts = fast_timeouts();
    c.dummy_prover = Some(dummy_prover());
    c.selection_prover = Some(Arc::new(wardens_protocol::testing::WitnessSelectionProver));
    c.selection_verifier = Some(Arc::new(
        wardens_protocol::testing::WitnessSelectionVerifier,
    ));
    c.zero_verifier = Some(Arc::new(wardens_protocol::testing::WitnessZeroVerifier));
    c
}

pub async fn start_hub(config: HubConfig) -> HubHandle {
    wardens_hub::run(config).await.unwrap()
}

pub fn now_s() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

pub fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
}

/// Polls `f` every 50 ms until it returns `Some` or `timeout` elapses.
pub async fn wait_for<T, F, Fut>(timeout: Duration, mut f: F) -> Option<T>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Option<T>>,
{
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        if let Some(v) = f().await {
            return Some(v);
        }
        if tokio::time::Instant::now() >= deadline {
            return None;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

// ---------------------------------------------------------------- HTTP

#[derive(Clone)]
pub struct Http {
    client: reqwest::Client,
    base: String,
}

impl Http {
    pub fn new(addr: std::net::SocketAddr) -> Http {
        Http {
            client: reqwest::Client::new(),
            base: format!("http://{addr}"),
        }
    }

    pub async fn get(&self, path: &str) -> (u16, Vec<u8>) {
        let r = self
            .client
            .get(format!("{}{path}", self.base))
            .send()
            .await
            .unwrap();
        let s = r.status().as_u16();
        (s, r.bytes().await.unwrap().to_vec())
    }

    pub async fn post(&self, path: &str, body: Vec<u8>) -> (u16, Vec<u8>) {
        let r = self
            .client
            .post(format!("{}{path}", self.base))
            .header("content-type", "application/octet-stream")
            .body(body)
            .send()
            .await
            .unwrap();
        let s = r.status().as_u16();
        (s, r.bytes().await.unwrap().to_vec())
    }

    /// POST returning `(status, Retry-After header, body)`.
    pub async fn post_retry_after(
        &self,
        path: &str,
        body: Vec<u8>,
    ) -> (u16, Option<String>, Vec<u8>) {
        let r = self
            .client
            .post(format!("{}{path}", self.base))
            .header("content-type", "application/octet-stream")
            .body(body)
            .send()
            .await
            .unwrap();
        let s = r.status().as_u16();
        let ra = r
            .headers()
            .get("retry-after")
            .map(|v| v.to_str().unwrap().to_string());
        (s, ra, r.bytes().await.unwrap().to_vec())
    }

    pub async fn get_ok<T: DeserializeOwned>(&self, path: &str) -> T {
        let (s, b) = self.get(path).await;
        assert_eq!(s, 200, "GET {path}: {:?}", decode::<ApiError>(&b));
        decode(&b).unwrap()
    }

    pub async fn post_ok<T: DeserializeOwned, B: Serialize>(&self, path: &str, body: &B) -> T {
        let (s, b) = self.post(path, encode(body).unwrap()).await;
        assert_eq!(s, 200, "POST {path}: {:?}", decode::<ApiError>(&b));
        decode(&b).unwrap()
    }

    /// POST that must fail; returns `(status, ApiError)`.
    pub async fn post_err<B: Serialize>(&self, path: &str, body: &B) -> (u16, ApiError) {
        let (s, b) = self.post(path, encode(body).unwrap()).await;
        assert_ne!(s, 200, "POST {path} unexpectedly succeeded");
        (s, decode(&b).unwrap())
    }

    pub async fn info(&self, eid: &ElectionId) -> ElectionInfo {
        self.get_ok(&routes::election(eid)).await
    }

    pub async fn wait_state(
        &self,
        eid: &ElectionId,
        timeout: Duration,
        pred: impl Fn(ElectionState) -> bool,
    ) -> ElectionInfo {
        let this = self.clone();
        let eid = *eid;
        let r = wait_for(timeout, || {
            let this = this.clone();
            let ok = &pred;
            async move {
                let info = this.info(&eid).await;
                ok(info.state).then_some(info)
            }
        })
        .await;
        match r {
            Some(i) => i,
            None => panic!(
                "state wait timed out; now {:?}",
                self.info(&eid).await.state
            ),
        }
    }
}

// ---------------------------------------------------------------- organizer and voters

pub struct Org {
    pub sk: UserSigningKey,
    pub voters: Vec<UserSigningKey>,
    /// Verified elections: each voter's enrolment secret (voter `v` is `enrolled[v]`).
    pub enrolled: Vec<[u8; 32]>,
    pub dummies: Vec<DummyMaterial>,
    pub census: Vec<VoterId>,
    pub params: ElectionParams,
    pub rng: ChaCha20Rng,
}

/// The revote params of these tests' verified elections: one-second epochs with one dummy.
pub fn test_revotes(dummies: &[DummyMaterial]) -> RevoteParams {
    let mut ids: Vec<VoterId> = dummies.iter().map(DummyMaterial::voter_id).collect();
    ids.sort_unstable();
    RevoteParams {
        dummy_root: dummy_root(&ids).unwrap(),
        dummy_count: ids.len() as u32,
        epoch_secs: 1,
        dummies_min: 1,
        dummies_max: 2,
        // Within the entry budget of a 600 s window of 1 s epochs (H1).
        max_epoch_intake: 64,
        min_selected: 1,
    }
}

pub struct ElectionSpec {
    pub nu: u8,
    pub theta: u8,
    pub q: u8,
    pub nf: u8,
    pub voters: usize,
    pub committee: Vec<usize>,
    pub start: u64,
    pub end: u64,
}

impl ElectionSpec {
    /// Committee = wardens `0..nu`, open now for ten minutes.
    pub fn new(nu: u8, theta: u8, q: u8, nf: u8, voters: usize) -> ElectionSpec {
        ElectionSpec {
            nu,
            theta,
            q,
            nf,
            voters,
            committee: (0..usize::from(nu)).collect(),
            start: now_s() - 1,
            end: now_s() + 600,
        }
    }
}

impl Org {
    pub fn new(seed: u64, spec: &ElectionSpec) -> Org {
        let mut r = rng(seed);
        let sk = UserSigningKey::generate(&mut r);
        let voters: Vec<UserSigningKey> = (0..spec.voters)
            .map(|_| UserSigningKey::generate(&mut r))
            .collect();
        let mut census: Vec<VoterId> = voters
            .iter()
            .map(|v| voter_id(v.public_key().as_bytes()))
            .collect();
        census.sort_unstable();
        let organizer_pk = sk.public_key().as_bytes().to_vec();
        let mut organizer_nonce = [0u8; 32];
        rand::Rng::fill_bytes(&mut r, &mut organizer_nonce);
        let params = ElectionParams {
            version: PARAMS_VERSION,
            election_id: compute_election_id(&organizer_pk, &organizer_nonce),
            organizer_nonce,
            nu: spec.nu,
            theta: spec.theta,
            quorum_q: spec.q,
            num_fields: spec.nf,
            max_value: 10,
            start: spec.start,
            end: spec.end,
            flags: 0,
            organizer_pk,
            census_root: census_root(&census).unwrap(),
            census_size: census.len() as u32,
            committee: spec.committee.iter().map(|&i| wid(i)).collect(),
            revotes: RevoteParams::default(),
        };
        Org {
            sk,
            voters,
            enrolled: Vec::new(),
            dummies: Vec::new(),
            census,
            params,
            rng: r,
        }
    }

    /// A verified election (hidden revotes): enrolled voters, two dummy voters, one-second
    /// epochs with one dummy each.
    pub fn verified(seed: u64, spec: &ElectionSpec) -> Org {
        let mut org = Org::new(seed, spec);
        org.enrolled = (0..spec.voters)
            .map(|_| {
                let mut sk = [0u8; 32];
                rand::Rng::fill_bytes(&mut org.rng, &mut sk);
                sk
            })
            .collect();
        org.dummies = (0..2)
            .map(|i| {
                let mut sk = [0u8; 32];
                rand::Rng::fill_bytes(&mut org.rng, &mut sk);
                DummyMaterial {
                    sk,
                    credential: vec![i],
                }
            })
            .collect();
        org.census = org
            .enrolled
            .iter()
            .map(wardens_crypto::voter_id_from_secret)
            .collect();
        org.census.sort_unstable();
        org.params.flags |= FLAG_VERIFIED;
        org.params.census_root = census_root(&org.census).unwrap();
        org.params.census_size = org.census.len() as u32;
        org.params.revotes = test_revotes(&org.dummies);
        org
    }

    /// Voter `v`'s census id.
    pub fn voter(&self, v: usize) -> VoterId {
        match self.enrolled.get(v) {
            Some(sk) => wardens_crypto::voter_id_from_secret(sk),
            None => voter_id(self.voters[v].public_key().as_bytes()),
        }
    }

    pub fn eid(&self) -> ElectionId {
        self.params.election_id
    }

    pub fn create(&mut self) -> CreateElection {
        CreateElection {
            organizer_sig: sign_create(&self.params, &self.sk, &mut self.rng).unwrap(),
            params: self.params.clone(),
            census: self.census.clone(),
            dummies: self.dummies.clone(),
        }
    }

    pub fn close(&mut self) -> CloseElection {
        CloseElection {
            election_id: self.eid(),
            organizer_sig: sign_close(&self.eid(), &self.sk, &mut self.rng).unwrap(),
        }
    }

    /// One ballot of voter `v` with `votes`; in a verified election under a fresh handle, with
    /// its opening and the stand-in proof `vec![1]`.
    pub fn ballot(&mut self, vks: &VerifiedKeySet, v: usize, votes: &[u64]) -> BallotEnvelope {
        if self.params.verified() {
            let opening = HandleOpening::random(self.voter(v), &mut self.rng);
            let t = opening.handle(&self.params.election_id);
            let pkg = build_package(vks, &t, votes, &mut self.rng).unwrap();
            return BallotEnvelope::verified(pkg, opening, vec![1]);
        }
        let sk = &self.voters[v];
        let vid = voter_id(sk.public_key().as_bytes());
        let pkg = build_package(vks, &vid, votes, &mut self.rng).unwrap();
        BallotEnvelope::sign(pkg, sk, &mut self.rng).unwrap()
    }

    pub fn batch(&self, envelopes: Vec<BallotEnvelope>) -> SubmitBatch {
        SubmitBatch {
            election_id: self.eid(),
            envelopes,
        }
    }
}

/// `SubmitBatch` for `eid` (a free function, so ballots can be built in the argument list).
pub fn batch_of(eid: ElectionId, envelopes: Vec<BallotEnvelope>) -> SubmitBatch {
    SubmitBatch {
        election_id: eid,
        envelopes,
    }
}

// ---------------------------------------------------------------- a whole cluster

/// A hub, `n` registered fake wardens (all connected) and an organizer.
pub struct Cluster {
    pub hub: Option<HubHandle>,
    pub dir: PathBuf,
    pub http: Http,
    pub wardens: Vec<FakeWarden>,
    pub n_registered: usize,
}

impl Cluster {
    pub async fn start(name: &str, n: usize, tweak: impl FnOnce(&mut HubConfig)) -> Cluster {
        let dir = tmpdir(name);
        let mut cfg = hub_config(&dir, n);
        tweak(&mut cfg);
        let hub = start_hub(cfg).await;
        let http = Http::new(hub.addr);
        let mut wardens = Vec::new();
        for i in 0..n {
            wardens.push(FakeWarden::connect(hub.addr, i).await);
        }
        Cluster {
            hub: Some(hub),
            dir,
            http,
            wardens,
            n_registered: n,
        }
    }

    pub fn addr(&self) -> std::net::SocketAddr {
        self.hub.as_ref().unwrap().addr
    }

    /// Creates the election and waits for `Ready`; returns the verified key set.
    pub async fn ready(&self, org: &mut Org) -> VerifiedKeySet {
        let body = org.create();
        let _: wardens_protocol::wire::CreateElectionResponse =
            self.http.post_ok(routes::ELECTIONS, &body).await;
        let info = self
            .http
            .wait_state(&org.eid(), sc(Duration::from_secs(30)), |s| {
                s == ElectionState::Ready
            })
            .await;
        info.key_set
            .unwrap()
            .verify(&trusted(self.n_registered), None)
            .unwrap()
    }

    /// Kills the hub and starts a new one on a fresh port over the same data dir; every fake
    /// warden reconnects.
    pub async fn restart(&mut self, tweak: impl FnOnce(&mut HubConfig)) {
        if let Some(h) = self.hub.take() {
            h.kill().await;
        }
        let mut cfg = hub_config(&self.dir, self.n_registered);
        tweak(&mut cfg);
        let hub = start_hub(cfg).await;
        self.http = Http::new(hub.addr);
        for w in &mut self.wardens {
            w.reconnect(hub.addr).await;
        }
        self.hub = Some(hub);
    }

    pub async fn kill(mut self) {
        for w in &mut self.wardens {
            w.disconnect();
        }
        if let Some(h) = self.hub.take() {
            h.kill().await;
        }
    }
}

/// How much slower than the machine these timing tests were tuned on this one is (at least 1):
/// four SLH-DSA signatures at once, as one custody round signs, against their 2.85 s there.
/// Debug builds on a small runner sign far slower; every test timing scales with this.
pub fn slowdown() -> f64 {
    static F: std::sync::OnceLock<f64> = std::sync::OnceLock::new();
    *F.get_or_init(|| {
        let t = std::time::Instant::now();
        std::thread::scope(|s| {
            for i in 0..4 {
                s.spawn(move || {
                    wardens_protocol::batch::CustodyAck::create(
                        [0; 32],
                        0,
                        [0; 32],
                        [0; 32],
                        1,
                        1,
                        &warden_sk(i),
                        &mut wardens_crypto::os_rng(),
                    )
                    .unwrap();
                });
            }
        });
        let raw = t.elapsed().as_secs_f64();
        let f = (raw / 2.85).max(1.0);
        eprintln!("timing slowdown: {f:.2} (four signatures in {raw:.2} s)");
        f
    })
}

/// `d` scaled by [`slowdown`].
pub fn sc(d: Duration) -> Duration {
    d.mul_f64(slowdown())
}
