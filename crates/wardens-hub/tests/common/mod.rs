//! Shared hub test helpers: hub start-up under `CARGO_TARGET_TMPDIR`, deterministic warden
//! identities, an HTTP client and an organizer/voter fixture.
#![allow(dead_code)]
pub mod body_files;
pub mod body_route;
pub mod explorer;
pub mod fake_warden;
pub mod readiness;

use std::path::PathBuf;
use std::sync::OnceLock;
use std::time::Duration;

use std::sync::Arc;

use rand::SeedableRng;
use rand::rngs::ChaCha20Rng;
use serde::Serialize;
use serde::de::DeserializeOwned;
use wardens_ballot::params::StarkElectionParams;
use wardens_ballot::testing::{DigestBoundProof, test_policy, with_fake_proof};
use wardens_ballot::validator::PolicyValidator;
use wardens_crypto::Fp;
use wardens_crypto::lattice::Matrix;
use wardens_crypto::{UserSigningKey, WardenPublicKey, WardenSigningKey};
use wardens_hub::{HubConfig, HubHandle, HubTimeouts, RegisteredWarden};
use wardens_protocol::batch::CustodyCertificate;
use wardens_protocol::ceremony::VerifiedKeySet;
use wardens_protocol::credential::{CspPublicKey, credential_tuple};
use wardens_protocol::package::{BallotEnvelope, build_package, build_package_from_shares};
use wardens_protocol::params::{
    CensusEntry, ElectionParams, Eligibility, PARAMS_VERSION, TrustedWardens, census_root,
    compute_election_id, sign_close, sign_create, voter_id, warden_id,
};
use wardens_protocol::state::ElectionState;
use wardens_protocol::tags;
use wardens_protocol::wire::{
    ApiError, CloseElection, CreateElection, ElectionInfo, LogResponse, PROTOCOL_HEADER,
    PROTOCOL_VERSION, PackageStatus, SubmitBatch, SubmitOutcome, SubmitResponse, decode, encode,
    routes,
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

/// `MAX_NU` warden identities, generated once per test binary.
fn warden_key_bytes() -> &'static Vec<Vec<u8>> {
    static KEYS: OnceLock<Vec<Vec<u8>>> = OnceLock::new();
    KEYS.get_or_init(|| {
        let mut r = rng(0x3A_B0B);
        (0..usize::from(wardens_protocol::params::MAX_NU))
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
        partial_grace: Duration::from_millis(300),
        tick: Duration::from_millis(100),
        auth_timeout: Duration::from_secs(30),
        ready_deadline: Duration::from_secs(60),
        transfer_idle: Duration::from_secs(60),
        transfer_deadline: Duration::from_secs(900),
        quarantine_timeout: Duration::from_secs(120),
        nack_grace: Duration::from_millis(300),
        reconnect_grace: Duration::from_secs(2),
        progress_stall: Duration::from_secs(60),
        offer_backoff: Duration::from_millis(200),
        offer_backoff_max: Duration::from_secs(2),
    }
}

/// Refuses every complaint: the fake wardens prove none; the complaint tests inject their own.
pub struct RefuseAll;

impl wardens_protocol::complaint::ComplaintVerifier for RefuseAll {
    fn verify(
        &self,
        _: &ElectionParams,
        _: u8,
        _: &[u8],
        _: &wardens_crypto::Ciphertext,
        _: &wardens_protocol::Digest,
        _: &wardens_protocol::complaint::ComplaintClaim,
        _: &[u8],
    ) -> Result<(), wardens_protocol::complaint::ComplaintError> {
        Err(wardens_protocol::complaint::ComplaintError::Invalid(
            "test hub: no complaint is valid".into(),
        ))
    }
}

/// A test's own proof check: [`with_policies`] gives it the fake's policy registry.
pub trait ProofCheck: Send + Sync {
    fn check(
        &self,
        params: &ElectionParams,
        package: &wardens_protocol::package::Package,
        weight: u64,
        proof: Option<&[u8]>,
    ) -> Result<(), wardens_protocol::validator::ValidityError>;
}

impl<T: ProofCheck + ?Sized> ProofCheck for Arc<T> {
    fn check(
        &self,
        params: &ElectionParams,
        package: &wardens_protocol::package::Package,
        weight: u64,
        proof: Option<&[u8]>,
    ) -> Result<(), wardens_protocol::validator::ValidityError> {
        (**self).check(params, package, weight, proof)
    }
}

/// `check` is the test's, after the registered policy matched the params; registration,
/// `serves`, `max_weight` and `check_census` are `DigestBoundProof`'s.
struct Policies<V>(V, DigestBoundProof);

impl<V: ProofCheck> wardens_protocol::validator::BallotValidator for Policies<V> {
    fn check(
        &self,
        params: &ElectionParams,
        package: &wardens_protocol::package::Package,
        weight: u64,
        proof: Option<&[u8]>,
    ) -> Result<(), wardens_protocol::validator::ValidityError> {
        self.1.serves(params)?;
        self.0.check(params, package, weight, proof)
    }

    fn serves(
        &self,
        params: &ElectionParams,
    ) -> Result<(), wardens_protocol::validator::ValidityError> {
        self.1.serves(params)
    }

    fn max_weight(&self, params: &ElectionParams) -> Option<u64> {
        self.1.max_weight(params)
    }

    fn check_census(
        &self,
        params: &ElectionParams,
        census: &[CensusEntry],
    ) -> Result<(), wardens_protocol::validator::ValidityError> {
        self.1.check_census(params, census)
    }
}

impl<V: ProofCheck> PolicyValidator for Policies<V> {
    fn register(
        &self,
        policy: &StarkElectionParams,
    ) -> Result<(), wardens_protocol::validator::ValidityError> {
        self.1.register(policy)
    }

    fn unregister(&self, election_id: &ElectionId) {
        self.1.unregister(election_id)
    }
}

/// A validator whose proof check is `v`'s.
pub fn with_policies<V: ProofCheck + 'static>(v: V) -> Arc<dyn PolicyValidator> {
    Arc::new(Policies(v, DigestBoundProof::new()))
}

/// A hub of `n_wardens` registered wardens with the fake ballot validator (`DigestBoundProof`)
/// and [`RefuseAll`].
pub fn hub_config(dir: &std::path::Path, n_wardens: usize) -> HubConfig {
    let mut c = HubConfig::with_defaults(
        "127.0.0.1:0".parse().unwrap(),
        dir.to_path_buf(),
        registered(n_wardens),
        Arc::new(DigestBoundProof::new()),
        Arc::new(RefuseAll),
    );
    c.timeouts = fast_timeouts();
    c.allow_any_organizer = true;
    // A lone test ballot forms its batch soon; tests of the linger set their own.
    c.batch_linger = Duration::from_millis(20);
    c.batch_interval = Duration::ZERO;
    c
}

/// Byte of `flags` in `canonical(params)`: version, id, nonce, four u8, three u64.
const FLAGS_AT: usize = 1 + 32 + 32 + 4 + 3 * 8;

/// Ends every live election of the file (`failed_tally_timeout`) and sets `FLAG_VERIFIED` in
/// every election's params: what schema 22 asks of a file before it migrates it.
pub fn finish_and_verify(path: &std::path::Path) {
    let c = rusqlite::Connection::open(path).unwrap();
    let rows: Vec<(Vec<u8>, Vec<u8>)> = c
        .prepare("SELECT election_id, params FROM elections")
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    for (id, mut p) in rows {
        p[FLAGS_AT] |= wardens_protocol::params::FLAG_VERIFIED;
        c.execute(
            "UPDATE elections SET params = ?2 WHERE election_id = ?1",
            rusqlite::params![id, p],
        )
        .unwrap();
    }
    c.execute(
        "UPDATE elections SET state = 'failed_tally_timeout'
         WHERE state IN ('key_ceremony', 'ready', 'closing', 'tallying')",
        [],
    )
    .unwrap();
}

/// Turns a file of the current schema without bodies back into 22, as a hub of the previous release left
/// it, also with elections created at 23 (which `downgrade_to_22` refuses), so a test can reach
/// the older downgrade steps.
pub fn back_to_22(path: &std::path::Path) {
    rusqlite::Connection::open(path)
        .unwrap()
        .execute_batch(
            "DROP TABLE cts_keys;
             DROP TRIGGER cts_gone_when_terminal;
             DROP TRIGGER ballot_bodies_purged;
             DROP TRIGGER ballot_bodies_written_once;
             DROP TRIGGER ballot_bodies_unlinked;
             DROP TRIGGER ballot_bodies_hashed;
             DROP INDEX ballot_bodies_by_hash;
             DROP TABLE body_unlinks;
             ALTER TABLE ballot_bodies DROP COLUMN body_hash;
             ALTER TABLE ballot_bodies DROP COLUMN proof_purged;
             DROP TRIGGER ingest_queue_written_once;
             ALTER TABLE ingest_queue DROP COLUMN env_bytes;
             DROP TRIGGER freezes_set_once;
             ALTER TABLE freezes DROP COLUMN proofs_root;
             DROP TABLE proofs_tree;
             ALTER TABLE elections DROP COLUMN proof_purge;
             PRAGMA user_version = 22;",
        )
        .unwrap();
    // As schemas 20 and 22 wrote them, byte for byte (`sqlite_schema` keeps the text).
    rusqlite::Connection::open(path)
        .unwrap()
        .execute_batch(
            r#"
CREATE TRIGGER IF NOT EXISTS ingest_queue_written_once BEFORE UPDATE OF election_id, seq,
    pkg_digest, voter_id, nonce, cast_at, received_at, bytes, body_id, head, pkg_len ON ingest_queue
BEGIN SELECT RAISE(ABORT, 'a queued envelope is written once'); END;
CREATE TRIGGER IF NOT EXISTS freezes_set_once BEFORE UPDATE ON freezes
WHEN OLD.certificate IS NOT NULL OR NEW.counted_set_digest != OLD.counted_set_digest
    OR NEW.sums != OLD.sums
BEGIN SELECT RAISE(ABORT, 'a freeze is written once'); END;
CREATE TRIGGER IF NOT EXISTS ballot_bodies_written_once BEFORE UPDATE ON ballot_bodies
BEGIN SELECT RAISE(ABORT, 'a ballot body is written once'); END;
CREATE TRIGGER IF NOT EXISTS cts_gone_when_terminal AFTER UPDATE OF state ON elections
WHEN NEW.state IN ('finished', 'failed_ceremony_timeout', 'failed_tally_timeout', 'failed_inconsistent')
BEGIN DELETE FROM cts WHERE election_id = NEW.election_id; END;
"#,
        )
        .unwrap();
    rusqlite::Connection::open(path)
        .unwrap()
        .execute_batch(wardens_hub::store::BODY_PARTS_20)
        .unwrap();
}

/// Turns a schema 23 file back into 21, as a hub of the previous release left it (no command
/// does: schema 22 does not go back), so a test can reach the older downgrade steps.
pub fn back_to_21(path: &std::path::Path) {
    back_to_22(path);
    rusqlite::Connection::open(path)
        .unwrap()
        .execute_batch(
            "DROP TABLE election_policies;
             CREATE TABLE exclusion_reports (
                 election_id BLOB NOT NULL REFERENCES elections(election_id),
                 idx         INTEGER NOT NULL CHECK (idx BETWEEN 1 AND 16),
                 report      BLOB NOT NULL,
                 frozen      INTEGER NOT NULL DEFAULT 0 CHECK (frozen IN (0, 1)),
                 received_at INTEGER NOT NULL,
                 PRIMARY KEY (election_id, idx)
             ) STRICT;
             PRAGMA user_version = 21;",
        )
        .unwrap();
}

pub async fn start_hub(config: HubConfig) -> HubHandle {
    wardens_hub::run(config).await.unwrap()
}

/// Connects warden `i` and returns it with its session's fetch token (body route seats).
pub async fn connect_with_token(addr: std::net::SocketAddr, i: usize) -> (FakeWarden, [u8; 32]) {
    let w = FakeWarden::connect(addr, i).await;
    let token = w.fetch_token();
    (w, token)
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

/// Sends `req`, sending it again (up to 3 times) when the connection broke before any response:
/// an EPIPE or reset while the body was written means the hub did not take the request.
async fn send(req: reqwest::RequestBuilder) -> reqwest::Response {
    for _ in 0..2 {
        match req.try_clone().expect("buffered body").send().await {
            Ok(r) => return r,
            Err(e) if connection_broke(&e) => continue,
            Err(e) => panic!("{e:?}"),
        }
    }
    req.send().await.unwrap()
}

fn connection_broke(e: &reqwest::Error) -> bool {
    let mut src: Option<&(dyn std::error::Error + 'static)> = Some(e);
    while let Some(s) = src {
        if let Some(io) = s.downcast_ref::<std::io::Error>() {
            use std::io::ErrorKind::{
                BrokenPipe, ConnectionAborted, ConnectionReset, UnexpectedEof,
            };
            return matches!(
                io.kind(),
                BrokenPipe | ConnectionReset | ConnectionAborted | UnexpectedEof
            );
        }
        src = s.source();
    }
    false
}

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

    /// GET returning `(status, Cache-Control header)`.
    pub async fn get_cache(&self, path: &str) -> (u16, Option<String>) {
        let r = (self.client.get(format!("{}{path}", self.base)))
            .send()
            .await
            .unwrap();
        let cc = (r.headers().get("cache-control")).map(|v| v.to_str().unwrap().to_string());
        (r.status().as_u16(), cc)
    }

    /// POST with the protocol header, as the SDKs send it.
    pub async fn post(&self, path: &str, body: Vec<u8>) -> (u16, Vec<u8>) {
        let (s, _, b) = self.post_retry_after(path, body).await;
        (s, b)
    }

    /// POST without the protocol header.
    pub async fn post_bare(&self, path: &str, body: Vec<u8>) -> (u16, Vec<u8>) {
        let r = self
            .client
            .post(format!("{}{path}", self.base))
            .header("content-type", "application/octet-stream")
            .body(body);
        let r = send(r).await;
        let s = r.status().as_u16();
        (s, r.bytes().await.unwrap().to_vec())
    }

    /// POST (protocol header included) returning `(status, Retry-After header, body)`.
    pub async fn post_retry_after(
        &self,
        path: &str,
        body: Vec<u8>,
    ) -> (u16, Option<String>, Vec<u8>) {
        let r = self
            .client
            .post(format!("{}{path}", self.base))
            .header("content-type", "application/octet-stream")
            .header(PROTOCOL_HEADER, PROTOCOL_VERSION.to_string())
            .body(body);
        let r = send(r).await;
        let s = r.status().as_u16();
        let ra = r
            .headers()
            .get("retry-after")
            .map(|v| v.to_str().unwrap().to_string());
        (s, ra, r.bytes().await.unwrap().to_vec())
    }

    pub async fn get_ok<T: DeserializeOwned + Serialize>(&self, path: &str) -> T {
        let (s, b) = self.get(path).await;
        assert_eq!(s, 200, "GET {path}: {:?}", decode::<ApiError>(&b));
        decode(&b).unwrap()
    }

    pub async fn post_ok<T: DeserializeOwned + Serialize, B: Serialize>(
        &self,
        path: &str,
        body: &B,
    ) -> T {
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

    /// `POST /batches`: the 202 outcomes, one per envelope.
    pub async fn submit(&self, batch: &SubmitBatch) -> Vec<SubmitOutcome> {
        let path = routes::batches(&batch.election_id);
        let (s, b) = self.post(&path, encode(batch).unwrap()).await;
        assert_eq!(s, 202, "POST {path}: {:?}", decode::<ApiError>(&b));
        decode::<SubmitResponse>(&b).unwrap().outcomes
    }

    /// `POST /batches` refused as a whole: `(status, ApiError)`.
    pub async fn submit_err(&self, batch: &SubmitBatch) -> (u16, ApiError) {
        self.post_err(&routes::batches(&batch.election_id), batch)
            .await
    }

    pub async fn status(&self, eid: &ElectionId, d: &wardens_protocol::Digest) -> PackageStatus {
        self.get_ok(&routes::package(eid, d)).await
    }

    /// The status of each of `digests` once none is `Queued` any more.
    pub async fn settle(
        &self,
        eid: &ElectionId,
        digests: &[wardens_protocol::Digest],
        timeout: Duration,
    ) -> Vec<PackageStatus> {
        let mut out = Vec::new();
        for d in digests {
            let s = wait_for(timeout, || async {
                let s = self.status(eid, d).await;
                (!matches!(s, PackageStatus::Queued { .. })).then_some(s)
            })
            .await;
            out.push(s.unwrap_or_else(|| panic!("still queued after {timeout:?}")));
        }
        out
    }

    /// Submits `batch` and waits until each envelope left the queue (SPEC.md "Ingest queue"):
    /// what the synchronous submission answered before, from the status and log routes.
    pub async fn submit_settled(&self, params: &ElectionParams, batch: &SubmitBatch) -> Settled {
        let outcomes = self.submit(batch).await;
        let eid = batch.election_id;
        let digests: Vec<_> = (batch.envelopes.iter())
            .map(|e| wardens_protocol::package::full_pkg_digest(params, &e.package).unwrap())
            .collect();
        let statuses = self
            .settle(&eid, &digests, sc(Duration::from_secs(60)))
            .await;
        let batches: std::collections::BTreeSet<u32> = (statuses.iter())
            .filter_map(|s| match s {
                PackageStatus::Logged { batch_no, .. } => Some(*batch_no),
                _ => None,
            })
            .collect();
        let entry = match batches.last() {
            Some(n) => {
                let log: LogResponse = self.get_ok(&routes::log(&eid)).await;
                Some(log.entries[*n as usize].clone())
            }
            None => None,
        };
        Settled {
            outcomes,
            digests,
            statuses,
            batches: batches.into_iter().collect(),
            certificate: entry.as_ref().map(|e| e.cert.clone()),
            log_head: entry.map(|e| e.log_head),
        }
    }

    /// Each envelope's fate once settled: its status, or the error that refused it at the
    /// request or out of the queue.
    pub async fn submit_each(
        &self,
        params: &ElectionParams,
        batch: &SubmitBatch,
    ) -> Vec<Result<PackageStatus, wardens_protocol::wire::AdmissionError>> {
        let r = self.submit_settled(params, batch).await;
        r.outcomes
            .iter()
            .zip(r.statuses)
            .map(|(o, s)| match (o, s) {
                (SubmitOutcome::Refused { error }, _) => Err(*error),
                (_, PackageStatus::Refused { error, .. }) => Err(error),
                (_, s) => Ok(s),
            })
            .collect()
    }

    /// [`Self::submit_settled`] of a batch whose envelopes are all logged, in one batch.
    pub async fn submit_logged(&self, params: &ElectionParams, batch: &SubmitBatch) -> Settled {
        let r = self.submit_settled(params, batch).await;
        assert!(
            r.statuses
                .iter()
                .all(|s| matches!(s, PackageStatus::Logged { .. })),
            "{:?}",
            r.statuses
        );
        assert_eq!(r.batches.len(), 1, "logged in one batch");
        r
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

/// A submission whose envelopes all left the queue.
#[derive(Clone, Debug)]
pub struct Settled {
    pub outcomes: Vec<SubmitOutcome>,
    /// `pkgDigest` of each envelope, in request order.
    pub digests: Vec<wardens_protocol::Digest>,
    pub statuses: Vec<PackageStatus>,
    /// The batches that logged them, ascending.
    pub batches: Vec<u32>,
    /// Of the last of those batches.
    pub certificate: Option<CustodyCertificate>,
    pub log_head: Option<wardens_protocol::Digest>,
}

impl Settled {
    pub fn cert(&self) -> &CustodyCertificate {
        self.certificate.as_ref().expect("a logged batch")
    }

    pub fn head(&self) -> wardens_protocol::Digest {
        self.log_head.expect("a logged batch")
    }

    /// The digests whose status matches `f`, in request order.
    pub fn digests_where(
        &self,
        f: impl Fn(&PackageStatus) -> bool,
    ) -> Vec<wardens_protocol::Digest> {
        (self.digests.iter().zip(&self.statuses))
            .filter(|(_, s)| f(s))
            .map(|(d, _)| *d)
            .collect()
    }
}

// ---------------------------------------------------------------- organizer and voters

/// Weight-1 entries of sorted ids.
pub fn unit_census(ids: &[VoterId]) -> Vec<CensusEntry> {
    ids.iter().map(|id| CensusEntry::unit(*id)).collect()
}

pub struct Org {
    pub sk: UserSigningKey,
    pub voters: Vec<UserSigningKey>,
    pub census: Vec<VoterId>,
    pub params: ElectionParams,
    /// The test policy the params' `ballot_rules` bind (`wardens_ballot::testing::test_policy`),
    /// sent with [`Org::create`].
    pub policy: StarkElectionParams,
    pub rng: ChaCha20Rng,
    /// CSP mode: the CSP key that signs every voter's credential (weight 1).
    pub csp: Option<UserSigningKey>,
    /// The matrix of the election it was expanded for.
    matrix: Option<(ElectionId, Matrix)>,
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
            eligibility: Eligibility::Census {
                root: census_root(&unit_census(&census)).unwrap(),
                size: census.len() as u32,
            },
            ballot_rules: [0x52; 32],
            committee: spec.committee.iter().map(|&i| wid(i)).collect(),
        };
        let mut params = params;
        let policy = test_policy(&mut params);
        Org {
            sk,
            voters,
            census,
            params,
            policy,
            rng: r,
            csp: None,
            matrix: None,
        }
    }

    /// [`Org::new`] in CSP mode: no census, at most `max_voters` distinct voters, and every
    /// ballot carries a weight-1 credential of a fixed CSP key.
    pub fn new_csp(seed: u64, spec: &ElectionSpec, max_voters: u32) -> Org {
        let mut org = Org::new(seed, spec);
        let csp = UserSigningKey::from_seed(&[0xC5; 32]);
        org.params.eligibility = Eligibility::Csp {
            csp_pk: CspPublicKey::from_user_key(&csp.public_key()),
            max_voters,
        };
        org.csp = Some(csp);
        org.repolicy();
        org
    }

    /// The election under `mode` and `max_weight` instead of the test mode: its lanes, lane
    /// maximum and rules follow them.
    pub fn with_mode(&mut self, mode: wardens_ballot::mode::BallotMode, max_weight: u64) {
        let cap = self.params.voter_cap();
        let (lanes, max_value) =
            wardens_ballot::packing::wardens_shape(&mode, max_weight, cap).unwrap();
        (self.params.num_fields, self.params.max_value) = (lanes, max_value);
        self.params.ballot_rules =
            wardens_ballot::params::ballot_rules(&mode, max_weight, cap).unwrap();
        self.policy = StarkElectionParams::new(self.params.clone(), mode, max_weight).unwrap();
    }

    /// Derives the test policy of the params again, after a test changed them (window,
    /// eligibility, committee): `max_value` and `ballot_rules` follow it.
    pub fn repolicy(&mut self) {
        self.policy = test_policy(&mut self.params);
    }

    /// The CSP signature over `(eid, voter v, weight)`.
    pub fn credential(&mut self, v: usize, weight: u64) -> Vec<u8> {
        let vid = voter_id(self.voters[v].public_key().as_bytes());
        let tuple = credential_tuple(&self.eid(), &vid, weight);
        let csp = self.csp.as_ref().expect("CSP mode");
        csp.sign(tags::sig::CSP_CREDENTIAL, &tuple, &mut self.rng)
            .unwrap()
    }

    /// The election's matrix, expanded once (tests may change `params` after `new`).
    pub fn matrix(&mut self) -> Matrix {
        let eid = self.eid();
        if self.matrix.as_ref().is_none_or(|(e, _)| *e != eid) {
            self.matrix = Some((eid, Matrix::for_election(&eid).unwrap()));
        }
        self.matrix.as_ref().unwrap().1.clone()
    }

    pub fn eid(&self) -> ElectionId {
        self.params.election_id
    }

    /// The signed create request with the policy. Params a test changed since the policy was
    /// derived get it again ([`Org::repolicy`]), unless the edit is to the three fields the
    /// policy sets (`max_value`, `ballot_rules`, `flags`) or makes them invalid: those are sent
    /// as they are, for the hub to refuse.
    pub fn create(&mut self) -> CreateElection {
        let mut derived = self.params.clone();
        let w = &self.policy.wardens;
        (derived.max_value, derived.ballot_rules, derived.flags) =
            (w.max_value, w.ballot_rules, w.flags);
        if derived != *w
            && let Some(p) = wardens_ballot::testing::try_test_policy(&self.params)
        {
            self.params = p.wardens.clone();
            self.policy = p;
        }
        CreateElection {
            organizer_sig: sign_create(&self.params, &self.sk, &mut self.rng).unwrap(),
            params: self.params.clone(),
            census: if self.csp.is_some() {
                Vec::new()
            } else {
                unit_census(&self.census)
            },
            policy: self.policy.encode(),
        }
    }

    pub fn close(&mut self) -> CloseElection {
        self.close_at(now_s())
    }

    /// A close request issued at `issued_at` (unix seconds).
    pub fn close_at(&mut self, issued_at: u64) -> CloseElection {
        CloseElection {
            election_id: self.eid(),
            close: sign_close(&self.eid(), issued_at, &self.sk, &mut self.rng).unwrap(),
        }
    }

    /// One ballot of voter `v` with `votes`, with its credential in CSP mode.
    pub fn ballot(&mut self, vks: &VerifiedKeySet, v: usize, votes: &[u64]) -> BallotEnvelope {
        self.ballot_at(vks, v, votes, vks.params.start)
    }

    /// [`Org::ballot`] cast at `cast_at`.
    pub fn ballot_at(
        &mut self,
        vks: &VerifiedKeySet,
        v: usize,
        votes: &[u64],
        cast_at: u64,
    ) -> BallotEnvelope {
        let sk = &self.voters[v];
        let vid = voter_id(sk.public_key().as_bytes());
        let matrix = self.matrix();
        let pkg = build_package(vks, &matrix, &vid, 1, cast_at, votes, &mut self.rng).unwrap();
        let env = BallotEnvelope::sign(&self.params, pkg, &self.voters[v], &mut self.rng).unwrap();
        let mut env = with_fake_proof(&self.params, env);
        if self.csp.is_some() {
            env.csp_sig = Some(self.credential(v, 1));
        }
        env
    }

    /// A ballot of voter `v` whose shares are `shares[warden][field]`, on no common polynomial
    /// if the caller so chooses (what a ballot proof rules out; the fake proof does not).
    pub fn ballot_of_shares(
        &mut self,
        vks: &VerifiedKeySet,
        v: usize,
        shares: &[Vec<u64>],
    ) -> BallotEnvelope {
        let vid = voter_id(self.voters[v].public_key().as_bytes());
        let matrix = self.matrix();
        // `Zeroizing` by inference: the hub does not depend on `zeroize`.
        let shares: Vec<_> = shares
            .iter()
            .map(|s| {
                s.iter()
                    .map(|&x| Fp::from_canonical(x).unwrap())
                    .collect::<Vec<_>>()
                    .into()
            })
            .collect();
        let (pkg, _, _) = build_package_from_shares(
            vks,
            &matrix,
            &vid,
            1,
            vks.params.start,
            &shares,
            &mut self.rng,
        )
        .unwrap();
        let env = BallotEnvelope::sign(&self.params, pkg, &self.voters[v], &mut self.rng).unwrap();
        with_fake_proof(&self.params, env)
    }

    /// The receipt of a submitted envelope: `pkgDigest` of its package's public form.
    pub fn digest(&self, e: &BallotEnvelope) -> wardens_protocol::Digest {
        wardens_protocol::package::full_pkg_digest(&self.params, &e.package).unwrap()
    }

    /// A submitted envelope as the hub offers, logs and serves it: its package in the public
    /// form, nothing else changed.
    pub fn public(&self, e: &BallotEnvelope) -> BallotEnvelope {
        let mut p = e.clone();
        p.package = wardens_protocol::package::public_form(&self.params, &e.package).unwrap();
        p
    }

    /// Warden `index`'s ciphertext in a submitted envelope's package.
    pub fn ct(&self, e: &BallotEnvelope, index: u8) -> wardens_crypto::Ciphertext {
        let full = wardens_protocol::package::parse_full_package(&self.params, &e.package).unwrap();
        full.ct(index).unwrap().clone()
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

/// Committee `index`'s signed upload of complaint `proof` against `digest`, with the default
/// committee `0..nu` (its key is `warden_sk(index - 1)`).
pub fn upload(
    eid: ElectionId,
    index: u8,
    digest: wardens_protocol::Digest,
    proof: Vec<u8>,
) -> wardens_protocol::wire::WardenToHub {
    let sk = warden_sk(usize::from(index) - 1);
    let sig = wardens_protocol::complaint::sign_upload(
        &eid,
        index,
        &digest,
        &proof,
        &sk,
        &mut wardens_crypto::os_rng(),
    )
    .unwrap();
    wardens_protocol::wire::WardenToHub::Complaint {
        election_id: eid,
        index,
        digest,
        proof,
        sig,
    }
}

/// Committee `index`'s signed progress over manifest `m`, as [`upload`] picks its key.
pub fn progress(
    m: &wardens_protocol::tally::FinalManifest,
    index: u8,
    remaining: u32,
) -> wardens_protocol::wire::WardenToHub {
    use std::sync::atomic::{AtomicU64, Ordering::SeqCst};
    // Strictly increasing per process, as a warden's clock is between its progress messages.
    static LAST: AtomicU64 = AtomicU64::new(0);
    let sk = warden_sk(usize::from(index) - 1);
    let mut at = 0;
    let _ = LAST.try_update(SeqCst, SeqCst, |last| {
        at = last.max(now_ms() - 1) + 1;
        Some(at)
    });
    let p = wardens_protocol::complaint::ReadyProgress::create(
        m,
        index,
        remaining,
        at,
        &sk,
        &mut wardens_crypto::os_rng(),
    )
    .unwrap();
    wardens_protocol::wire::WardenToHub::Progress(p)
}
