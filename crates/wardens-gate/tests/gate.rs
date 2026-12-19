//! The gate against a fake hub (SPEC.md "Gate", AC3): single-use, expiring challenges; credentials
//! only for ready CSP elections of the gate's key, within the cap and the per-address count, again
//! for a known voter; invitations only on the organizer's signature, for census voters, within
//! every cap; the outbox and Resend transports; limits that fail closed.
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, post};
use rand::SeedableRng;
use rand::rngs::ChaCha20Rng;
use serde_json::{Value, json};
use wardens_ballot::mode::BallotMode;
use wardens_ballot::packing::wardens_shape;
use wardens_ballot::params::{StarkElectionParams, ballot_rules};
use wardens_crypto::UserSigningKey;
use wardens_gate::challenge::{self, Challenge};
use wardens_gate::{GateConfig, GateHandle, Limits, MailConfig};
use wardens_protocol::credential::{Credential, CspPublicKey};
use wardens_protocol::params::{
    CensusEntry, ElectionParams, Eligibility, FLAG_VERIFIED, PARAMS_VERSION, census_root,
    compute_election_id, voter_id,
};
use wardens_protocol::state::ElectionState;
use wardens_protocol::wire::{ApiError, CensusResponse, ElectionInfo, ErrorCode, encode};
use wardens_sdk::gate::{Invitation, sign_invitations};
use wardens_sdk::metadata::{MetadataDraft, build_metadata, mode_of, parse_layout_spec};
use zeroize::Zeroizing;

// ------------------------------------------------------------------ fake hub

#[derive(Default)]
struct Election {
    info: Vec<u8>,
    census: Vec<u8>,
    policy: Option<Vec<u8>>,
    metadata: Option<Vec<u8>>,
}

type Hub = Arc<Mutex<HashMap<String, Election>>>;

fn not_found() -> (StatusCode, Vec<u8>) {
    let e = ApiError {
        code: ErrorCode::NotFound,
        detail: "not found".into(),
        batch_errors: Vec::new(),
    };
    (StatusCode::NOT_FOUND, encode(&e).unwrap())
}

async fn fake_hub() -> (String, Hub) {
    let hub: Hub = Arc::default();
    let pick = |which: fn(&Election) -> Option<Vec<u8>>| {
        move |State(h): State<Hub>, Path(id): Path<String>| async move {
            match h.lock().unwrap().get(&id).and_then(which) {
                Some(b) => (StatusCode::OK, b),
                None => not_found(),
            }
        }
    };
    let app = Router::new()
        .route("/v1/elections/{id}", get(pick(|e| Some(e.info.clone()))))
        .route(
            "/v1/elections/{id}/census",
            get(pick(|e| Some(e.census.clone()))),
        )
        .route("/v1/elections/{id}/policy", get(pick(|e| e.policy.clone())))
        .route(
            "/v1/elections/{id}/metadata",
            get(pick(|e| e.metadata.clone())),
        )
        .with_state(hub.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (format!("http://{addr}"), hub)
}

const ORGANIZER: [u8; 32] = [0x0A; 32];

fn seed(i: u8) -> [u8; 32] {
    [0x40 + i; 32]
}

fn voter(i: u8) -> [u8; 32] {
    voter_id(UserSigningKey::from_seed(&seed(i)).public_key().as_bytes())
}

/// The ballot mode of the two-option `single` layout every test election has.
fn two_options() -> BallotMode {
    mode_of(&parse_layout_spec("single:2").unwrap())
}

/// The policy of `eligibility` with `nonce` and `mode`, unweighted: verified params whose shape
/// and `ballot_rules` are the mode's.
fn params(nonce: [u8; 32], eligibility: Eligibility, mode: BallotMode) -> StarkElectionParams {
    let pk = UserSigningKey::from_seed(&ORGANIZER)
        .public_key()
        .as_bytes()
        .to_vec();
    let mut p = ElectionParams {
        version: PARAMS_VERSION,
        election_id: compute_election_id(&pk, &nonce),
        organizer_nonce: nonce,
        nu: 3,
        theta: 2,
        quorum_q: 2,
        num_fields: 0,
        max_value: 0,
        start: 1,
        end: 1_900_000_000,
        flags: FLAG_VERIFIED,
        organizer_pk: pk,
        eligibility,
        ballot_rules: [0; 32],
        committee: vec![[1; 32], [2; 32], [3; 32]],
    };
    let cap = p.voter_cap();
    (p.num_fields, p.max_value) = wardens_shape(&mode, 1, cap).unwrap();
    p.ballot_rules = ballot_rules(&mode, 1, cap).unwrap();
    StarkElectionParams::new(p, mode, 1).unwrap()
}

/// The organizer's creation signature over `p`.
fn organizer_sig(p: &ElectionParams) -> Vec<u8> {
    let sk = UserSigningKey::from_seed(&ORGANIZER);
    wardens_protocol::params::sign_create(p, &sk, &mut ChaCha20Rng::seed_from_u64(7)).unwrap()
}

fn publish(
    hub: &Hub,
    policy: &StarkElectionParams,
    state: ElectionState,
    census: Vec<CensusEntry>,
    doc: Option<Vec<u8>>,
) {
    let p = &policy.wardens;
    let info = ElectionInfo {
        params: p.clone(),
        organizer_sig: organizer_sig(p),
        state,
        key_set: None,
        batch_count: 0,
        log_head: None,
        close_sig: None,
    };
    hub.lock().unwrap().insert(
        hex::encode(p.election_id),
        Election {
            info: encode(&info).unwrap(),
            census: encode(&CensusResponse { census }).unwrap(),
            policy: Some(policy.encode()),
            metadata: doc,
        },
    );
}

/// A mailed election of voters `0..n`, titled `title`, with `access`.
fn mailed(hub: &Hub, n: u8, title: &str, access: &str, seed_rng: u64) -> ElectionParams {
    mailed_with_mode(hub, n, title, access, seed_rng, None)
}

/// [`mailed`] whose policy has `mode` in place of its layout's.
fn mailed_with_mode(
    hub: &Hub,
    n: u8,
    title: &str,
    access: &str,
    seed_rng: u64,
    mode: Option<BallotMode>,
) -> ElectionParams {
    let draft: MetadataDraft = serde_json::from_value(json!({
        "title": title, "description": "",
        "layout": {"type": "single",
            "options": [{"title": "A", "description": ""}, {"title": "B", "description": ""}]},
        "access": access,
    }))
    .unwrap();
    let built = build_metadata(draft, &mut ChaCha20Rng::seed_from_u64(seed_rng)).unwrap();
    let mut census: Vec<CensusEntry> = (0..n).map(|i| CensusEntry::unit(voter(i))).collect();
    census.sort_unstable();
    let p = params(
        built.nonce,
        Eligibility::Census {
            root: census_root(&census).unwrap(),
            size: u32::from(n),
        },
        mode.unwrap_or(built.mode),
    );
    publish(hub, &p, ElectionState::Ready, census, Some(built.bytes));
    p.wardens
}

fn open(
    hub: &Hub,
    csp: &CspPublicKey,
    max_voters: u32,
    nonce: u8,
    state: ElectionState,
) -> ElectionParams {
    let p = params(
        [nonce; 32],
        Eligibility::Csp {
            csp_pk: csp.clone(),
            max_voters,
        },
        two_options(),
    );
    publish(hub, &p, state, Vec::new(), None);
    p.wardens
}

// ------------------------------------------------------------------ gate

struct Gate {
    h: GateHandle,
    url: String,
    clock: Arc<AtomicU64>,
    outbox: PathBuf,
    dir: PathBuf,
    http: reqwest::Client,
}

fn tmpdir(name: &str) -> PathBuf {
    let d = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join("wardens-gate")
        .join(name);
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

async fn gate(name: &str, hub: &str, tweak: impl FnOnce(&mut GateConfig)) -> Gate {
    let dir = tmpdir(name);
    let outbox = dir.join("outbox");
    let clock = Arc::new(AtomicU64::new(1_800_000_000));
    let mut c = GateConfig::new(hub, "http://vote.test", dir.join("data"));
    let t = clock.clone();
    c.clock = Arc::new(move || t.load(Ordering::SeqCst));
    c.mail = MailConfig::Outbox(outbox.clone());
    c.limits = Limits {
        burst: 1000,
        per_minute: 1000,
        challenge_max_number: 200,
        ..Limits::default()
    };
    tweak(&mut c);
    let h = wardens_gate::run(c).await.unwrap();
    Gate {
        url: format!("http://{}", h.addr),
        h,
        clock,
        outbox,
        dir,
        http: reqwest::Client::new(),
    }
}

impl Gate {
    async fn get(&self, path: &str) -> (u16, Value, HeaderMap) {
        let r = self
            .http
            .get(format!("{}{path}", self.url))
            .send()
            .await
            .unwrap();
        let (s, h) = (r.status().as_u16(), r.headers().clone());
        (
            s,
            serde_json::from_slice(&r.bytes().await.unwrap()).unwrap_or(Value::Null),
            h,
        )
    }

    async fn post(&self, path: &str, body: &Value) -> (u16, Value) {
        let r = self
            .http
            .post(format!("{}{path}", self.url))
            .header("content-type", "application/json")
            .body(body.to_string())
            .send()
            .await
            .unwrap();
        let s = r.status().as_u16();
        (
            s,
            serde_json::from_slice(&r.bytes().await.unwrap()).unwrap_or(Value::Null),
        )
    }

    async fn solution(&self) -> String {
        let (_, c, _) = self.get("/challenge").await;
        let c: Challenge = serde_json::from_value(c).unwrap();
        challenge::solve(&c).unwrap()
    }

    async fn credential(&self, eid: &[u8; 32], v: &[u8; 32]) -> (u16, Value) {
        let body = json!({"electionId": hex::encode(eid), "voterId": hex::encode(v), "solution": self.solution().await});
        self.post("/csp/credential", &body).await
    }

    async fn invite(
        &self,
        p: &ElectionParams,
        list: &[(&str, u8)],
        signer: [u8; 32],
    ) -> (u16, Value) {
        let inv: Vec<Invitation> = list
            .iter()
            .map(|(email, i)| Invitation {
                email: (*email).into(),
                seed: seed(*i),
            })
            .collect();
        let sk = UserSigningKey::from_seed(&signer);
        let sig = sign_invitations(
            &sk,
            &p.election_id,
            &inv,
            &mut ChaCha20Rng::seed_from_u64(3),
        )
        .unwrap();
        let body = json!({
            "electionId": hex::encode(p.election_id),
            "solution": self.solution().await,
            "invitations": inv.iter().map(|i| json!({"email": i.email, "seed": hex::encode(i.seed)})).collect::<Vec<_>>(),
            "signature": hex::encode(sig),
        });
        self.post("/mail/invitations", &body).await
    }

    fn mails(&self) -> Vec<Value> {
        let mut out: Vec<(String, Value)> = std::fs::read_dir(&self.outbox)
            .map(|d| {
                d.map(|e| {
                    let p = e.unwrap().path();
                    (
                        p.display().to_string(),
                        serde_json::from_slice(&std::fs::read(&p).unwrap()).unwrap(),
                    )
                })
                .collect()
            })
            .unwrap_or_default();
        out.sort_by(|a, b| a.0.cmp(&b.0));
        out.into_iter().map(|(_, v)| v).collect()
    }
}

fn code(r: &(u16, Value)) -> (u16, &str) {
    (r.0, r.1["error"].as_str().unwrap_or("ok"))
}

fn statuses(r: &(u16, Value)) -> Vec<&str> {
    r.1["results"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| x["status"].as_str().unwrap())
        .collect()
}

// ------------------------------------------------------------------ tests

#[tokio::test]
async fn a_solution_is_used_once_and_expires() {
    let (url, hub) = fake_hub().await;
    let g = gate("challenge", &url, |_| {}).await;
    let p = open(&hub, &g.h.csp_public_key, 10, 1, ElectionState::Ready);
    let s = g.solution().await;
    let body = |s: &str| json!({"electionId": hex::encode(p.election_id), "voterId": hex::encode(voter(0)), "solution": s});
    assert_eq!(
        code(&g.post("/csp/credential", &body(&s)).await),
        (200, "ok")
    );
    assert_eq!(
        code(&g.post("/csp/credential", &body(&s)).await),
        (400, "solution_used")
    );
    let s = g.solution().await;
    g.clock
        .fetch_add(challenge::CHALLENGE_TTL, Ordering::SeqCst);
    assert_eq!(
        code(&g.post("/csp/credential", &body(&s)).await),
        (400, "solution_expired")
    );
    // A payload with another signature, and one with a wrong number.
    let (_, c, _) = g.get("/challenge").await;
    let mut c: Challenge = serde_json::from_value(c).unwrap();
    let good = challenge::solve(&c).unwrap();
    c.signature = "00".repeat(32);
    let forged = challenge::solve(&c).unwrap();
    assert_eq!(
        code(&g.post("/csp/credential", &body(&forged)).await),
        (400, "bad_solution")
    );
    assert_eq!(
        code(&g.post("/csp/credential", &body("eyJ9")).await),
        (400, "bad_solution")
    );
    assert_eq!(
        code(&g.post("/csp/credential", &body(&good)).await),
        (200, "ok")
    );
    g.h.shutdown().await;
}

#[tokio::test]
async fn credentials_are_for_ready_csp_elections_of_the_gate_key_only() {
    let (url, hub) = fake_hub().await;
    let g = gate("credential", &url, |_| {}).await;
    let mine = g.h.csp_public_key.clone();
    let other = CspPublicKey::from_user_key(&UserSigningKey::from_seed(&[9; 32]).public_key());
    let good = open(&hub, &mine, 10, 1, ElectionState::Ready);
    let foreign = open(&hub, &other, 10, 2, ElectionState::Ready);
    let early = open(&hub, &mine, 10, 3, ElectionState::KeyCeremony);
    let census = mailed(&hub, 2, "Census", "email", 1);
    assert_eq!(
        code(&g.credential(&foreign.election_id, &voter(0)).await),
        (400, "wrong_csp_key")
    );
    assert_eq!(
        code(&g.credential(&early.election_id, &voter(0)).await),
        (409, "election_not_ready")
    );
    assert_eq!(
        code(&g.credential(&census.election_id, &voter(0)).await),
        (400, "not_csp")
    );
    assert_eq!(
        code(&g.credential(&[0xEE; 32], &voter(0)).await),
        (404, "election_not_found")
    );
    let r = g.credential(&good.election_id, &voter(0)).await;
    assert_eq!(r.0, 200);
    let c =
        Credential::from_bytes(&hex::decode(r.1["credential"].as_str().unwrap()).unwrap()).unwrap();
    assert_eq!(c.verify(&mine, &good.election_id, &voter(0)), Ok(1));
    // `/config` names the key and the hub.
    let (_, cfg, _) = g.get("/config").await;
    assert_eq!(cfg["cspPublicKey"], hex::encode(mine.as_bytes()));
    assert_eq!(cfg["hub"], url);
    g.h.shutdown().await;
    // `--public-hub` is what browsers are told, without a trailing slash.
    let public = gate("public_hub", &url, |c| {
        c.public_hub = Some("http://hub.example/".into());
    })
    .await;
    assert_eq!(public.get("/config").await.1["hub"], "http://hub.example");
    public.h.shutdown().await;
}

#[tokio::test]
async fn the_cap_bounds_new_voters_and_a_known_voter_gets_a_credential_again() {
    let (url, hub) = fake_hub().await;
    let g = gate("cap", &url, |_| {}).await;
    let p = open(&hub, &g.h.csp_public_key, 1, 1, ElectionState::Ready);
    // max_voters 1: the gate's store holds 4.
    for i in 0..4 {
        assert_eq!(
            code(&g.credential(&p.election_id, &voter(i)).await),
            (200, "ok"),
            "{i}"
        );
    }
    assert_eq!(
        code(&g.credential(&p.election_id, &voter(4)).await),
        (409, "cap_reached")
    );
    assert_eq!(
        code(&g.credential(&p.election_id, &voter(0)).await),
        (200, "ok")
    );
    g.h.shutdown().await;
}

#[tokio::test]
async fn new_credentials_per_address_are_counted_and_a_reissue_is_not() {
    let (url, hub) = fake_hub().await;
    let g = gate("per_ip", &url, |c| c.limits.credentials_per_ip_hour = 2).await;
    let p = open(&hub, &g.h.csp_public_key, 100, 1, ElectionState::Ready);
    for i in 0..2 {
        assert_eq!(
            code(&g.credential(&p.election_id, &voter(i)).await),
            (200, "ok")
        );
    }
    let r = g.credential(&p.election_id, &voter(2)).await;
    assert_eq!(code(&r), (429, "credential_limit"));
    assert!(r.1["retryAfter"].as_u64().unwrap() > 0);
    assert_eq!(
        code(&g.credential(&p.election_id, &voter(0)).await),
        (200, "ok")
    );
    g.clock.fetch_add(3600, Ordering::SeqCst);
    assert_eq!(
        code(&g.credential(&p.election_id, &voter(2)).await),
        (200, "ok")
    );
    g.h.shutdown().await;
}

#[tokio::test]
async fn invitations_are_mailed_with_the_fixed_template() {
    let (url, hub) = fake_hub().await;
    let g = gate("mail", &url, |c| c.abuse_contact = "abuse@vote.test".into()).await;
    let p = mailed(&hub, 3, "Board 2027", "email", 1);
    let r = g
        .invite(
            &p,
            &[("Ana@Example.org", 0), ("ben@example.org", 1)],
            ORGANIZER,
        )
        .await;
    assert_eq!(statuses(&r), ["sent", "sent"]);
    assert_eq!(r.1["results"][0]["email"], "ana@example.org");
    let mails = g.mails();
    assert_eq!(mails.len(), 2);
    assert_eq!(mails[0]["subject"], "You are invited to vote: Board 2027");
    assert_eq!(mails[0]["to"], json!(["ana@example.org"]));
    let text = mails[0]["text"].as_str().unwrap();
    let link = format!(
        "http://vote.test/vote/{}#{}",
        hex::encode(p.election_id),
        hex::encode(seed(0))
    );
    assert!(text.contains(&link), "{text}");
    assert!(text.contains("\"Board 2027\"") && text.contains("abuse@vote.test"));
    assert!(
        text.contains("Voting closes on ") && text.contains(" (UTC)."),
        "{text}"
    );
    // A title a mail client could link is not quoted.
    let q = mailed(&hub, 1, "Vote at evil.com", "email", 2);
    let r = g.invite(&q, &[("c@example.org", 0)], ORGANIZER).await;
    assert_eq!(statuses(&r), ["sent"]);
    let last = g
        .mails()
        .into_iter()
        .find(|m| m["to"] == json!(["c@example.org"]))
        .unwrap();
    assert!(last["text"].as_str().unwrap().contains("in an election."));
    assert!(!last["text"].as_str().unwrap().contains("evil"));
    assert_eq!(last["subject"], "You are invited to vote");
    g.h.shutdown().await;
}

#[tokio::test]
async fn invitations_are_refused_without_the_organizer_or_outside_the_census() {
    let (url, hub) = fake_hub().await;
    let g = gate("mail_refused", &url, |_| {}).await;
    let p = mailed(&hub, 2, "T", "email", 1);
    let links = mailed(&hub, 2, "T", "links", 2);
    let big = mailed(&hub, 51, "T", "email", 3);
    assert_eq!(
        code(&g.invite(&p, &[("a@x.org", 0)], [0x0B; 32]).await),
        (400, "bad_signature")
    );
    assert_eq!(
        code(&g.invite(&p, &[("a@x.org", 5)], ORGANIZER).await),
        (400, "not_in_census")
    );
    assert_eq!(
        code(&g.invite(&links, &[("a@x.org", 0)], ORGANIZER).await),
        (400, "not_email_access")
    );
    assert_eq!(
        code(&g.invite(&big, &[("a@x.org", 0)], ORGANIZER).await),
        (400, "census_too_large")
    );
    assert_eq!(
        code(
            &g.invite(&p, &[("a@x.org", 0), ("A@x.org", 1)], ORGANIZER)
                .await
        ),
        (400, "duplicate_address")
    );
    for bad in ["no-at", "a@b@c", "a b@c", "@x.org"] {
        assert_eq!(
            code(&g.invite(&p, &[(bad, 0)], ORGANIZER).await),
            (400, "bad_address"),
            "{bad}"
        );
    }
    let many: Vec<(String, u8)> = (0..51).map(|i| (format!("v{i}@x.org"), 0)).collect();
    let many: Vec<(&str, u8)> = many.iter().map(|(e, i)| (e.as_str(), *i)).collect();
    assert_eq!(
        code(&g.invite(&p, &many, ORGANIZER).await),
        (400, "too_many_invitations")
    );
    assert!(g.mails().is_empty());
    g.h.shutdown().await;
    let quiet = gate("mail_disabled", &url, |c| c.mail = MailConfig::None).await;
    assert_eq!(
        code(&quiet.invite(&p, &[("a@x.org", 0)], ORGANIZER).await),
        (503, "mail_disabled")
    );
    assert_eq!(quiet.get("/config").await.1["mail"], false);
    quiet.h.shutdown().await;
}

/// The description is read only against the hub-served policy bound to the signed params, and its
/// layout must be the policy's mode.
#[tokio::test]
async fn invitations_need_the_signed_policy_of_the_layout() {
    let (url, hub) = fake_hub().await;
    let g = gate("mail_policy", &url, |_| {}).await;
    let p = mailed(&hub, 2, "T", "email", 1);
    let other = mailed(&hub, 2, "T", "email", 2);
    let yesno = mode_of(&parse_layout_spec("yesno:2").unwrap());
    let wrong_mode = mailed_with_mode(&hub, 2, "T", "email", 3, Some(yesno));
    let set_policy = |policy: Option<Vec<u8>>| {
        let mut h = hub.lock().unwrap();
        h.get_mut(&hex::encode(p.election_id)).unwrap().policy = policy;
    };
    let foreign = hub.lock().unwrap()[&hex::encode(other.election_id)]
        .policy
        .clone();
    set_policy(foreign);
    assert_eq!(
        code(&g.invite(&p, &[("a@x.org", 0)], ORGANIZER).await),
        (503, "hub_unavailable")
    );
    set_policy(None);
    assert_eq!(
        code(&g.invite(&p, &[("a@x.org", 0)], ORGANIZER).await),
        (503, "hub_unavailable")
    );
    assert_eq!(
        code(&g.invite(&wrong_mode, &[("a@x.org", 0)], ORGANIZER).await),
        (400, "not_email_access")
    );
    assert!(g.mails().is_empty());
    g.h.shutdown().await;
}

#[tokio::test]
async fn every_mail_cap_holds_and_a_spent_count_is_not_given_back() {
    let (url, hub) = fake_hub().await;
    let g = gate("mail_caps", &url, |c| {
        c.limits.invitations_per_election = 3;
        c.limits.mails_per_day = 4;
    })
    .await;
    let p = mailed(&hub, 4, "T", "email", 1);
    // Each address twice per election, then `limit`.
    for _ in 0..2 {
        assert_eq!(
            statuses(&g.invite(&p, &[("a@x.org", 0)], ORGANIZER).await),
            ["sent"]
        );
    }
    let r = g
        .invite(
            &p,
            &[("a@x.org", 0), ("b@x.org", 1), ("c@x.org", 2)],
            ORGANIZER,
        )
        .await;
    // `a` is over its 2; `b` is the third of the election; `c` is over the election's 3.
    assert_eq!(statuses(&r), ["limit", "sent", "limit"]);
    let q = mailed(&hub, 2, "T", "email", 2);
    let r = g
        .invite(&q, &[("d@x.org", 0), ("e@x.org", 1)], ORGANIZER)
        .await;
    // The day's 4th mail goes, then the day is full.
    assert_eq!(statuses(&r), ["sent", "limit"]);
    g.clock.fetch_add(86_400, Ordering::SeqCst);
    assert_eq!(
        statuses(&g.invite(&q, &[("e@x.org", 1)], ORGANIZER).await),
        ["sent"]
    );
    assert_eq!(g.mails().len(), 5);
    g.h.shutdown().await;

    // The month cap alone: two mails, then `limit`, until the next calendar month.
    let m = gate("mail_month", &url, |c| {
        c.limits.mails_per_month = 2;
        c.limits.mails_per_day = 100;
    })
    .await;
    let p = mailed(&hub, 3, "T", "email", 3);
    let r = m
        .invite(
            &p,
            &[("a@x.org", 0), ("b@x.org", 1), ("c@x.org", 2)],
            ORGANIZER,
        )
        .await;
    assert_eq!(statuses(&r), ["sent", "sent", "limit"]);
    // 2027-02-01 00:00:00 UTC, the first second of the next month.
    m.clock.store(1_801_440_000, Ordering::SeqCst);
    assert_eq!(
        statuses(&m.invite(&p, &[("c@x.org", 2)], ORGANIZER).await),
        ["sent"]
    );
    m.h.shutdown().await;
}

#[tokio::test]
async fn a_store_failure_refuses_and_sends_nothing() {
    let (url, hub) = fake_hub().await;
    let g = gate("fail_closed", &url, |_| {}).await;
    let p = mailed(&hub, 1, "T", "email", 1);
    rusqlite::Connection::open(g.dir.join("data/gate.db"))
        .unwrap()
        .execute_batch("DROP TABLE counters")
        .unwrap();
    let r = g.invite(&p, &[("a@x.org", 0)], ORGANIZER).await;
    assert_eq!(code(&r), (503, "store_unavailable"));
    assert!(g.mails().is_empty());
    g.h.shutdown().await;
}

#[tokio::test]
async fn every_route_but_health_is_rate_limited_per_client_and_bodies_are_capped() {
    let (url, _) = fake_hub().await;
    let g = gate("bucket", &url, |c| {
        c.limits.burst = 2;
        c.limits.per_minute = 1;
        c.limits.max_body_bytes = 1024;
    })
    .await;
    let big = json!({"x": "y".repeat(2000)});
    assert_eq!(
        code(&g.post("/csp/credential", &big).await),
        (413, "body_too_large")
    );
    assert_eq!(g.get("/config").await.0, 200);
    let (s, body, headers) = g.get("/config").await;
    assert_eq!((s, body["error"].as_str()), (429, Some("rate_limited")));
    assert!(
        headers["retry-after"]
            .to_str()
            .unwrap()
            .parse::<u64>()
            .unwrap()
            >= 1
    );
    // /health is outside admission: it answers with the bucket empty.
    assert_eq!(g.get("/health").await.0, 200);
    g.h.shutdown().await;
}

#[tokio::test]
async fn behind_a_proxy_the_client_is_the_headers_last_value() {
    let (url, _) = fake_hub().await;
    let g = gate("proxy", &url, |c| {
        c.client_ip_header = Some("x-forwarded-for".into());
        c.limits.burst = 1;
        c.limits.per_minute = 1;
    })
    .await;
    let get = |xff: Option<&'static str>| {
        let mut r = g.http.get(format!("{}/config", g.url));
        if let Some(v) = xff {
            r = r.header("x-forwarded-for", v);
        }
        async move { r.send().await.unwrap().status().as_u16() }
    };
    assert_eq!(get(None).await, 400);
    assert_eq!(get(Some("1.1.1.1, 10.0.0.1")).await, 200);
    // Another first value, the same last one: the same client.
    assert_eq!(get(Some("2.2.2.2, 10.0.0.1")).await, 429);
    assert_eq!(get(Some("10.0.0.2")).await, 200);
    // An IPv6 /64 is one client.
    assert_eq!(get(Some("2001:db8:1:2::1")).await, 200);
    assert_eq!(get(Some("2001:db8:1:2:ffff::9")).await, 429);
    // /health is outside admission: no header needed, an empty bucket does not matter.
    let health = g
        .http
        .get(format!("{}/health", g.url))
        .send()
        .await
        .unwrap();
    assert_eq!(health.status().as_u16(), 200);
    g.h.shutdown().await;
}

#[tokio::test]
async fn resend_gets_a_text_part_only_with_the_key() {
    let seen: Arc<Mutex<Vec<(String, Value)>>> = Arc::default();
    let s = seen.clone();
    let app = Router::new().route(
        "/emails",
        post(move |headers: HeaderMap, body: String| {
            let s = s.clone();
            async move {
                let auth = headers["authorization"].to_str().unwrap().to_string();
                assert!(!headers["user-agent"].is_empty());
                s.lock()
                    .unwrap()
                    .push((auth, serde_json::from_str(&body).unwrap()));
                "{\"id\":\"1\"}"
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let (url, hub) = fake_hub().await;
    let g = gate("resend", &url, |c| {
        c.mail = MailConfig::Resend {
            key: Zeroizing::new("re_test".into()),
            from: "Votes <votes@vote.test>".into(),
            url: format!("http://{addr}/emails"),
        };
    })
    .await;
    let p = mailed(&hub, 1, "T", "email", 1);
    assert_eq!(
        statuses(&g.invite(&p, &[("a@x.org", 0)], ORGANIZER).await),
        ["sent"]
    );
    let sent = seen.lock().unwrap().clone();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].0, "Bearer re_test");
    let keys: Vec<&String> = sent[0].1.as_object().unwrap().keys().collect();
    assert_eq!(keys, ["from", "subject", "text", "to"]);
    g.h.shutdown().await;
}

/// Sets the stored election's signed `end` and its state at the fake hub.
fn set_info(hub: &Hub, p: &ElectionParams, end: u64, state: ElectionState) {
    let mut h = hub.lock().unwrap();
    let e = h.get_mut(&hex::encode(p.election_id)).unwrap();
    let mut info: ElectionInfo = wardens_protocol::wire::decode(&e.info).unwrap();
    info.params.end = end;
    info.organizer_sig = organizer_sig(&info.params);
    info.state = state;
    e.info = encode(&info).unwrap();
    // The served policy carries the signed params, so it follows the new `end`.
    if let Some(b) = e.policy.as_mut() {
        let mut policy = StarkElectionParams::decode(b).unwrap();
        policy.wardens = info.params.clone();
        *b = policy.encode();
    }
}

/// SPEC.md "Retention": after `end` an election's bindings and counters go once the hub reports
/// it terminal, or at `end + MAX_TALLY_DEADLINE` anyway; before `end` nothing goes; past months'
/// counters go.
#[tokio::test]
async fn the_sweep_forgets_ended_elections_and_past_months() {
    use wardens_protocol::params::MAX_TALLY_DEADLINE;
    let (url, hub) = fake_hub().await;
    let g = gate("retention", &url, |_| {}).await;
    let now = g.clock.load(Ordering::SeqCst);
    let csp = open(&hub, &g.h.csp_public_key, 10, 1, ElectionState::Ready);
    let census = mailed(&hub, 2, "T", "email", 1);
    for p in [&csp, &census] {
        set_info(&hub, p, now + 1000, ElectionState::Ready);
    }
    assert_eq!(g.credential(&csp.election_id, &voter(0)).await.0, 200);
    let r = g.invite(&census, &[("a@x.org", 0)], ORGANIZER).await;
    assert_eq!(statuses(&r), ["sent"]);
    let db = rusqlite::Connection::open(g.dir.join("data").join("gate.db")).unwrap();
    let rows = |sql: &str| -> i64 { db.query_row(sql, [], |r| r.get(0)).unwrap() };
    let held = || {
        (
            rows("SELECT count(*) FROM bindings"),
            rows(
                "SELECT count(*) FROM counters WHERE key LIKE 'mail/election/%' OR key LIKE 'mail/address/%'",
            ),
            rows("SELECT count(*) FROM gate_elections"),
        )
    };
    assert_eq!(held(), (1, 2, 2));
    db.execute(
        "INSERT INTO counters VALUES ('mail/month/2000-01', 0, 3)",
        [],
    )
    .unwrap();
    // Terminal at the hub before the end: kept.
    for p in [&csp, &census] {
        set_info(&hub, p, now + 1000, ElectionState::Finished);
    }
    assert!(g.h.sweep().await.unwrap().is_empty());
    assert_eq!(held(), (1, 2, 2));
    assert_eq!(
        rows("SELECT count(*) FROM counters WHERE key = 'mail/month/2000-01'"),
        0
    );
    assert_eq!(
        rows("SELECT count(*) FROM counters WHERE key LIKE 'mail/month/%'"),
        1,
        "this month's counter stays"
    );
    // After the end the terminal one goes; one the hub no longer serves waits for the deadline.
    g.clock.store(now + 2000, Ordering::SeqCst);
    hub.lock().unwrap().remove(&hex::encode(census.election_id));
    assert_eq!(g.h.sweep().await.unwrap(), vec![csp.election_id]);
    assert_eq!(held(), (0, 2, 1));
    g.clock
        .store(now + 1000 + MAX_TALLY_DEADLINE + 1, Ordering::SeqCst);
    assert_eq!(g.h.sweep().await.unwrap(), vec![census.election_id]);
    assert_eq!(held(), (0, 0, 0));
    g.h.shutdown().await;
}

/// A version 1 `gate.db` opens as version 2 with its rows; an unknown version is refused.
#[test]
fn a_schema_1_gate_db_migrates_in_place() {
    use wardens_gate::store::{SCHEMA, SCHEMA_VERSION, Store};
    let dir = tmpdir("gate_v1");
    let path = dir.join("gate.db");
    {
        let c = rusqlite::Connection::open(&path).unwrap();
        c.execute_batch(SCHEMA).unwrap();
        c.execute_batch("PRAGMA user_version = 1; INSERT INTO counters VALUES ('mail/day', 0, 1);")
            .unwrap();
    }
    drop(Store::open(&path).unwrap());
    let c = rusqlite::Connection::open(&path).unwrap();
    let one = |sql: &str| -> i64 { c.query_row(sql, [], |r| r.get(0)).unwrap() };
    assert_eq!(one("PRAGMA user_version"), SCHEMA_VERSION);
    assert_eq!(SCHEMA_VERSION, 2);
    assert_eq!(one("SELECT count(*) FROM counters"), 1);
    assert_eq!(one("SELECT count(*) FROM gate_elections"), 0);
    c.execute_batch("PRAGMA user_version = 3").unwrap();
    assert!(Store::open(&path).is_err());
}

/// `--mail-outbox` writes voting links to disk: the binary refuses it without `--dev`.
#[test]
fn the_mail_outbox_needs_dev() {
    let dir = tmpdir("outbox_dev");
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_wardens-gate"))
        .env_remove("RESEND_API_KEY")
        .args([
            "--hub",
            "http://127.0.0.1:9",
            "--vote-url",
            "http://vote.test",
        ])
        .arg("--data-dir")
        .arg(dir.join("data"))
        .arg("--mail-outbox")
        .arg(dir.join("outbox"))
        .output()
        .unwrap();
    assert!(!out.status.success());
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("--dev"), "{err}");
}

/// SPEC.md "Retention": the gate serves an election only before its organizer-signed `end`, so
/// one the sweep forgets is never served, and counted, again.
#[tokio::test]
async fn an_election_is_served_only_before_its_signed_end() {
    let (url, hub) = fake_hub().await;
    let g = gate("served_until_end", &url, |_| {}).await;
    let now = g.clock.load(Ordering::SeqCst);
    let p = open(&hub, &g.h.csp_public_key, 10, 1, ElectionState::Ready);
    set_info(&hub, &p, now - 1, ElectionState::Ready);
    assert_eq!(
        code(&g.credential(&p.election_id, &voter(0)).await),
        (409, "election_not_ready")
    );
    // An unsigned or re-signed `end` is not the organizer's.
    {
        let mut h = hub.lock().unwrap();
        let e = h.get_mut(&hex::encode(p.election_id)).unwrap();
        let mut info: ElectionInfo = wardens_protocol::wire::decode(&e.info).unwrap();
        info.params.end = now + 1000;
        e.info = encode(&info).unwrap();
    }
    assert_eq!(
        code(&g.credential(&p.election_id, &voter(0)).await),
        (400, "wrong_election")
    );
    let db = rusqlite::Connection::open(g.dir.join("data").join("gate.db")).unwrap();
    let noted: i64 = db
        .query_row("SELECT count(*) FROM gate_elections", [], |r| r.get(0))
        .unwrap();
    assert_eq!(noted, 0);
    g.h.shutdown().await;
}

/// SPEC.md "Retention": the bindings and mail counters of an election served before schema 2
/// are swept too: noted at the first sweep, forgotten MAX_TALLY_DEADLINE later if the hub no
/// longer serves it.
#[tokio::test]
async fn elections_served_before_schema_2_are_swept_too() {
    use wardens_protocol::params::MAX_TALLY_DEADLINE;
    let (url, _hub) = fake_hub().await;
    let eid = [0x5E; 32];
    let e = hex::encode(eid);
    let g = gate("pre_schema_2", &url, |c| {
        std::fs::create_dir_all(&c.data_dir).unwrap();
        let db = rusqlite::Connection::open(c.data_dir.join("gate.db")).unwrap();
        db.execute_batch(wardens_gate::store::SCHEMA).unwrap();
        db.execute_batch(&format!(
            "PRAGMA user_version = 1;
             INSERT INTO bindings VALUES (x'{e}', zeroblob(32), zeroblob(32), 1);
             INSERT INTO counters VALUES ('mail/election/{e}', 0, 1);
             INSERT INTO counters VALUES ('mail/address/{e}/{h}', 0, 1);",
            h = "ab".repeat(32)
        ))
        .unwrap();
    })
    .await;
    let db = rusqlite::Connection::open(g.dir.join("data").join("gate.db")).unwrap();
    let rows = |sql: &str| -> i64 { db.query_row(sql, [], |r| r.get(0)).unwrap() };
    assert!(g.h.sweep().await.unwrap().is_empty());
    assert_eq!(rows("SELECT count(*) FROM gate_elections"), 1);
    g.clock.fetch_add(MAX_TALLY_DEADLINE + 1, Ordering::SeqCst);
    assert_eq!(g.h.sweep().await.unwrap(), vec![eid]);
    let counters = format!("SELECT count(*) FROM counters WHERE key LIKE 'mail/%{e}%'");
    assert_eq!(rows("SELECT count(*) FROM bindings") + rows(&counters), 0);
    assert_eq!(rows("SELECT count(*) FROM gate_elections"), 0);
    g.h.shutdown().await;
}
