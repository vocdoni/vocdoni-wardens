//! Election groups at the hub (SPEC.md "Election groups"), S2 AC3: a shard's manifest is
//! checked against the election and its v4 description and stored once; ballots wait for it;
//! a shard is never closed early and its result is embargoed until the group's end; a rerun
//! amendment is accepted once per attempt, for a shard that failed or never got its manifest;
//! group objects survive the purge and the schema 20 to 21 migration backfills claims.
mod common;

use std::time::Duration;

use common::*;
use rusqlite::{Connection, params};
use serde_json::Value;
use wardens_crypto::UserSigningKey;
use wardens_hub::store as hub_store;
use wardens_protocol::ElectionId;
use wardens_protocol::VoterId;
use wardens_protocol::group::{
    AmendCause, GroupAmend, GroupCommon, GroupManifest, RULE_DISTRICT, RULE_HASH, ShardEntry,
    SignedGroupObject, manifest_digest, shard_of, sign_amend, sign_manifest, sign_result,
    state_code,
};
use wardens_protocol::metadata::metadata_nonce;
use wardens_protocol::params::{Eligibility, census_root, compute_election_id};
use wardens_protocol::state::{ElectionState, FailReason};
use wardens_protocol::wire::{
    ApiError, ErrorCode, GroupKind, GroupObjectsResponse, GroupPost, decode, encode, hex32, routes,
};

const T: Duration = Duration::from_secs(30);

fn organizer() -> UserSigningKey {
    UserSigningKey::from_seed(&[0x6f; 32])
}

/// `count` voter ids no key stands behind, from `salt`; of shard `index` of `shards` under the
/// hash rule when `index` is given.
fn ids(nonce: &[u8; 32], shards: u16, index: Option<u16>, count: usize, salt: u8) -> Vec<VoterId> {
    let pk = organizer().public_key().as_bytes().to_vec();
    (0u32..)
        .map(|k| {
            let mut id = [salt; 32];
            id[..4].copy_from_slice(&k.to_le_bytes());
            id
        })
        .filter(|id| index.is_none_or(|i| shard_of(&pk, nonce, id, shards) == i))
        .take(count)
        .collect()
}

/// A shard's v4 description.
fn doc(gid: &[u8; 32], shard: u16, shards: u16, attempt: u16, salt: u8) -> Vec<u8> {
    format!(
        r#"{{"v":4,"salt":"{}","title":"National vote","description":"","layout":{{"type":"single","options":[{{"title":"A","description":""}},{{"title":"B","description":""}}]}},"access":"links","group":{{"id":"{}","shard":{shard},"shards":{shards},"attempt":{attempt}}}}}"#,
        format!("{salt:02x}").repeat(16),
        hex32(gid)
    )
    .into_bytes()
}

/// An election of the group's organizer over `census` (plus the keys of `real` voters), in the
/// window, not yet bound to a description.
fn shard_org(seed: u64, census: &[VoterId], real: usize, start: u64, end: u64) -> Org {
    let mut spec = ElectionSpec::new(3, 2, 2, 2, real.max(1));
    (spec.start, spec.end) = (start, end);
    let mut org = Org::new(seed, &spec);
    if real == 0 {
        org.voters.clear();
        org.census.clear();
    }
    org.sk = organizer();
    org.params.organizer_pk = org.sk.public_key().as_bytes().to_vec();
    org.census.extend_from_slice(census);
    org.census.sort_unstable();
    org.params.eligibility = Eligibility::Census {
        root: census_root(&unit_census(&org.census)).unwrap(),
        size: org.census.len() as u32,
    };
    org.repolicy();
    org
}

/// `org` described by `doc`: its nonce, so its id.
fn describe(org: &mut Org, doc: &[u8]) {
    org.params.organizer_nonce = metadata_nonce(doc);
    org.params.election_id =
        compute_election_id(&org.params.organizer_pk, &org.params.organizer_nonce);
    org.repolicy();
}

struct Group {
    shards: Vec<Org>,
    docs: Vec<Vec<u8>>,
    manifest: GroupManifest,
    signed: SignedGroupObject,
}

impl Group {
    fn digest(&self) -> [u8; 32] {
        manifest_digest(&self.signed.bytes)
    }
}

/// The common ballot rules of a group: `postcard(mode) || u64(max_weight)` of the test policy.
fn rules(o: &Org) -> Vec<u8> {
    let mut r = wardens_protocol::wire::encode(&o.policy.mode).unwrap();
    r.extend(o.policy.max_weight.to_le_bytes());
    r
}

/// A group of `censuses.len()` shards on the hub at `url`: each shard's census plus `real`
/// keyed voters in shard 0, its description and the signed manifest.
fn group(
    url: &str,
    rule: u8,
    nonce: [u8; 32],
    censuses: Vec<Vec<VoterId>>,
    real: usize,
    (start, end): (u64, u64),
) -> Group {
    let mut shards: Vec<Org> = censuses
        .iter()
        .enumerate()
        .map(|(i, c)| shard_org(900 + i as u64, c, if i == 0 { real } else { 0 }, start, end))
        .collect();
    let mut manifest = GroupManifest {
        group_id: [0; 32],
        group_nonce: nonce,
        organizer_pk: organizer().public_key().as_bytes().to_vec(),
        start,
        end,
        rule,
        common: GroupCommon::of_params(&shards[0].params, rules(&shards[0])),
        shards: shards
            .iter()
            .map(|o| {
                let Eligibility::Census { root, size } = o.params.eligibility else {
                    unreachable!()
                };
                ShardEntry {
                    census_root: root,
                    size,
                    election_id: [0; 32],
                    params_digest: [0; 32],
                    urls: vec![url.to_string()],
                }
            })
            .collect(),
    };
    manifest.group_id = manifest.compute_group_id();
    let n = shards.len() as u16;
    let mut docs = Vec::new();
    for (i, o) in shards.iter_mut().enumerate() {
        let d = doc(&manifest.group_id, i as u16, n, 0, 0x30 + i as u8);
        describe(o, &d);
        manifest.shards[i].election_id = o.eid();
        manifest.shards[i].params_digest = o.params.digest();
        docs.push(d);
    }
    let signed = sign_manifest(&manifest, &organizer(), &mut rng(77)).unwrap();
    Group {
        shards,
        docs,
        manifest,
        signed,
    }
}

async fn post_doc(c: &Cluster, eid: &ElectionId, doc: &[u8]) -> u16 {
    reqwest::Client::new()
        .post(format!("http://{}{}", c.addr(), routes::metadata(eid)))
        .header("content-type", "application/json")
        .body(doc.to_vec())
        .send()
        .await
        .unwrap()
        .status()
        .as_u16()
}

/// `(status, error)` of a group post to election `eid`.
async fn post_group(c: &Cluster, eid: &ElectionId, post: &GroupPost) -> (u16, Option<ApiError>) {
    let (s, b) = c
        .http
        .post(&routes::group(eid), encode(post).unwrap())
        .await;
    (s, decode::<ApiError>(&b).ok().filter(|_| s != 200))
}

fn code(r: &(u16, Option<ApiError>)) -> (u16, Option<ErrorCode>) {
    (r.0, r.1.as_ref().map(|e| e.code))
}

fn detail(r: &(u16, Option<ApiError>)) -> String {
    r.1.as_ref().map(|e| e.detail.clone()).unwrap_or_default()
}

/// The manifest of `g` changed by `edit`, its group id recomputed and signed by `sk`.
fn resigned(
    g: &Group,
    sk: &UserSigningKey,
    edit: impl FnOnce(&mut GroupManifest),
) -> SignedGroupObject {
    let mut m = g.manifest.clone();
    edit(&mut m);
    m.group_id = m.compute_group_id();
    sign_manifest(&m, sk, &mut rng(78)).unwrap()
}

async fn json(c: &Cluster, path: &str) -> Value {
    let r = reqwest::get(format!("http://{}{path}", c.addr()))
        .await
        .unwrap();
    serde_json::from_slice(&r.bytes().await.unwrap()).unwrap()
}

async fn objects(c: &Cluster, path: &str) -> GroupObjectsResponse {
    c.http.get_ok(path).await
}

fn hub_url(c: &Cluster) -> String {
    format!("http://{}", c.addr())
}

async fn until(at: u64) {
    while now_s() < at {
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_manifest_is_checked_stored_once_and_opens_its_shard() {
    let c = Cluster::start("groups_manifest", 3, |cfg| cfg.group_loopback_http = true).await;
    let start = now_s() + sc(Duration::from_secs(12)).as_secs();
    let (end, nonce) = (start + 3600, [0x21; 32]);
    let censuses = vec![
        ids(&nonce, 2, None, 1_000, 1),
        ids(&nonce, 2, None, 1_200, 2),
    ];
    let mut g = group(
        &hub_url(&c),
        RULE_DISTRICT,
        nonce,
        censuses,
        2,
        (start, end),
    );
    let vks0 = c.ready(&mut g.shards[0]).await;
    c.ready(&mut g.shards[1]).await;
    let (e0, e1) = (g.shards[0].eid(), g.shards[1].eid());
    let manifest = GroupPost::Manifest(g.signed.clone());

    // No v4 description stored yet.
    let r = post_group(&c, &e0, &manifest).await;
    assert_eq!(code(&r), (400, Some(ErrorCode::BadRequest)));
    assert!(detail(&r).contains("no v4 description"), "{}", detail(&r));
    for (o, d) in g.shards.iter().zip(&g.docs) {
        assert_eq!(post_doc(&c, &o.eid(), d).await, 200);
    }

    // Another organizer's group naming this election.
    let other = UserSigningKey::from_seed(&[0x70; 32]);
    let foreign = resigned(&g, &other, |m| {
        m.organizer_pk = other.public_key().as_bytes().to_vec();
    });
    let r = post_group(&c, &e0, &GroupPost::Manifest(foreign)).await;
    assert!(
        detail(&r).contains("organizer is not the election's"),
        "{}",
        detail(&r)
    );
    // A bad signature, an unlisted election, a wrong params digest, census root and size.
    let mut bad = g.signed.clone();
    bad.sig[5] ^= 1;
    let r = post_group(&c, &e0, &GroupPost::Manifest(bad)).await;
    assert_eq!(code(&r), (400, Some(ErrorCode::BadSignature)));
    let unlisted = resigned(&g, &organizer(), |m| m.shards[0].election_id = [0x99; 32]);
    let r = post_group(&c, &e0, &GroupPost::Manifest(unlisted)).await;
    assert!(detail(&r).contains("does not list"), "{}", detail(&r));
    let digest = resigned(&g, &organizer(), |m| m.shards[0].params_digest = [0x98; 32]);
    let r = post_group(&c, &e0, &GroupPost::Manifest(digest)).await;
    assert!(detail(&r).contains("params digest"), "{}", detail(&r));
    let root = resigned(&g, &organizer(), |m| m.shards[0].census_root = [0x97; 32]);
    let r = post_group(&c, &e0, &GroupPost::Manifest(root)).await;
    assert!(detail(&r).contains("census"), "{}", detail(&r));
    let size = resigned(&g, &organizer(), |m| m.shards[0].size += 1);
    let r = post_group(&c, &e0, &GroupPost::Manifest(size)).await;
    assert!(detail(&r).contains("census"), "{}", detail(&r));
    let window = resigned(&g, &organizer(), |m| m.end += 1);
    let r = post_group(&c, &e0, &GroupPost::Manifest(window)).await;
    assert!(detail(&r).contains("start or end"), "{}", detail(&r));

    // Stored; the same manifest again is 200, another one 409.
    assert_eq!(code(&post_group(&c, &e0, &manifest).await), (200, None));
    assert_eq!(code(&post_group(&c, &e0, &manifest).await), (200, None));
    let resent = sign_manifest(&g.manifest, &organizer(), &mut rng(79)).unwrap();
    assert_ne!(resent.sig, g.signed.sig);
    assert_eq!(
        code(&post_group(&c, &e0, &GroupPost::Manifest(resent)).await),
        (200, None),
        "identical bytes, another signature"
    );
    let urls = resigned(&g, &organizer(), |m| {
        m.shards[1].urls.push("https://mirror.example".into())
    });
    let r = post_group(&c, &e0, &GroupPost::Manifest(urls)).await;
    assert_eq!(code(&r), (409, Some(ErrorCode::Conflict)));
    let got = objects(&c, &routes::group(&e0)).await.objects;
    assert_eq!(got.len(), 1);
    assert_eq!(
        (got[0].kind, &got[0].object),
        (GroupKind::Manifest, &g.signed)
    );

    // A second election claiming index 0 of the same group, under a second manifest: the
    // group route lists both, so the pinned digest decides which one a reader follows.
    let mut twin = shard_org(950, &g.shards[0].census, 0, start, end);
    let twin_doc = doc(&g.manifest.group_id, 0, 2, 0, 0x55);
    describe(&mut twin, &twin_doc);
    c.ready(&mut twin).await;
    assert_eq!(post_doc(&c, &twin.eid(), &twin_doc).await, 200);
    let second = {
        let mut m = g.manifest.clone();
        m.shards[0].election_id = twin.eid();
        m.shards[0].params_digest = twin.params.digest();
        assert_eq!(m.compute_group_id(), m.group_id, "same roll, same group id");
        sign_manifest(&m, &organizer(), &mut rng(80)).unwrap()
    };
    let r = post_group(&c, &twin.eid(), &GroupPost::Manifest(second.clone())).await;
    assert_eq!(code(&r), (200, None));
    let listed = objects(&c, &routes::groups(&g.manifest.group_id))
        .await
        .objects;
    let mut bodies: Vec<_> = listed.iter().map(|o| o.object.bytes.clone()).collect();
    bodies.sort();
    let mut want = vec![g.signed.bytes.clone(), second.bytes.clone()];
    want.sort();
    assert_eq!(bodies, want);

    // The explorer: the election's group, published, and the group's manifests.
    let e = json(&c, &format!("/explorer/v1/elections/{}", hex32(&e0))).await;
    assert_eq!(e["group"]["groupId"], hex32(&g.manifest.group_id));
    assert_eq!(e["group"]["published"], true);
    assert_eq!(e["group"]["manifestDigest"], hex32(&g.digest()));
    let e1v = json(&c, &format!("/explorer/v1/elections/{}", hex32(&e1))).await;
    assert_eq!(
        (
            e1v["group"]["shard"].clone(),
            e1v["group"]["published"].clone()
        ),
        (Value::from(1), Value::from(false))
    );
    let gv = json(
        &c,
        &format!("/explorer/v1/groups/{}", hex32(&g.manifest.group_id)),
    )
    .await;
    assert_eq!(gv["manifests"].as_array().unwrap().len(), 2);
    assert_eq!(gv["manifests"][0]["shards"][0]["state"], "ready");
    assert_eq!(gv["manifests"][0]["rule"], "district");
    let none = json(&c, &format!("/explorer/v1/groups/{}", hex32(&[3; 32]))).await;
    assert_eq!(none["code"], 4048);

    // From `start`: shard 1 has no manifest and takes no ballot, and a manifest is refused.
    until(start).await;
    let r = post_group(&c, &e1, &GroupPost::Manifest(g.signed.clone())).await;
    assert_eq!(code(&r), (409, Some(ErrorCode::InvalidState)));
    let (s, e) = c
        .http
        .submit_err(&batch_of(e1, vec![g.shards[0].ballot(&vks0, 0, &[1, 0])]))
        .await;
    assert_eq!(
        (s, e.code, e.detail.as_str()),
        (409, ErrorCode::NotOpen, "group not published")
    );
    // Shard 0 takes ballots.
    let ballot = g.shards[0].ballot_at(&vks0, 0, &[1, 0], now_s());
    let settled = c
        .http
        .submit_logged(&g.shards[0].params, &batch_of(e0, vec![ballot]))
        .await;
    assert!(settled.certificate.is_some());

    // No shard is closed early, and its result waits for the group's end.
    let close = g.shards[0].close();
    let (s, e) = c.http.post_err(&routes::close(&e0), &close).await;
    assert_eq!((s, e.code), (400, ErrorCode::BadRequest));
    assert!(e.detail.contains("shard of a group"), "{}", e.detail);
    let (s, b) = c.http.get(&routes::result(&e0)).await;
    let e: ApiError = decode(&b).unwrap();
    assert_eq!((s, e.code), (404, ErrorCode::NotFound));
    assert!(e.detail.starts_with("embargoed"), "{}", e.detail);
    let r = json(&c, &format!("/explorer/v1/elections/{}/result", hex32(&e0))).await;
    assert_eq!(r["code"], 4047);
    // An election outside any group is unaffected.
    let mut plain = Org::new(960, &ElectionSpec::new(3, 2, 2, 1, 2));
    c.ready(&mut plain).await;
    assert_eq!(c.http.get(&routes::result(&plain.eid())).await.0, 200);
    c.kill().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_hash_rule_is_checked_on_every_census_entry() {
    let c = Cluster::start("groups_hash_rule", 3, |cfg| cfg.group_loopback_http = true).await;
    let start = now_s() + 600;
    let nonce = [0x22; 32];
    let mut wrong = ids(&nonce, 2, Some(0), 1_000, 5);
    wrong.push(ids(&nonce, 2, Some(1), 1, 6)[0]);
    let censuses = vec![wrong, ids(&nonce, 2, Some(1), 1_000, 7)];
    let mut g = group(
        &hub_url(&c),
        RULE_HASH,
        nonce,
        censuses,
        0,
        (start, start + 600),
    );
    for (o, d) in g.shards.iter_mut().zip(&g.docs) {
        c.ready(o).await;
        assert_eq!(post_doc(&c, &o.eid(), d).await, 200);
    }
    let post = GroupPost::Manifest(g.signed.clone());
    let r = post_group(&c, &g.shards[0].eid(), &post).await;
    assert_eq!(code(&r), (400, Some(ErrorCode::BadRequest)));
    assert_eq!(detail(&r), "census not of this shard");
    assert_eq!(
        code(&post_group(&c, &g.shards[1].eid(), &post).await),
        (200, None)
    );
    c.kill().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_failed_shard_is_rerun_once_per_attempt() {
    let lead = 5;
    let mut c = Cluster::start("groups_amend", 3, |cfg| {
        cfg.group_loopback_http = true;
        cfg.group_amend_lead = Duration::from_secs(lead);
        cfg.timeouts.ceremony_timeout = Duration::from_secs(2);
    })
    .await;
    let start = now_s() + sc(Duration::from_secs(45)).as_secs();
    let (end, nonce) = (start + 3600, [0x23; 32]);
    let census0 = ids(&nonce, 2, None, 1_000, 8);
    let censuses = vec![census0.clone(), ids(&nonce, 2, None, 1_000, 9)];
    let mut g = group(
        &hub_url(&c),
        RULE_DISTRICT,
        nonce,
        censuses,
        0,
        (start, end),
    );
    // Shard 0's key ceremony never completes.
    c.wardens[2].set_behavior(|b| b.ceremony = false);
    let body = g.shards[0].create();
    let _: wardens_protocol::wire::CreateElectionResponse =
        c.http.post_ok(routes::ELECTIONS, &body).await;
    let (e0, e1) = (g.shards[0].eid(), g.shards[1].eid());
    let failed = c
        .http
        .wait_state(&e0, T, |s| {
            s == ElectionState::Failed(FailReason::CeremonyTimeout)
        })
        .await;
    assert!(failed.key_set.is_none());
    c.wardens[2].set_behavior(|b| b.ceremony = true);
    c.ready(&mut g.shards[1]).await;
    for (o, d) in g.shards.iter().zip(&g.docs) {
        assert_eq!(post_doc(&c, &o.eid(), d).await, 200);
    }
    for o in &g.shards {
        assert_eq!(
            code(&post_group(&c, &o.eid(), &GroupPost::Manifest(g.signed.clone())).await),
            (200, None)
        );
    }

    // The rerun of shard 0: same census, a window of its own, attempt 1.
    let rerun_window = |s: u64| (s, end + 60);
    let make_rerun = |seed: u64, census: &[VoterId], attempt: u16, salt: u8, (s, e): (u64, u64)| {
        let mut o = shard_org(seed, census, 0, s, e);
        let d = doc(&g.manifest.group_id, 0, 2, attempt, salt);
        describe(&mut o, &d);
        (o, d)
    };
    let amend = |prev: ElectionId, o: &Org, attempt: u16, cause: AmendCause, state: u8| {
        let a = GroupAmend {
            group_id: g.manifest.group_id,
            manifest_digest: g.digest(),
            index: 0,
            attempt,
            prev_election_id: prev,
            prev_state: state,
            cause,
            election_id: o.eid(),
            params_digest: o.params.digest(),
            urls: vec![hub_url(&c)],
        };
        GroupPost::Amend {
            manifest: g.signed.clone(),
            amend: sign_amend(&a, &organizer(), &mut rng(81)).unwrap(),
        }
    };
    let failed_code = state_code(ElectionState::Failed(FailReason::CeremonyTimeout));
    // Too soon: the rerun starts less than `lead` seconds after its post.
    let (mut soon, soon_doc) = make_rerun(970, &census0, 1, 0x60, rerun_window(now_s() + 2));
    c.ready(&mut soon).await;
    assert_eq!(post_doc(&c, &soon.eid(), &soon_doc).await, 200);
    let r = post_group(
        &c,
        &soon.eid(),
        &amend(e0, &soon, 1, AmendCause::Failed, failed_code),
    )
    .await;
    assert_eq!(code(&r), (409, Some(ErrorCode::InvalidState)));
    // Ends before the group: refused.
    let s = now_s() + lead + sc(Duration::from_secs(30)).as_secs();
    let (mut short, short_doc) = make_rerun(971, &census0, 1, 0x61, (s, end - 1));
    c.ready(&mut short).await;
    assert_eq!(post_doc(&c, &short.eid(), &short_doc).await, 200);
    let r = post_group(
        &c,
        &short.eid(),
        &amend(e0, &short, 1, AmendCause::Failed, failed_code),
    )
    .await;
    assert!(detail(&r).contains("ends before"), "{}", detail(&r));
    // Another census: refused.
    let (mut other, other_doc) = make_rerun(
        972,
        &ids(&nonce, 2, None, 1_000, 10),
        1,
        0x62,
        rerun_window(s),
    );
    c.ready(&mut other).await;
    assert_eq!(post_doc(&c, &other.eid(), &other_doc).await, 200);
    let r = post_group(
        &c,
        &other.eid(),
        &amend(e0, &other, 1, AmendCause::Failed, failed_code),
    )
    .await;
    assert!(detail(&r).contains("census"), "{}", detail(&r));
    // A cause that does not fit: shard 1 is ready, not failed.
    let r = post_group(&c, &e1, &{
        let a = GroupAmend {
            group_id: g.manifest.group_id,
            manifest_digest: g.digest(),
            index: 1,
            attempt: 1,
            prev_election_id: e1,
            prev_state: failed_code,
            cause: AmendCause::Failed,
            election_id: [0x41; 32],
            params_digest: [0x42; 32],
            urls: vec![hub_url(&c)],
        };
        GroupPost::Amend {
            manifest: g.signed.clone(),
            amend: sign_amend(&a, &organizer(), &mut rng(82)).unwrap(),
        }
    })
    .await;
    assert_eq!(code(&r), (409, Some(ErrorCode::InvalidState)));

    // Accepted at the rerun's election and at the failed one, then visible at both.
    let (mut rerun, rerun_doc) = make_rerun(973, &census0, 1, 0x63, rerun_window(s));
    c.ready(&mut rerun).await;
    assert_eq!(post_doc(&c, &rerun.eid(), &rerun_doc).await, 200);
    let a1 = amend(e0, &rerun, 1, AmendCause::Failed, failed_code);
    assert_eq!(code(&post_group(&c, &rerun.eid(), &a1).await), (200, None));
    assert_eq!(code(&post_group(&c, &e0, &a1).await), (200, None));
    assert_eq!(code(&post_group(&c, &e0, &a1).await), (200, None), "again");
    let at_rerun = objects(&c, &routes::group(&rerun.eid())).await.objects;
    assert_eq!(
        at_rerun.iter().map(|o| o.kind).collect::<Vec<_>>(),
        [GroupKind::Manifest, GroupKind::Amend]
    );
    let at_failed = objects(&c, &routes::group(&e0)).await.objects;
    assert_eq!(at_failed.len(), 2, "its manifest and the amendment");
    // A second amendment for attempt 1 (another election) is refused everywhere.
    let (mut fork, fork_doc) = make_rerun(974, &census0, 1, 0x64, rerun_window(s));
    c.ready(&mut fork).await;
    assert_eq!(post_doc(&c, &fork.eid(), &fork_doc).await, 200);
    let a1b = amend(e0, &fork, 1, AmendCause::Failed, failed_code);
    assert_eq!(
        code(&post_group(&c, &fork.eid(), &a1b).await),
        (409, Some(ErrorCode::Conflict))
    );
    assert_eq!(
        code(&post_group(&c, &e0, &a1b).await),
        (409, Some(ErrorCode::Conflict))
    );
    // A gap in attempts: attempt 2 must replace attempt 1's election, not the original.
    let (mut gap, gap_doc) = make_rerun(975, &census0, 2, 0x65, rerun_window(s));
    c.ready(&mut gap).await;
    assert_eq!(post_doc(&c, &gap.eid(), &gap_doc).await, 200);
    let a2 = amend(e0, &gap, 2, AmendCause::Failed, failed_code);
    let r = post_group(&c, &e0, &a2).await;
    assert!(detail(&r).contains("current attempt"), "{}", detail(&r));
    // The rerun's result is embargoed until its own, later, end.
    let (s404, _) = c.http.get(&routes::result(&rerun.eid())).await;
    assert_eq!(s404, 404);

    // A shard that never got its manifest by `start` can be rerun too; one that holds its
    // manifest cannot be rerun for that cause.
    let mut g2 = group(
        &hub_url(&c),
        RULE_DISTRICT,
        [0x24; 32],
        vec![ids(&nonce, 1, None, 1_000, 11)],
        0,
        (start, end),
    );
    let late = g2.shards[0].eid();
    c.ready(&mut g2.shards[0]).await;
    assert_eq!(post_doc(&c, &late, &g2.docs[0]).await, 200);
    let no_manifest = |g: &Group, index: u16, prev: ElectionId| {
        let a = GroupAmend {
            group_id: g.manifest.group_id,
            manifest_digest: g.digest(),
            index,
            attempt: 1,
            prev_election_id: prev,
            prev_state: state_code(ElectionState::Ready),
            cause: AmendCause::NoManifest,
            election_id: [0x43; 32],
            params_digest: [0x44; 32],
            urls: vec![hub_url(&c)],
        };
        GroupPost::Amend {
            manifest: g.signed.clone(),
            amend: sign_amend(&a, &organizer(), &mut rng(83)).unwrap(),
        }
    };
    let r = post_group(&c, &late, &no_manifest(&g2, 0, late)).await;
    assert_eq!(
        code(&r),
        (409, Some(ErrorCode::InvalidState)),
        "before its start"
    );
    until(start).await;
    assert_eq!(
        code(&post_group(&c, &late, &no_manifest(&g2, 0, late)).await),
        (200, None)
    );
    let r = post_group(&c, &e1, &no_manifest(&g, 1, e1)).await;
    assert_eq!(
        code(&r),
        (409, Some(ErrorCode::InvalidState)),
        "shard 1 holds its manifest"
    );

    // Group objects are audit data: the failed shard is purged and keeps them, and a signed
    // result stores once per transcript.
    let path = c.dir.join("hub.db");
    wait_for(T, || {
        let path = path.clone();
        async move {
            let c = Connection::open(&path).ok()?;
            c.query_row(
                "SELECT purged_at FROM elections WHERE election_id = ?1",
                params![e0.as_slice()],
                |r| r.get::<_, Option<i64>>(0),
            )
            .ok()
            .flatten()
        }
    })
    .await
    .expect("purged");
    assert_eq!(objects(&c, &routes::group(&e0)).await.objects.len(), 2);
    let result = GroupPost::Result {
        manifest: g.signed.clone(),
        result: sign_result(
            &g.manifest,
            &g.digest(),
            &[0x5e; 32],
            &organizer(),
            &mut rng(84),
        )
        .unwrap(),
    };
    assert_eq!(code(&post_group(&c, &e1, &result).await), (200, None));
    assert_eq!(code(&post_group(&c, &e1, &result).await), (200, None));
    assert_eq!(
        code(&post_group(&c, &late, &result).await).0,
        400,
        "no manifest there"
    );
    c.restart(|cfg| cfg.group_loopback_http = true).await;
    assert_eq!(objects(&c, &routes::group(&e0)).await.objects.len(), 2);
    assert_eq!(
        objects(&c, &routes::group(&e1))
            .await
            .objects
            .iter()
            .map(|o| o.kind)
            .collect::<Vec<_>>(),
        [GroupKind::Manifest, GroupKind::Result]
    );
    c.kill().await;
}

#[test]
fn group_objects_are_written_once_and_claims_are_backfilled_by_the_migration() {
    let path = tmpdir("groups_migration").join("hub.db");
    let mut conn = hub_store::open(&path).unwrap();
    let eid = [0x31u8; 32];
    // Verified params, as schema 22 asks of every election it migrates.
    let verified = Org::new(31, &ElectionSpec::new(3, 2, 2, 1, 3))
        .params
        .canonical();
    conn.execute(
        "INSERT INTO elections (election_id, params, organizer_sig, state, created_at)
         VALUES (?1, ?2, x'00', 'ready', 0)",
        params![eid.as_slice(), verified],
    )
    .unwrap();
    let gid = [0xab; 32];
    let v2 = doc(&gid, 1, 4, 2, 0x40);
    hub_store::put_metadata(&mut conn, &eid, &v2, None, 1).unwrap();
    let claim = hub_store::group_claim(&conn, &eid).unwrap().unwrap();
    assert_eq!(
        (claim.group_id, claim.shard, claim.shards, claim.attempt),
        (gid, 1, 4, 2)
    );
    assert!(hub_store::group_unpublished(&conn, &eid).unwrap());
    assert!(hub_store::in_group(&conn, &eid).unwrap());
    assert!(conn.execute("DELETE FROM group_claims", []).is_err());
    drop(conn);

    // Back to 20 (no group object yet) and up again: the claim comes back from the document.
    back_to_21(&path);
    hub_store::downgrade_to_20(&path).unwrap();
    let c = Connection::open(&path).unwrap();
    assert!(c.prepare("SELECT 1 FROM group_claims").is_err());
    // Schema 22 migrates only ended elections; the state comes back after the upgrade.
    let state: String = c
        .query_row(
            "SELECT state FROM elections WHERE election_id = ?1",
            [eid.as_slice()],
            |r| r.get(0),
        )
        .unwrap();
    c.execute("UPDATE elections SET state = 'finished'", [])
        .unwrap();
    drop(c);
    let mut conn = hub_store::open(&path).unwrap();
    conn.execute("UPDATE elections SET state = ?1", [&state])
        .unwrap();
    let back = hub_store::group_claim(&conn, &eid).unwrap().unwrap();
    assert_eq!(back, claim);

    // Objects: written once, never updated or deleted; another manifest is a conflict.
    let obj = |b: u8| hub_store::NewGroupObject {
        kind: GroupKind::Manifest,
        reference: Vec::new(),
        group_id: gid,
        shard: 1,
        attempt: 0,
        ends_at: Some(1_000),
        subject: None,
        object: SignedGroupObject {
            bytes: vec![b; 4],
            sig: vec![9; 4],
        },
    };
    let put = |c: &mut Connection, b| hub_store::put_group_objects(c, &eid, &[obj(b)], 2);
    assert_eq!(put(&mut conn, 1).unwrap(), hub_store::GroupPut::Stored);
    assert_eq!(put(&mut conn, 1).unwrap(), hub_store::GroupPut::Same);
    assert!(matches!(
        put(&mut conn, 2),
        Err(hub_store::HubStoreError::Conflict("group_object_exists"))
    ));
    assert!(!hub_store::group_unpublished(&conn, &eid).unwrap());
    assert_eq!(
        hub_store::group_embargo_end(&conn, &eid).unwrap(),
        Some(1_000)
    );
    assert!(
        conn.execute("UPDATE group_objects SET sig = x'00'", [])
            .is_err()
    );
    assert!(conn.execute("DELETE FROM group_objects", []).is_err());
    drop(conn);
    // A file that holds a group object does not go back to 20.
    assert!(matches!(
        hub_store::downgrade_to_20(&path),
        Err(hub_store::HubStoreError::Schema(_))
    ));
    // A malformed v4 description claims nothing and is refused by the API (claim_of_document).
    assert!(hub_store::claim_of_document(br#"{"v":4}"#).is_err());
    assert!(
        hub_store::claim_of_document(
            br#"{"v":4,"group":{"id":"AB","shard":0,"shards":1,"attempt":0}}"#
        )
        .is_err()
    );
    assert_eq!(
        hub_store::claim_of_document(br#"{"v":1,"title":"x"}"#),
        Ok(None)
    );
    // A stock shard's version 2 description claims nothing.
    let gid = hex32(&[7; 32]);
    let v2 = format!(r#"{{"v":2,"group":{{"id":"{gid}","shard":0,"shards":1,"attempt":0}}}}"#);
    assert_eq!(hub_store::claim_of_document(v2.as_bytes()), Ok(None));
}

/// Ruling R17 (gate G1, G10): a shard that finished with its manifest is never replaced, and
/// `closed early` or `unavailable` need the hub's own evidence; reruns run on listed hubs only;
/// an election keeps at most eight signed results.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_finished_shard_is_never_replaced_and_causes_need_evidence() {
    let c = Cluster::start("groups_r17", 3, |cfg| {
        cfg.group_loopback_http = true;
        cfg.group_amend_lead = Duration::ZERO;
    })
    .await;
    let start = now_s() + sc(Duration::from_secs(10)).as_secs();
    let end = start + 4;
    let nonce = [0x25; 32];
    let censuses = vec![
        ids(&nonce, 2, None, 1_000, 12),
        ids(&nonce, 2, None, 1_000, 13),
    ];
    let mut g = group(
        &hub_url(&c),
        RULE_DISTRICT,
        nonce,
        censuses,
        0,
        (start, end),
    );
    for (o, d) in g.shards.iter_mut().zip(&g.docs) {
        c.ready(o).await;
        assert_eq!(post_doc(&c, &o.eid(), d).await, 200);
    }
    let e0 = g.shards[0].eid();
    let manifest = GroupPost::Manifest(g.signed.clone());
    assert_eq!(code(&post_group(&c, &e0, &manifest).await), (200, None));
    let amend = |cause: AmendCause, state: u8, urls: Vec<String>| {
        let a = GroupAmend {
            group_id: g.manifest.group_id,
            manifest_digest: g.digest(),
            index: 0,
            attempt: 1,
            prev_election_id: e0,
            prev_state: state,
            cause,
            election_id: [0x45; 32],
            params_digest: [0x46; 32],
            urls,
        };
        GroupPost::Amend {
            manifest: g.signed.clone(),
            amend: sign_amend(&a, &organizer(), &mut rng(85)).unwrap(),
        }
    };
    let here = || vec![hub_url(&c)];
    // A rerun on a hub the manifest does not list is refused before anything else.
    let r = post_group(
        &c,
        &e0,
        &amend(
            AmendCause::Unavailable,
            0,
            vec!["https://other.example".into()],
        ),
    )
    .await;
    assert_eq!(code(&r), (400, Some(ErrorCode::BadRequest)));
    assert!(detail(&r).contains("not listed"), "{}", detail(&r));
    // Before its end, a shard without a close request is not `closed early`.
    let ready = state_code(ElectionState::Ready);
    let r = post_group(&c, &e0, &amend(AmendCause::ClosedEarly, ready, here())).await;
    assert_eq!(
        code(&r),
        (409, Some(ErrorCode::InvalidState)),
        "{}",
        detail(&r)
    );
    // Once it finished with its manifest, no cause replaces it.
    c.http
        .wait_state(&e0, T, |s| s == ElectionState::Finished)
        .await;
    let finished = state_code(ElectionState::Finished);
    for (cause, state) in [
        (AmendCause::ClosedEarly, finished),
        (AmendCause::Unavailable, finished),
        (AmendCause::NoManifest, finished),
        (
            AmendCause::Failed,
            state_code(ElectionState::Failed(FailReason::TallyTimeout)),
        ),
    ] {
        let r = post_group(&c, &e0, &amend(cause, state, here())).await;
        assert_eq!(
            code(&r),
            (409, Some(ErrorCode::InvalidState)),
            "{cause:?}: {}",
            detail(&r)
        );
    }
    // Eight signed results at most per election.
    for i in 0..8u8 {
        let result = GroupPost::Result {
            manifest: g.signed.clone(),
            result: sign_result(
                &g.manifest,
                &g.digest(),
                &[i; 32],
                &organizer(),
                &mut rng(86),
            )
            .unwrap(),
        };
        assert_eq!(
            code(&post_group(&c, &e0, &result).await),
            (200, None),
            "result {i}"
        );
    }
    let ninth = GroupPost::Result {
        manifest: g.signed.clone(),
        result: sign_result(
            &g.manifest,
            &g.digest(),
            &[9; 32],
            &organizer(),
            &mut rng(87),
        )
        .unwrap(),
    };
    assert_eq!(
        code(&post_group(&c, &e0, &ninth).await),
        (409, Some(ErrorCode::Conflict))
    );
    c.kill().await;
}
