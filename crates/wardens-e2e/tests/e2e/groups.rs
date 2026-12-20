//! S2 AC4-AC6: a national vote as a group of four hash-rule shards, end to end, every shard
//! verified (the fake proof) and audited with its ballot proofs. One shard's hub has two lying
//! wardens, so it misses its tally deadline; the group is `Incomplete` naming it, the organizer
//! reruns it on another hub under an amendment and the group is `Complete` with the rerun. On
//! the same data: a stale first URL, an unreachable hub, a wrong pin, a watcher's early close,
//! a signed transcript, and tampered hub answers, each reported for its shard alone.
use std::collections::BTreeMap;
use std::sync::Mutex;
use std::time::Duration;

use wardens_ballot::testing::DigestBoundProof;
use wardens_ballot::validator::policy_of;
use wardens_hub::HubTimeouts;
use wardens_node::hooks::{NodeCrashPoint, NodeHooks};
use wardens_protocol::ElectionId;
use wardens_protocol::group::{AmendCause, RULE_HASH, ShardCode, UrlPolicy};
use wardens_protocol::params::CensusEntry;
use wardens_protocol::state::{ElectionState, FailReason};
use wardens_protocol::wire::{ErrorCode, GroupObjectsResponse, GroupPost, encode};
use wardens_sdk::group::{
    Gap, GroupCheckError, GroupOptions, GroupOutcome, GroupSpec, GroupStatus, GroupWarning,
    HubDirectory, Hubs, Observation, ShardFault, ShardPlan, amend_shard, create_group, post_result,
    split_by_hash, verify_group,
};
use wardens_sdk::metadata::{MetadataDraft, build_metadata};
use wardens_sdk::{CheckOptions, ElectionSpec, HubClient, Organizer, SdkError, Transcript};

use crate::harness::*;

fn timeouts() -> HubTimeouts {
    HubTimeouts {
        ack_timeout: Duration::from_secs(20),
        ceremony_timeout: Duration::from_secs(60),
        report_timeout: Duration::from_secs(10),
        tally_deadline: Duration::from_secs(120),
        tick: Duration::from_millis(200),
        auth_timeout: Duration::from_secs(60),
        ready_deadline: Duration::from_secs(60),
        transfer_idle: Duration::from_secs(60),
        transfer_deadline: Duration::from_secs(900),
        quarantine_timeout: Duration::from_secs(120),
        nack_grace: Duration::from_millis(300),
        reconnect_grace: Duration::from_secs(2),
        progress_stall: Duration::from_secs(60),
        offer_backoff: Duration::from_millis(500),
        offer_backoff_max: Duration::from_secs(5),
    }
}

/// A port nothing listens on: the stale or dead first URL of shard 0.
const DEAD: &str = "http://127.0.0.1:9";
const SHARDS: u16 = 4;
const ROLL: u32 = 4_400;

fn draft() -> MetadataDraft {
    serde_json::from_value(serde_json::json!({
        "title": "National vote",
        "description": "",
        "layout": {"type": "single",
            "options": [{"title": "Yes", "description": ""}, {"title": "No", "description": ""}]},
        "access": "links"
    }))
    .unwrap()
}

/// The shards' election spec in `start..end`: the draft's ballot mode, unit weights.
fn election(start: u64, end: u64) -> ElectionSpec {
    let built = build_metadata(draft(), &mut wardens_crypto::os_rng()).unwrap();
    ElectionSpec {
        nu: 3,
        theta: 2,
        quorum_q: 2,
        mode: built.mode,
        max_weight: 1,
        start,
        end,
        allow_theta_one: false,
        committee: Some((1..=3).map(warden_wid).collect()),
        organizer_nonce: None,
    }
}

/// `votes` (one value per option) as the lane values of `e`'s packing: the fake proof checks
/// no value, so the test packs as the prover would.
fn packed(e: &Election, votes: &[Vote]) -> Vec<Vote> {
    let (p, mode) = (e.policy.packing(), &e.policy.mode);
    (votes.iter())
        .map(|(n, v)| (*n, p.pack(mode, v, 1).unwrap()))
        .collect()
}

/// Group totals (lane sums) per option under `e`'s packing, which every shard shares.
fn per_option(e: &Election, totals: &[u128]) -> Vec<u64> {
    let lanes: Vec<u64> = totals.iter().map(|t| u64::try_from(*t).unwrap()).collect();
    (e.policy.packing())
        .decode_tally(e.policy.mode.num_fields, &lanes)
        .unwrap()
}

/// The auditor of [`opts`]: every shard's complaints and ballot proofs.
struct Auditor {
    complaints: std::sync::Arc<dyn wardens_protocol::complaint::ComplaintVerifier>,
    proofs: DigestBoundProof,
}

impl Auditor {
    fn of(c: &Cluster) -> Auditor {
        Auditor {
            complaints: c.complaint_verifier(),
            proofs: DigestBoundProof::new(),
        }
    }
}

/// Clients by URL with per-URL overrides (a replayed transcript, an unreachable hub), each
/// recording what it reads.
#[derive(Default)]
struct Dir {
    replay: BTreeMap<String, Transcript>,
    down: Vec<String>,
    /// A manifest URL served by another address (a lying proxy).
    redirect: BTreeMap<String, String>,
    recorded: Mutex<BTreeMap<String, HubClient>>,
}

impl HubDirectory for Dir {
    fn client(&self, url: &str) -> Result<HubClient, SdkError> {
        if self.down.iter().any(|d| d == url) {
            return Err(SdkError::InvalidInput("hub down"));
        }
        if let Some(t) = self.replay.get(url) {
            return Ok(HubClient::replay(t.clone()));
        }
        if let Some(to) = self.redirect.get(url) {
            return HubClient::new(to, Duration::from_secs(120));
        }
        let mut rec = self.recorded.lock().unwrap();
        if let Some(c) = rec.get(url) {
            return Ok(c.clone());
        }
        let c = HubClient::new(url, Duration::from_secs(120))?.recording();
        rec.insert(url.to_string(), c.clone());
        Ok(c)
    }
}

impl Dir {
    fn transcript(&self, url: &str) -> Transcript {
        self.recorded.lock().unwrap()[url].transcript().unwrap()
    }
}

fn opts<'a>(auditor: &'a Auditor, observations: &'a [Observation]) -> GroupOptions<'a> {
    GroupOptions {
        urls: UrlPolicy {
            loopback_http: true,
        },
        complaints: Some(auditor.complaints.as_ref()),
        validator: Some(&auditor.proofs),
        observations,
        ..GroupOptions::default()
    }
}

fn codes(o: &GroupOutcome) -> Vec<ShardCode> {
    o.shards.iter().map(|s| s.code).collect()
}

fn not_covered(o: &GroupOutcome) -> Vec<(u16, Gap)> {
    match &o.status {
        GroupStatus::Incomplete { not_covered, .. } => not_covered
            .iter()
            .map(|n| (n.index, n.reason.clone()))
            .collect(),
        _ => Vec::new(),
    }
}

async fn until(t: u64) {
    while now_s() < t {
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

/// The shard elections' key sets, once ready, and their served policies.
async fn ready(org: &Organizer, c: &Cluster, id: &ElectionId) -> Election {
    let keys = org
        .wait_ready(id, &c.trusted(), CONNECT_TIMEOUT)
        .await
        .expect("key ceremony");
    let bytes = c.client().policy(id).await.unwrap().expect("policy");
    Election {
        id: *id,
        params: keys.params.clone(),
        policy: policy_of(&keys.params, &bytes).unwrap(),
        keys,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_four_shard_group_on_two_hubs_with_a_failed_shard_rerun() {
    let cfg = || ClusterConfig {
        groups: true,
        ..ClusterConfig::new(3, timeouts())
    };
    // Hub C's wardens 2 and 3 sign aggregates that do not open: its shard never gets θ valid
    // partials and fails at its (shorter) tally deadline.
    let lying = NodeHooks {
        tamper_partial: true,
        ..NodeHooks::default()
    };
    let mut cfg_c = cfg();
    cfg_c.node_hooks = vec![NodeHooks::default(), lying.clone(), lying];
    cfg_c.hub.tally_deadline = sc(Duration::from_secs(40));
    cfg_c.hub.ready_deadline = sc(Duration::from_secs(20));
    let (a, b, c) = (
        Cluster::start("s2-group-a", cfg()).await,
        Cluster::start("s2-group-b", cfg()).await,
        Cluster::start("s2-group-c", cfg_c).await,
    );
    let (url_a, url_b, url_c) = (a.hub_url(), b.hub_url(), c.hub_url());
    let (org_a, org_b, org_c) = (a.organizer(), b.organizer(), c.organizer());
    let trusted = a.trusted();
    let auditor = Auditor::of(&a);

    // The roll, frozen, then the nonce, then the split by the hash rule.
    let roll: Vec<CensusEntry> = (0..ROLL).map(|n| CensusEntry::unit(voter_vid(n))).collect();
    let pk = organizer_sk().public_key().as_bytes().to_vec();
    let nonce = [0x5b; 32];
    let parts = split_by_hash(&pk, &nonce, roll, SHARDS);
    assert!(
        parts.iter().all(|p| p.len() >= 1_000),
        "{:?}",
        parts.iter().map(Vec::len).collect::<Vec<_>>()
    );
    let voters_of = |i: u16| -> Vec<u32> {
        (0..ROLL)
            .filter(|n| wardens_protocol::group::shard_of(&pk, &nonce, &voter_vid(*n), SHARDS) == i)
            .collect()
    };
    let start = now_s() + sc(Duration::from_secs(40)).as_secs();
    let end = start + sc(Duration::from_secs(25)).as_secs();
    let spec = GroupSpec {
        rule: RULE_HASH,
        nonce,
        election: election(start, end),
        draft: draft(),
    };
    // Shards 0 and 2 on hub A, 1 on hub B, 3 on hub C; shard 0 lists a dead mirror first.
    let urls = |i: u16| match i {
        0 => vec![DEAD.to_string(), url_a.clone()],
        3 => vec![url_c.clone()],
        i if i % 2 == 0 => vec![url_a.clone()],
        _ => vec![url_b.clone()],
    };
    let plans: Vec<ShardPlan> = (0..SHARDS)
        .map(|i| ShardPlan {
            census: parts[usize::from(i)].clone(),
            urls: urls(i),
        })
        .collect();
    let orgs: Vec<&Organizer> = (0..SHARDS)
        .map(|i| match i {
            3 => org_c.as_ref(),
            i if i % 2 == 0 => org_a.as_ref(),
            _ => org_b.as_ref(),
        })
        .collect();
    let group = create_group(&orgs, &spec, plans, &trusted)
        .await
        .expect("group");
    let cluster = |i: u16| match i {
        3 => &c,
        i if i.is_multiple_of(2) => &a,
        _ => &b,
    };
    let mut shards = Vec::new();
    for (i, p) in (0..SHARDS).zip(&group.elections) {
        shards.push(ready(orgs[usize::from(i)], cluster(i), &p.election_id).await);
    }
    // The group totals add lane sums, so every shard's voter cap must give one packing.
    assert!(
        (shards.iter()).all(|e| e.policy.packing() == shards[0].policy.packing()),
        "the shards' packings differ"
    );

    // Before `end`: a verification sees no shard finished. Its recording of hub A is the
    // stale mirror used below.
    let early = Dir::default();
    let o = verify_group(
        &early,
        &group.signed,
        &group.digest,
        &trusted,
        opts(&auditor, &[]),
    )
    .await
    .unwrap();
    // With no covered answer, a shard reports its first URL's: shard 0's dead mirror.
    assert_eq!(
        codes(&o),
        [
            ShardCode::Unavailable,
            ShardCode::Unfinished,
            ShardCode::Unfinished,
            ShardCode::Unfinished
        ]
    );
    assert!(
        o.shards[0].tried[1].1.starts_with("Unfinished"),
        "{:?}",
        o.shards[0].tried
    );
    let stale = early.transcript(&url_a);

    // Twenty voters per shard.
    until(start).await;
    let mut planned = [0u64; 2];
    let mut votes_of = BTreeMap::new();
    for i in 0..SHARDS {
        let votes: Vec<Vote> = voters_of(i)
            .into_iter()
            .take(20)
            .map(|n| (n, if n % 3 == 0 { vec![1, 0] } else { vec![0, 1] }))
            .collect();
        let e = &shards[usize::from(i)];
        let ballots = build_ballots(&e.keys, &packed(e, &votes)).await;
        if i != 3 {
            for (t, x) in planned.iter_mut().zip(expected_tally(2, &votes, &[])) {
                *t += x;
            }
        }
        votes_of.insert(i, votes);
        cluster(i).submit(e, ballots).await;
    }
    // No shard closes early, and its result waits for the group's end.
    assert!(org_a.close(&shards[0].id).await.is_err());
    assert!(a.client().result(&shards[0].id).await.is_err());
    until(end).await;
    for i in 0..SHARDS {
        let r = cluster(i)
            .wait_terminal(&shards[usize::from(i)].id, Duration::from_secs(120))
            .await;
        let want = if i == 3 {
            ElectionState::Failed(FailReason::TallyTimeout)
        } else {
            ElectionState::Finished
        };
        assert_eq!(r.state, want, "shard {i}");
    }

    // Incomplete: shard 3 failed, its census not covered; the others summed.
    let hubs = Hubs::any(Duration::from_secs(120));
    let o = verify_group(
        &hubs,
        &group.signed,
        &group.digest,
        &trusted,
        opts(&auditor, &[]),
    )
    .await
    .unwrap();
    assert_eq!(
        not_covered(&o),
        [(3, Gap::Failed("failed_tally_timeout".into()))]
    );
    let GroupStatus::Incomplete {
        voters_not_covered, ..
    } = &o.status
    else {
        unreachable!()
    };
    assert_eq!(*voters_not_covered, parts[3].len() as u64);
    assert_eq!(per_option(&shards[0], &o.totals), planned);
    assert!(!o.signable);
    // Shard 0 answered at its second URL; the dead first one is in `tried`.
    assert_eq!(o.shards[0].url.as_deref(), Some(url_a.as_str()));
    assert_eq!(o.shards[0].tried[0].0, DEAD);
    // Each small shard is warned.
    assert!(o.warnings.len() >= 3);

    // The rerun of shard 3 on hub B, same census, a window of its own; hub C is not asked.
    let start2 = now_s() + sc(Duration::from_secs(20)).as_secs();
    let end2 = (start2 + sc(Duration::from_secs(20)).as_secs()).max(end);
    let (rerun, _) = amend_shard(
        &org_b,
        Some(org_c.as_ref()),
        &group.view(),
        3,
        (
            AmendCause::Failed,
            Some(ElectionState::Failed(FailReason::TallyTimeout)),
        ),
        &spec,
        parts[3].clone(),
        (start2, end2),
        vec![url_b.clone()],
        &trusted,
    )
    .await
    .expect("amend");
    let e3 = ready(&org_b, &b, &rerun.election_id).await;
    until(start2).await;
    let votes = votes_of[&3].clone();
    for (t, x) in planned.iter_mut().zip(expected_tally(2, &votes, &[])) {
        *t += x;
    }
    b.submit(&e3, build_ballots(&e3.keys, &packed(&e3, &votes)).await)
        .await;
    until(end2).await;
    assert_eq!(
        b.wait_terminal(&e3.id, Duration::from_secs(120))
            .await
            .state,
        ElectionState::Finished
    );

    // Complete with the rerun; totals are the plan; the transcript is stable and signable.
    assert_eq!(e3.policy.packing(), shards[0].policy.packing());
    let o = verify_group(
        &hubs,
        &group.signed,
        &group.digest,
        &trusted,
        opts(&auditor, &[]),
    )
    .await
    .unwrap();
    let GroupStatus::Complete { reruns } = &o.status else {
        panic!("{:?}", o.status)
    };
    assert_eq!(reruns.len(), 1);
    assert_eq!(reruns[0].index, 3);
    assert_eq!(
        reruns[0].attempts,
        [
            (
                hex::encode(shards[3].id),
                Some("failed_tally_timeout".to_string())
            ),
            (hex::encode(e3.id), Some("finished".to_string())),
        ]
    );
    assert_eq!(per_option(&shards[0], &o.totals), planned);
    assert!(o.signable && !o.transcript_signed);
    let again = verify_group(
        &hubs,
        &group.signed,
        &group.digest,
        &trusted,
        opts(&auditor, &[]),
    )
    .await
    .unwrap();
    assert_eq!(again.transcript, o.transcript);
    let mut view = group.view();
    view.amendments = wardens_sdk::group::fetch_group(
        &b.client(),
        &group.manifest.group_id,
        &group.digest,
        UrlPolicy {
            loopback_http: true,
        },
    )
    .await
    .unwrap()
    .amendments;
    post_result(&org_a, &view, &o.transcript, &hubs)
        .await
        .unwrap();
    let signed = verify_group(
        &hubs,
        &group.signed,
        &group.digest,
        &trusted,
        opts(&auditor, &[]),
    )
    .await
    .unwrap();
    assert!(signed.transcript_signed);

    // A watcher saw shard 0 close early: `ClosedEarly`, never counted.
    let seen = [Observation {
        index: 0,
        election_id: shards[0].id,
        // Before `end − 60 s`; this test's window is shorter than that slack.
        at: end - 120,
        what: "closing or later".into(),
    }];
    let o = verify_group(
        &hubs,
        &group.signed,
        &group.digest,
        &trusted,
        opts(&auditor, &seen),
    )
    .await
    .unwrap();
    assert_eq!(not_covered(&o), [(0, Gap::ClosedEarly)]);
    // A wrong pin is an error for the whole group.
    assert!(matches!(
        verify_group(
            &hubs,
            &group.signed,
            &[0; 32],
            &trusted,
            opts(&auditor, &[])
        )
        .await,
        Err(GroupCheckError::ManifestMismatch)
    ));
    // Hub B unreachable: its shards are `Unavailable`, hub A's still summed.
    let down = Dir {
        down: vec![url_b.clone()],
        ..Dir::default()
    };
    let o = verify_group(
        &down,
        &group.signed,
        &group.digest,
        &trusted,
        opts(&auditor, &[]),
    )
    .await
    .unwrap();
    assert_eq!(
        codes(&o),
        [
            ShardCode::Covered,
            ShardCode::Unavailable,
            ShardCode::Covered,
            ShardCode::Unavailable
        ]
    );
    // A stale first URL (the recording from before `end`) and the current hub second.
    let stale_first = Dir {
        replay: [(DEAD.to_string(), stale)].into(),
        ..Dir::default()
    };
    let o = verify_group(
        &stale_first,
        &group.signed,
        &group.digest,
        &trusted,
        opts(&auditor, &[]),
    )
    .await
    .unwrap();
    assert!(o.status.is_complete(), "{:?}", o.status);
    assert_eq!(o.shards[0].url.as_deref(), Some(url_a.as_str()));
    assert!(
        o.shards[0].tried[0].1.starts_with("Unfinished"),
        "{:?}",
        o.shards[0].tried
    );

    // Tampered answers, replayed from a recording: each is `Invalid` for its shard alone.
    let rec = Dir::default();
    let o = verify_group(
        &rec,
        &group.signed,
        &group.digest,
        &trusted,
        opts(&auditor, &[]),
    )
    .await
    .unwrap();
    assert!(o.status.is_complete());
    let (ta, tb) = (rec.transcript(&url_a), rec.transcript(&url_b));
    let tampered = |edit: &dyn Fn(&mut Transcript, &mut Transcript)| {
        let (mut x, mut y) = (ta.clone(), tb.clone());
        edit(&mut x, &mut y);
        // Shard 0's dead mirror answers as its hub does, so its first URL is the tampered one.
        Dir {
            replay: [
                (url_a.clone(), x.clone()),
                (DEAD.to_string(), x),
                (url_b.clone(), y),
            ]
            .into(),
            ..Dir::default()
        }
    };
    let path = |id: &ElectionId, tail: &str| format!("/v1/elections/{}{tail}", hex::encode(id));
    let cases: Vec<(u16, Dir)> = vec![
        // Shard 0's hub serves no manifest.
        (
            0,
            tampered(&|x, _| {
                let empty = encode(&GroupObjectsResponse { objects: vec![] }).unwrap();
                x.responses
                    .insert(path(&shards[0].id, "/group"), (200, empty));
            }),
        ),
        // Shard 1's batch 0 has a flipped signature byte.
        (
            1,
            tampered(&|_, y| {
                let key = y
                    .responses
                    .keys()
                    .find(|k| k.starts_with(&path(&shards[1].id, "/batches/0")))
                    .cloned()
                    .unwrap();
                let body = &mut y.responses.get_mut(&key).unwrap().1;
                let at = body.len() - 100;
                body[at] ^= 1;
            }),
        ),
        // Shard 2's description is another group's.
        (
            2,
            tampered(&|x, _| {
                let doc = x.responses[&path(&shards[0].id, "/metadata")].clone();
                x.responses.insert(path(&shards[2].id, "/metadata"), doc);
            }),
        ),
    ];
    for (bad, dir) in cases {
        let o = verify_group(
            &dir,
            &group.signed,
            &group.digest,
            &trusted,
            opts(&auditor, &[]),
        )
        .await
        .unwrap();
        let gaps = not_covered(&o);
        assert_eq!(gaps.len(), 1, "shard {bad}: {gaps:?}");
        assert_eq!(gaps[0].0, bad);
        assert!(matches!(gaps[0].1, Gap::Invalid(_)), "{gaps:?}");
        let mut want = vec![0u128; usize::from(shards[0].params.num_fields)];
        for s in o.shards.iter().filter(|s| s.index != bad) {
            for (w, v) in want.iter_mut().zip(&s.tally) {
                *w += u128::from(*v);
            }
        }
        assert_eq!(o.totals, want, "the others summed");
        if bad == 0 {
            assert_eq!(gaps[0].1, Gap::Invalid(ShardFault::Manifest));
        }
    }

    // Ruling R17 (gate G1): a shard that finished with its manifest is never replaced. The
    // rerun's hub takes the amendment, the replaced hub refuses it, and the audit that finds it
    // says the shard is invalid, never the rerun's count.
    let s = now_s() + 5;
    let (_, late) = amend_shard(
        &org_a,
        None,
        &group.view(),
        0,
        (AmendCause::ClosedEarly, Some(ElectionState::Finished)),
        &spec,
        parts[0].clone(),
        (s, (s + 20).max(end)),
        vec![url_a.clone()],
        &trusted,
    )
    .await
    .expect("the rerun's hub checks the rerun, not the replaced shard");
    let refused = a
        .client()
        .post_group(
            &shards[0].id,
            &GroupPost::Amend {
                manifest: group.signed.clone(),
                amend: late,
            },
        )
        .await;
    assert!(
        matches!(&refused, Err(SdkError::Api(e)) if e.code == ErrorCode::InvalidState),
        "{refused:?}"
    );
    let o = verify_group(
        &hubs,
        &group.signed,
        &group.digest,
        &trusted,
        opts(&auditor, &[]),
    )
    .await
    .unwrap();
    let gaps = not_covered(&o);
    assert_eq!(gaps.len(), 1, "{gaps:?}");
    assert!(
        matches!(&gaps[0], (0, Gap::Invalid(ShardFault::Amendment(why))) if why.contains("never replaced")),
        "{gaps:?}"
    );
    assert!(
        o.warnings.contains(&GroupWarning::Amended(0)),
        "{:?}",
        o.warnings
    );
    a.shutdown().await;
    b.shutdown().await;
    c.shutdown().await;
}

/// S2 AC4 and AC6 under the district rule: shards 0 and 2 share one voter, so both are
/// `Invalid(Overlap)` and the group is `Incomplete`; shard 1 loses a warden after its freeze,
/// before its partial is sent, so it is covered from exactly θ partial sums and reported
/// `no_cross_check`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_district_group_with_an_overlap_and_a_theta_only_shard() {
    let cfg = || ClusterConfig {
        groups: true,
        ..ClusterConfig::new(3, timeouts())
    };
    // Hub B holds shard 1 alone; its warden 3 dies with its partial committed, unsent.
    let mut cfg_b = cfg();
    cfg_b.node_hooks = vec![NodeHooks::default(); 3];
    cfg_b.node_hooks[2].crash_at = Some(NodeCrashPoint::AfterOutputCommit);
    let (a, b) = (
        Cluster::start("s2-district-a", cfg()).await,
        Cluster::start("s2-district-b", cfg_b).await,
    );
    let (url_a, url_b) = (a.hub_url(), b.hub_url());
    let (org_a, org_b) = (a.organizer(), b.organizer());
    let trusted = a.trusted();
    let auditor = Auditor::of(&a);
    let entries = |r: std::ops::Range<u32>| -> Vec<CensusEntry> {
        r.map(|n| CensusEntry::unit(voter_vid(n))).collect()
    };
    let mut overlapping = entries(2_000..3_000);
    overlapping.push(CensusEntry::unit(voter_vid(0)));
    let plans = vec![
        ShardPlan {
            census: entries(0..1_000),
            urls: vec![url_a.clone()],
        },
        ShardPlan {
            census: entries(1_000..2_000),
            urls: vec![url_b.clone()],
        },
        ShardPlan {
            census: overlapping,
            urls: vec![url_a.clone()],
        },
    ];
    let start = now_s() + sc(Duration::from_secs(30)).as_secs();
    let end = start + sc(Duration::from_secs(20)).as_secs();
    let spec = GroupSpec {
        rule: wardens_protocol::group::RULE_DISTRICT,
        nonce: [0x5c; 32],
        election: election(start, end),
        draft: draft(),
    };
    let orgs: Vec<&Organizer> = vec![org_a.as_ref(), org_b.as_ref(), org_a.as_ref()];
    let group = create_group(&orgs, &spec, plans, &trusted)
        .await
        .expect("group");
    let mut shards = Vec::new();
    for (i, p) in group.elections.iter().enumerate() {
        shards.push(ready(orgs[i], if i == 1 { &b } else { &a }, &p.election_id).await);
    }
    until(start).await;
    for (i, first) in [(0usize, 0u32), (1, 1_000), (2, 2_000)] {
        let votes: Vec<Vote> = (first..first + 10).map(|n| (n, vec![1, 0])).collect();
        let e = &shards[i];
        let c = if i == 1 { &b } else { &a };
        c.submit(e, build_ballots(&e.keys, &packed(e, &votes)).await)
            .await;
    }
    until(end).await;
    for (i, e) in shards.iter().enumerate() {
        let c = if i == 1 { &b } else { &a };
        let r = c.wait_terminal(&e.id, Duration::from_secs(120)).await;
        assert_eq!(r.state, ElectionState::Finished, "shard {i}");
    }
    let hubs = Hubs::any(Duration::from_secs(120));
    let o = verify_group(
        &hubs,
        &group.signed,
        &group.digest,
        &trusted,
        opts(&auditor, &[]),
    )
    .await
    .unwrap();
    assert_eq!(
        not_covered(&o),
        [
            (0, Gap::Invalid(ShardFault::Overlap(2))),
            (2, Gap::Invalid(ShardFault::Overlap(0)))
        ]
    );
    assert_eq!(o.shards[1].code, ShardCode::Covered);
    assert_eq!(o.shards[1].consistency.as_deref(), Some("no_cross_check"));
    assert_eq!(per_option(&shards[1], &o.totals), [10, 0], "shard 1 alone");

    // Gate G2: hub A serves shard 2's true census to its verification and, read again, a census
    // without the shared voter. The second read does not match the shard's census root, so the
    // overlap stands.
    let path = wardens_protocol::wire::routes::census(&shards[2].id);
    let mut honest = entries(2_000..3_000);
    honest.sort_unstable();
    let lie = encode(&wardens_protocol::wire::CensusResponse { census: honest }).unwrap();
    let proxy = lying_proxy(url_a.clone(), path, lie).await;
    let dir = Dir {
        redirect: [(url_a.clone(), proxy)].into(),
        ..Dir::default()
    };
    let o = verify_group(
        &dir,
        &group.signed,
        &group.digest,
        &trusted,
        opts(&auditor, &[]),
    )
    .await
    .unwrap();
    assert_eq!(
        not_covered(&o),
        [
            (0, Gap::Invalid(ShardFault::Overlap(2))),
            (2, Gap::Invalid(ShardFault::Overlap(0)))
        ]
    );
    a.shutdown().await;
    b.shutdown().await;
}

/// A proxy to `target` that answers the second and later `GET census_path` with `lie`.
async fn lying_proxy(target: String, census_path: String, lie: Vec<u8>) -> String {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let hits = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let client = reqwest::Client::new();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let (target, census_path, lie) = (target.clone(), census_path.clone(), lie.clone());
            let (hits, client) = (hits.clone(), client.clone());
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    match sock.read(&mut tmp).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => buf.extend_from_slice(&tmp[..n]),
                    }
                }
                let head = String::from_utf8_lossy(&buf).to_string();
                let path = head.split_whitespace().nth(1).unwrap_or("/").to_string();
                let lying = path == census_path
                    && hits.fetch_add(1, std::sync::atomic::Ordering::SeqCst) >= 1;
                let (status, body) = if lying {
                    (200, lie)
                } else {
                    let r = client.get(format!("{target}{path}")).send().await.unwrap();
                    (r.status().as_u16(), r.bytes().await.unwrap().to_vec())
                };
                let resp = format!(
                    "HTTP/1.1 {status} X\r\ncontent-type: application/octet-stream\r\n\
                     content-length: {}\r\nconnection: close\r\n\r\n",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.write_all(&body).await;
                let _ = sock.shutdown().await;
            });
        }
    });
    format!("http://{addr}")
}

/// Gate G7: an election nobody voted in has an empty log; its transcript head is the checked
/// final manifest's, never the `log_head` the hub serves in the election info.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_empty_log_has_the_checked_head_not_the_served_one() {
    let c = Cluster::start("s2-empty-log", ClusterConfig::new(3, timeouts())).await;
    let e = c.create(c.spec(&[1, 2, 3], 2, 2, 1, 600), &[0, 1, 2]).await;
    c.close(&e).await;
    let r = c.wait_terminal(&e.id, Duration::from_secs(120)).await;
    assert_eq!(r.state, ElectionState::Finished);
    let trusted = c.trusted();
    let recording = HubClient::new(&c.hub_url(), Duration::from_secs(60))
        .unwrap()
        .recording();
    let cv = c.complaint_verifier();
    let honest = wardens_sdk::verify_election_with(
        &recording,
        &e.id,
        &trusted,
        CheckOptions::new(cv.as_ref()),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(honest.logged, 0);
    assert_eq!(
        honest.log_head, honest.manifest_head,
        "an empty log's head is its genesis"
    );
    // A hub that serves another head in the election info changes nothing.
    let mut t = recording.transcript().unwrap();
    let path = wardens_protocol::wire::routes::election(&e.id);
    let (status, body) = t.responses[&path].clone();
    let mut info: wardens_protocol::wire::ElectionInfo =
        wardens_protocol::wire::decode(&body).unwrap();
    info.log_head = Some([7; 32]);
    t.responses.insert(path, (status, encode(&info).unwrap()));
    let lied = wardens_sdk::verify_election_with(
        &HubClient::replay(t),
        &e.id,
        &trusted,
        CheckOptions::new(cv.as_ref()),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(lied.log_head, honest.log_head);
    c.shutdown().await;
}
