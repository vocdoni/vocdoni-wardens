//! Private ciphertexts (SPEC.md "Custody"): no public route carries a `ct_i`, a warden holds
//! only its own, a hub's altered or withheld ciphertext blames no voter, and every private
//! ciphertext is deleted with the terminal state.
use std::time::Duration;

use wardens_crypto::os_rng;
use wardens_hub::HubTimeouts;
use wardens_hub::hooks::CatchUpTamper;
use wardens_node::hooks::NodeHooks;
use wardens_protocol::complaint::decode_complaint;
use wardens_protocol::package::{BallotEnvelope, parse_full_package, parse_package};
use wardens_protocol::state::ElectionState;
use wardens_protocol::wire::{PackageStatus, routes};

use crate::harness::*;
use crate::verified::{stored_packages, verified_cluster, verified_election};

const VOTER_ID_AT: usize = 1 + 32;

fn timeouts() -> HubTimeouts {
    HubTimeouts {
        ack_timeout: Duration::from_secs(20),
        ceremony_timeout: Duration::from_secs(30),
        report_timeout: Duration::from_secs(10),
        tally_deadline: Duration::from_secs(120),
        partial_grace: Duration::from_millis(300),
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

/// `cts[i - 1]`: committee index `i`'s ciphertext of each envelope, in order.
fn cts_of(e: &Election, ballots: &[BallotEnvelope]) -> Vec<Vec<Vec<u8>>> {
    (1..=e.params.nu)
        .map(|i| {
            (ballots.iter())
                .map(|b| {
                    let full = parse_full_package(&e.params, &b.package).expect("full form");
                    full.ct(i).expect("slot").as_bytes().to_vec()
                })
                .collect()
        })
        .collect()
}

/// Every public `GET` route of the election, with its body (error bodies included).
/// Keep in step with `wardens_hub::api::router`.
async fn public_bodies(c: &Cluster, e: &Election, digests: &[[u8; 32]]) -> Vec<(String, Vec<u8>)> {
    let id = &e.id;
    let batches = c.client().log(id).await.expect("log").entries.len();
    let mut paths = vec![
        routes::election(id),
        routes::census(id),
        routes::log(id),
        routes::manifest(id),
        routes::exclusions(id),
        routes::result(id),
        routes::freeze(id),
        routes::sums(id),
        routes::WARDENS.to_string(),
        routes::HEALTH.to_string(),
    ];
    for n in 0..u32::try_from(batches).unwrap() {
        paths.push(routes::batch(id, n));
        paths.push(routes::batch_packages(id, n));
    }
    for i in 1..=e.params.nu {
        paths.push(routes::ready(id, i));
        paths.push(routes::ready_status(id, i));
        paths.extend(digests.iter().map(|d| routes::complaint(id, i, d)));
    }
    for d in digests {
        paths.push(routes::package(id, d));
        paths.push(routes::counted(id, d));
    }
    let http = reqwest::Client::new();
    let mut out = Vec::new();
    for p in paths {
        let r = http.get(format!("{}{p}", c.hub_url())).send().await;
        let body = r.expect("get").bytes().await.expect("body").to_vec();
        out.push((p, body));
    }
    out
}

/// Fails on a ciphertext in a public body anywhere but at the `ct` offset of a complaint blob
/// that ends the body (complaint and rejected-package responses, SPEC.md §10.1); returns how
/// many such complaint windows were seen.
fn assert_no_public_ct(bodies: &[(String, Vec<u8>)], cts: &[Vec<Vec<u8>>]) -> usize {
    let mut in_complaints = 0;
    for (path, body) in bodies {
        for ct in cts.iter().flatten() {
            for (at, _) in (body.windows(ct.len()).enumerate()).filter(|(_, w)| w == ct) {
                let blob = at.checked_sub(1).map(|b| decode_complaint(&body[b..]));
                assert!(
                    matches!(blob, Some(Ok((_, c, _))) if c.as_bytes()[..] == ct[..]),
                    "{path} carries a ciphertext at {at}"
                );
                in_complaints += 1;
            }
        }
    }
    in_complaints
}

/// The served packages of every logged batch have the public form, never the full one.
async fn assert_public_form(c: &Cluster, e: &Election) {
    let batches = c.client().log(&e.id).await.expect("log").entries.len();
    for n in 0..u32::try_from(batches).unwrap() {
        let r = c.client().batch_packages(&e.id, n).await.expect("packages");
        for env in &r.envelopes {
            parse_package(&e.params, &env.package).expect("public form");
            assert!(parse_full_package(&e.params, &env.package).is_err());
        }
    }
}

fn count(c: &Cluster, i: usize, table: &str) -> i64 {
    let sql = format!("SELECT COUNT(*) FROM {table}");
    c.warden_db(i).query_row(&sql, [], |r| r.get(0)).unwrap()
}

/// After the terminal state: no ciphertext key at the hub, whose purge (unless `held` back) then
/// deletes the rows, and no private ciphertext row at any warden, whose seed is destroyed. Erasure
/// is logical (SPEC.md §15.4): stale page bytes are not checked.
async fn assert_deleted(c: &Cluster, e: &Election, held: bool) {
    let count_of = |t: &str| hub_count(&c.hub_db_path(), &format!("SELECT COUNT(*) FROM {t}"));
    assert_eq!(count_of("cts_keys"), 0);
    if !held {
        wait_until("rows purged", sc(Duration::from_secs(30)), || {
            let gone = count_of("cts") == 0;
            async move { gone.then_some(()) }
        })
        .await;
    }
    for i in 1..=usize::from(e.params.nu) {
        wait_until("seed destroyed", sc(Duration::from_secs(30)), || {
            let gone = !c.seed_path(i, &e.id).exists();
            async move { gone.then_some(()) }
        })
        .await;
        assert_eq!(count(c, i, "own_cts"), 0, "warden {i}");
    }
}

/// AC1, AC2 and AC8 on an honest election: public routes carry no ciphertext in any state, a
/// warden holds only its own, and none is left after the terminal state, which stays auditable.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn private_ciphertexts_stay_off_public_routes_and_foreign_wardens() {
    let c = Cluster::start("pc-public", ClusterConfig::new(3, timeouts())).await;
    let voters: Vec<u32> = (0..6).collect();
    let e = c.create(c.spec(&[1, 2, 3], 2, 2, 1, 600), &voters).await;
    let votes: Vec<Vote> = voters
        .iter()
        .map(|n| (*n, vec![u64::from(n % 2)]))
        .collect();
    let ballots = build_ballots(&e.keys, &votes).await;
    let cts = cts_of(&e, &ballots);
    let digests: Vec<[u8; 32]> = ballots.iter().map(|b| digest_of(&b.package)).collect();
    c.submit(&e, ballots[..3].to_vec()).await;
    c.submit(&e, ballots[3..].to_vec()).await;

    assert_public_form(&c, &e).await;
    assert_eq!(
        assert_no_public_ct(&public_bodies(&c, &e, &digests).await, &cts),
        0
    );
    for i in 1..=3 {
        assert_eq!(count(&c, i, "own_cts"), 6, "warden {i}");
        for (j, theirs) in cts.iter().enumerate().filter(|(j, _)| j + 1 != i) {
            for ct in theirs {
                let hits = files_containing(&c.warden_data_dir(i), ct);
                assert!(hits.is_empty(), "warden {i} holds a ct_{}: {hits:?}", j + 1);
            }
        }
    }

    c.close(&e).await;
    assert_eq!(
        assert_no_public_ct(&public_bodies(&c, &e, &digests).await, &cts),
        0
    );
    let r = c.wait_terminal(&e.id, sc(Duration::from_secs(60))).await;
    assert_eq!(r.state, ElectionState::Finished, "{r:?}");
    assert_eq!(
        assert_no_public_ct(&public_bodies(&c, &e, &digests).await, &cts),
        0
    );
    assert_deleted(&c, &e, false).await;
    let expected = expected_tally(1, &votes, &[]);
    c.assert_verified(&e, &expected).await;
    c.shutdown().await;
}

/// An election that ends with many ciphertext rows does not stop another: its terminal
/// transaction deletes a key, and the other's ballots are logged while the rows are purged.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn custody_goes_on_while_a_large_election_ends() {
    let c = Cluster::start("pc-large", ClusterConfig::new(3, timeouts())).await;
    let voters: Vec<u32> = (0..6).collect();
    let large = c.create(c.spec(&[1, 2, 3], 2, 2, 1, 600), &voters).await;
    let other = c.create(c.spec(&[1, 2, 3], 2, 2, 1, 600), &voters).await;
    let votes: Vec<Vote> = voters.iter().map(|n| (*n, vec![1])).collect();
    c.submit(&large, build_ballots(&large.keys, &votes[..1]).await)
        .await;
    // Rows of 40,000 more ballots, which no package references.
    let db = rusqlite::Connection::open(c.hub_db_path()).unwrap();
    db.busy_timeout(Duration::from_secs(30)).unwrap();
    db.execute(
        "WITH RECURSIVE p(k) AS (SELECT 0 UNION ALL SELECT k + 1 FROM p WHERE k < 39999)
         INSERT INTO cts (election_id, pkg_digest, idx, ct)
         SELECT ?1, CAST(printf('%032d', p.k) AS BLOB), i.idx, randomblob(1088)
         FROM p, (SELECT 1 AS idx UNION ALL SELECT 2 UNION ALL SELECT 3) i",
        [large.id.as_slice()],
    )
    .unwrap();
    let left = || -> i64 {
        db.query_row(
            "SELECT count(*) FROM cts WHERE election_id = ?1",
            [large.id.as_slice()],
            |r| r.get(0),
        )
        .unwrap()
    };
    let ballots = build_ballots(&other.keys, &votes).await;
    c.close(&large).await;
    let r = c
        .wait_terminal(&large.id, sc(Duration::from_secs(60)))
        .await;
    assert_eq!(r.state, ElectionState::Finished, "{r:?}");
    let keys = "SELECT count(*) FROM cts_keys";
    assert_eq!(hub_count(&c.hub_db_path(), keys), 1, "the other's key only");
    assert!(left() > 0, "the rows outlive the terminal transaction");
    c.submit(&other, ballots[..3].to_vec()).await;
    assert!(left() > 0, "logged while the rows are purged");
    wait_until("rows purged", sc(Duration::from_secs(120)), || {
        let gone = left() == 0;
        async move { gone.then_some(()) }
    })
    .await;
    // The other's rows still open at its wardens' catch-up and tally.
    c.submit(&other, ballots[3..].to_vec()).await;
    c.close(&other).await;
    let r = c
        .wait_terminal(&other.id, sc(Duration::from_secs(60)))
        .await;
    assert_eq!(r.state, ElectionState::Finished, "{r:?}");
    c.assert_verified(&other, &expected_tally(1, &votes, &[]))
        .await;
    c.shutdown().await;
}

/// AC1 with complaints: a copied `ct_i` is published inside the complaint blobs that reject the
/// copy, and nowhere else; the election stays auditable after the hub deletes its ciphertexts.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn complaint_blobs_are_the_only_public_ciphertexts() {
    // The complaint blobs are read again after Finished (SPEC.md "Retention").
    let cfg = ClusterConfig {
        hold_purge: true,
        ..verified_cluster(3, Duration::from_secs(20))
    };
    let c = Cluster::start("pc-complaint", cfg).await;
    let e = verified_election(&c, &[1, 2, 3], 2, 3).await;
    let honest: Vec<Vote> = (0..4).map(|n| (n, vec![1])).collect();
    let mut ballots = build_ballots(&e.keys, &honest).await;
    let mut pkg = ballots[0].package.clone();
    pkg[VOTER_ID_AT..VOTER_ID_AT + 32].copy_from_slice(&voter_vid(9));
    let mut copy = BallotEnvelope::sign(&e.params, pkg, &voter_sk(9), &mut os_rng()).unwrap();
    copy.validity_proof = Some(proof_for(&e.params, &copy.package, 1));
    let copy_digest = digest_of(&copy.package);
    ballots.push(copy);
    let cts = cts_of(&e, &ballots);
    let digests: Vec<[u8; 32]> = ballots.iter().map(|b| digest_of(&b.package)).collect();
    let r = c.submit(&e, ballots.clone()).await;
    assert_eq!(r.quarantined, vec![copy_digest]);
    wait_until("the copy rejected", sc(Duration::from_secs(60)), || async {
        match c.client().package_status(&e.id, &copy_digest).await.ok()? {
            PackageStatus::Rejected { .. } => Some(()),
            _ => None,
        }
    })
    .await;

    assert_public_form(&c, &e).await;
    let during = assert_no_public_ct(&public_bodies(&c, &e, &digests).await, &cts);
    assert!(
        during > 0,
        "the rejecting complaints publish the copied ct_i"
    );
    c.close(&e).await;
    let r = c.wait_terminal(&e.id, sc(Duration::from_secs(60))).await;
    assert_eq!(r.state, ElectionState::Finished, "{r:?}");
    let after = assert_no_public_ct(&public_bodies(&c, &e, &digests).await, &cts);
    assert_eq!(after, during);
    assert_deleted(&c, &e, true).await;
    c.assert_verified(&e, &expected_tally(1, &honest, &[]))
        .await;
    c.shutdown().await;
}

/// AC3: a hub that alters warden `i`'s own ciphertext (the public form untouched) gets no ack,
/// and no warden opens, stores, NACKs or complains about the package.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_altered_offered_ciphertext_is_refused_before_opening() {
    let hub = HubTimeouts {
        ack_timeout: Duration::from_secs(5),
        ..timeouts()
    };
    let c = Cluster::start(
        "pc-alter-ct",
        ClusterConfig {
            alter_offered_ct: true,
            ..ClusterConfig::new(3, hub)
        },
    )
    .await;
    let e = c.create(c.spec(&[1, 2, 3], 2, 2, 1, 600), &[0, 1]).await;
    let ballots = build_ballots(&e.keys, &[(0, vec![1]), (1, vec![0])]).await;
    c.refused_by_custody(&e, ballots).await;
    for i in 1..=3 {
        assert_eq!(c.warden_metrics(i).packages_opened, 0, "warden {i}");
        assert_eq!(stored_packages(&c, i), 0, "warden {i}");
        for table in ["own_cts", "quarantine", "complaints"] {
            assert_eq!(count(&c, i, table), 0, "warden {i}: {table}");
        }
    }
    assert!(c.client().log(&e.id).await.unwrap().entries.is_empty());
    c.shutdown().await;
}

/// Kill test of the one above: with the binding check off, the wardens open the altered
/// ciphertext and blame its voter (a NACK and a complaint), as if the voter had sent it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn without_the_check_an_altered_offered_ciphertext_is_opened() {
    let skip = NodeHooks {
        skip_ct_check: true,
        ..Default::default()
    };
    let c = Cluster::start(
        "pc-alter-ct-kill",
        ClusterConfig {
            alter_offered_ct: true,
            node_hooks: vec![skip.clone(), skip.clone(), skip],
            ..ClusterConfig::new(3, timeouts())
        },
    )
    .await;
    let e = c.create(c.spec(&[1, 2, 3], 2, 2, 1, 600), &[0, 1]).await;
    let ballots = build_ballots(&e.keys, &[(0, vec![1]), (1, vec![0])]).await;
    let altered = digest_of(&ballots[0].package);
    let r = c.submit(&e, ballots).await;
    assert_eq!(r.quarantined, vec![altered]);
    wait_until(
        "every warden blames the voter",
        sc(Duration::from_secs(30)),
        || async {
            (1..=3)
                .all(|i| count(&c, i, "complaints") > 0)
                .then_some(())
        },
    )
    .await;
    c.shutdown().await;
}

/// AC6, AC7: the hub tampers with the catch-up ciphertexts of the last of `n` wardens (θ = q =
/// `theta`; the others freeze without it), which stores nothing of that batch and blames no
/// voter. Returns its statuses before the close, the excluded digests and its complaints.
async fn tampered_catch_up(
    name: &str,
    tamper: CatchUpTamper,
    (n, theta): (usize, u8),
    victim_hooks: NodeHooks,
) -> (Vec<String>, Vec<[u8; 32]>, i64) {
    // The victim sends no Ready without the batch: a short Ready deadline goes on without it.
    let hub = HubTimeouts {
        ready_deadline: sc(Duration::from_secs(10)),
        ..crate::verified::timeouts(Duration::from_secs(20))
    };
    let base = ClusterConfig {
        hub,
        ..verified_cluster(n, Duration::from_secs(20))
    };
    let mut node_hooks = vec![NodeHooks::default(); n - 1];
    node_hooks.push(victim_hooks);
    let mut c = Cluster::start(
        name,
        ClusterConfig {
            tamper_catch_up_cts: Some(tamper),
            node_hooks,
            ..base
        },
    )
    .await;
    let committee: Vec<usize> = (1..=n).collect();
    let e = verified_election(&c, &committee, theta, theta).await;
    let votes: Vec<Vote> = (0..4).map(|n| (n, vec![1])).collect();
    let ballots = build_ballots(&e.keys, &votes).await;
    c.kill_warden(n).await;
    c.wait_until_disconnected(&[n]).await;
    c.submit(&e, ballots).await;
    c.restart_warden(n).await;
    c.wait_connected(&[n], CONNECT_TIMEOUT).await;
    // The reconciliation poll fetches the tampered answer; then the victim refuses (or stores) it.
    wait_until(
        "a tampered catch-up answer served",
        sc(Duration::from_secs(30)),
        || async { (c.tampered_served() > 0).then_some(()) },
    )
    .await;
    tokio::time::sleep(sc(Duration::from_secs(2))).await;
    let before_close: Vec<String> = {
        let db = c.warden_db(n);
        let mut q = db.prepare("SELECT status FROM packages").unwrap();
        let rows = q.query_map([], |r| r.get::<_, Option<String>>(0)).unwrap();
        rows.map(|s| s.unwrap().unwrap_or_default()).collect()
    };
    c.close(&e).await;
    let r = c.wait_terminal(&e.id, sc(Duration::from_secs(180))).await;
    assert_eq!(r.state, ElectionState::Finished, "{r:?}");
    let ex = c.client().exclusions(&e.id).await.unwrap();
    let excluded = ex.set.map(|s| s.excluded).unwrap_or_default();
    if excluded.is_empty() {
        let victim = u8::try_from(n).unwrap();
        assert!(
            r.partials.iter().all(|p| p.index != victim),
            "a partial over a subset"
        );
        assert_eq!(
            r.result.expect("result").tally,
            expected_tally(1, &votes, &[])
        );
    }
    let complaints = count(&c, n, "complaints");
    c.shutdown().await;
    (before_close, excluded, complaints)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_flipped_catch_up_ciphertext_excludes_nothing() {
    let (stored, excluded, complaints) = tampered_catch_up(
        "pc-catchup-flip",
        CatchUpTamper::Flip,
        (4, 2),
        NodeHooks::default(),
    )
    .await;
    assert!(stored.is_empty(), "the victim stored {stored:?}");
    assert!(excluded.is_empty());
    assert_eq!(complaints, 0, "the victim blamed a voter");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_withheld_catch_up_ciphertext_excludes_nothing() {
    let (stored, excluded, complaints) = tampered_catch_up(
        "pc-catchup-drop-v",
        CatchUpTamper::Drop,
        (5, 3),
        NodeHooks::default(),
    )
    .await;
    assert!(stored.is_empty(), "the victim stored {stored:?}");
    assert!(excluded.is_empty());
    assert_eq!(complaints, 0, "the victim blamed a voter");
}

/// Kill test of the two above: with the count and hash checks off, the victim stores the
/// flipped ciphertext, cannot open it and blames the voter with a complaint. That complaint is
/// over a ciphertext the package does not bind, so it proves nothing and excludes nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn without_the_checks_a_flipped_catch_up_ciphertext_excludes_its_package() {
    // The complaint rows are counted after the terminal state, and the purge that follows the
    // victim's seed destruction deletes them: held back so the count reads what was filed.
    let skip = NodeHooks {
        skip_ct_check: true,
        hold_purge: true,
        ..Default::default()
    };
    let (stored, excluded, complaints) =
        tampered_catch_up("pc-catchup-kill", CatchUpTamper::Flip, (4, 2), skip).await;
    assert!(stored.contains(&"bad_transport".to_string()), "{stored:?}");
    assert!(complaints > 0, "the victim blamed no voter");
    assert!(excluded.is_empty());
}
