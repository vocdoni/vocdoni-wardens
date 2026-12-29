//! D8 secret destruction: AC-E9 (after Finished), AC-E15 (ceremony timeout), AC-E16 (tally
//! timeout). A terminal state destroys a seed after a close the warden accepted, or past
//! `end + MAX_TALLY_DEADLINE`.
use std::time::Duration;

use wardens_crypto::lattice::expand_r;
use wardens_crypto::{KemDecapsKey, KemSeed, ballot_ctx, lattice_seed};
use wardens_hub::HubTimeouts;
use wardens_node::hooks::NodeHooks;
use wardens_protocol::ElectionId;
use wardens_protocol::package::parse_full_package;
use wardens_protocol::params::CensusEntry;
use wardens_protocol::state::{ElectionState, FailReason};
use wardens_sdk::ElectionSpec;

use crate::harness::*;

/// Waits until warden `i`'s seed file for `eid` is gone and its election row is marked destroyed,
/// then checks that the captured `ρ_i` appears in no file (DB,
/// `-wal`, `-shm`, `secrets/`, identity).
async fn assert_destroyed(c: &Cluster, i: usize, eid: &ElectionId, rho: &[u8; 64]) {
    let seed = c.seed_path(i, eid);
    // The node unlinks the seed, then marks the row: wait for both.
    wait_until(
        "seed destroyed and recorded",
        Duration::from_secs(60),
        || {
            // No row yet while the ceremony handler is still signing.
            let destroyed: Option<i64> = c
                .warden_db(i)
                .query_row(
                    "SELECT secrets_destroyed FROM elections WHERE election_id = ?1",
                    [eid.as_slice()],
                    |r| r.get(0),
                )
                .ok();
            let done = !seed.exists() && destroyed == Some(1);
            async move { done.then_some(()) }
        },
    )
    .await;
    let dir = c.warden_data_dir(i);
    let files = list_files(&dir);
    for name in ["warden.db", "warden.db-wal", "warden.db-shm"] {
        assert!(
            files
                .iter()
                .any(|f| f.file_name().is_some_and(|n| n == name)),
            "warden {i}: no {name} to search in {files:?}"
        );
    }
    let hits = files_containing(&dir, rho);
    assert!(hits.is_empty(), "warden {i}: rho_i found in {hits:?}");
    let seeds: Vec<_> = std::fs::read_dir(dir.join("secrets"))
        .unwrap()
        .flatten()
        .collect();
    assert!(
        seeds.is_empty(),
        "warden {i}: secrets/ not empty: {seeds:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ac_e09_secrets_destroyed_after_finished() {
    let c = Cluster::start(
        "e09",
        ClusterConfig::new(
            3,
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
            },
        ),
    )
    .await;
    let voters: Vec<u32> = (0..20).collect();
    let e = c.create(c.spec(&[1, 2, 3], 2, 2, 1, 600), &voters).await;
    let rhos: Vec<[u8; 64]> = (1..=3)
        .map(|i| c.captured_seed(i, &e.id).expect("seed captured"))
        .collect();
    // Positive control: before the end the search finds ρ_i, in the seed file only.
    for (k, rho) in rhos.iter().enumerate() {
        let hits = files_containing(&c.warden_data_dir(k + 1), rho);
        assert_eq!(hits, vec![c.seed_path(k + 1, &e.id)], "warden {}", k + 1);
    }
    let votes: Vec<Vote> = voters
        .iter()
        .map(|n| (*n, vec![u64::from(n % 3 == 1)]))
        .collect();
    let ballots = build_ballots(&e.keys, &votes).await;
    c.submit(&e, ballots[..10].to_vec()).await;
    c.submit(&e, ballots[10..].to_vec()).await;
    c.close(&e).await;
    let r = c.wait_terminal(&e.id, Duration::from_secs(60)).await;
    assert_eq!(r.state, ElectionState::Finished);
    assert_eq!(r.result.unwrap().tally, expected_tally(1, &votes, &[]));
    for (k, rho) in rhos.iter().enumerate() {
        assert_destroyed(&c, k + 1, &e.id, rho).await;
    }
    c.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ac_e15_ceremony_timeout_destroys_seeds_after_the_retention() {
    let mut hooks = vec![
        NodeHooks::default(),
        NodeHooks::default(),
        NodeHooks::default(),
    ];
    hooks[2].ignore_ceremony = true;
    let c = Cluster::start(
        "e15",
        ClusterConfig {
            node_hooks: hooks,
            ..ClusterConfig::new(
                3,
                HubTimeouts {
                    ack_timeout: Duration::from_secs(20),
                    ceremony_timeout: Duration::from_secs(2),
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
                },
            )
        },
    )
    .await;
    let spec: ElectionSpec = c.spec(&[1, 2, 3], 2, 2, 1, 600);
    let census = [CensusEntry::unit(voter_vid(0))];
    let params = c
        .organizer()
        .create_election(spec, census.to_vec(), &c.trusted())
        .await
        .unwrap()
        .wardens;
    let eid = params.election_id;
    let s = c
        .wait_state(&eid, |s| s.is_terminal(), Duration::from_secs(60))
        .await;
    assert_eq!(s, ElectionState::Failed(FailReason::CeremonyTimeout));
    assert!(c.client().election(&eid).await.unwrap().key_set.is_none());
    assert!(
        c.captured_seed(3, &eid).is_none(),
        "warden 3 ignored the ceremony"
    );
    assert!(!c.seed_path(3, &eid).exists());
    // The hub's word alone does not erase a seed before end + MAX_TALLY_DEADLINE.
    tokio::time::sleep(Duration::from_secs(3)).await;
    for i in [1, 2] {
        assert!(c.seed_path(i, &eid).exists(), "warden {i} keeps its seed");
        c.past_retention(i, &eid);
    }
    for i in [1, 2] {
        let rho = c
            .captured_seed(i, &eid)
            .expect("online wardens wrote a seed");
        assert_destroyed(&c, i, &eid, &rho).await;
    }
    c.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ac_e16_tally_timeout_destroys_secrets() {
    let mut c = Cluster::start(
        "e16",
        ClusterConfig::new(
            3,
            HubTimeouts {
                ack_timeout: Duration::from_secs(20),
                ceremony_timeout: Duration::from_secs(30),
                report_timeout: Duration::from_secs(1),
                tally_deadline: Duration::from_secs(5),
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
            },
        ),
    )
    .await;
    let voters: Vec<u32> = (0..10).collect();
    let e = c.create(c.spec(&[1, 2, 3], 2, 2, 1, 600), &voters).await;
    let rhos: Vec<[u8; 64]> = (1..=3)
        .map(|i| c.captured_seed(i, &e.id).unwrap())
        .collect();
    let votes: Vec<Vote> = voters.iter().map(|n| (*n, vec![1])).collect();
    c.submit(&e, build_ballots(&e.keys, &votes).await).await;

    // theta = 2 but only warden 1 is online at close.
    c.kill_warden(2).await;
    c.kill_warden(3).await;
    c.close(&e).await;
    let r = c.wait_terminal(&e.id, Duration::from_secs(60)).await;
    assert_eq!(r.state, ElectionState::Failed(FailReason::TallyTimeout));
    assert!(r.result.is_none() && r.partials.is_empty());
    assert!(c.client().exclusions(&e.id).await.unwrap().set.is_none());
    // Warden 1 accepted the close, so the ElectionFailed push destroys its seed. Wardens 2 and
    // 3 missed it: after their restart they poll the failure with the organizer's close
    // signature, which proves the close.
    assert_destroyed(&c, 1, &e.id, &rhos[0]).await;
    for i in [2, 3] {
        assert!(c.seed_path(i, &e.id).exists(), "warden {i} was offline");
        c.restart_warden(i).await;
    }
    for i in [2, 3] {
        assert_destroyed(&c, i, &e.id, &rhos[i - 1]).await;
    }
    c.shutdown().await;
}

fn no_share_timeouts() -> HubTimeouts {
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

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_share_opens_after_seed_destruction() {
    // Warden 1's per-package secrets (K_1, seed_1 and the start of r_1) are rebuilt from the
    // captured rho_1 and each logged package. They are stored nowhere, so once rho_1 is
    // destroyed no share of a logged package can be opened.
    let c = Cluster::start("no-share", ClusterConfig::new(3, no_share_timeouts())).await;
    let voters: Vec<u32> = (0..6).collect();
    let e = c.create(c.spec(&[1, 2, 3], 2, 2, 1, 600), &voters).await;
    let rho = c.captured_seed(1, &e.id).expect("seed captured");
    let votes: Vec<Vote> = voters.iter().map(|n| (*n, vec![1])).collect();
    let ballots = build_ballots(&e.keys, &votes).await;
    c.submit(&e, ballots.clone()).await;
    let dk = KemDecapsKey::from_seed(&KemSeed::from_bytes(&rho));
    let mut secrets: Vec<Vec<u8>> = Vec::new();
    for b in &ballots {
        let pkg = parse_full_package(&e.params, &b.package).unwrap();
        let key = dk.decaps(&pkg.cts[0]);
        let ctx = ballot_ctx(&pkg.election_id, &pkg.voter_id, &pkg.nonce);
        let seed = lattice_seed(&key, &ctx, 1);
        let r: Vec<u8> = expand_r(&seed).iter().take(32).map(|x| *x as u8).collect();
        secrets.extend([key.as_bytes().to_vec(), seed.to_vec(), r]);
    }
    let dir = c.warden_data_dir(1);
    let absent = |when: &str| {
        for (k, secret) in secrets.iter().enumerate() {
            let hits = files_containing(&dir, secret);
            assert!(hits.is_empty(), "{when}: secret {k} found in {hits:?}");
        }
    };
    absent("after custody");
    c.close(&e).await;
    let r = c.wait_terminal(&e.id, Duration::from_secs(60)).await;
    assert_eq!(r.state, ElectionState::Finished, "{r:?}");
    assert_destroyed(&c, 1, &e.id, &rho).await;
    absent("after destruction");
    c.shutdown().await;
}
