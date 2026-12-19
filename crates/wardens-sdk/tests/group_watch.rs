//! Gate G6 (S2): `watch group` reads the amendments again on every round and watches each
//! shard's current election, a rerun included, until that election's own `end − 60 s`.
mod common;

use std::collections::HashMap;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use common::{election, serve, static_routes};
use wardens_crypto::UserSigningKey;
use wardens_protocol::group::{
    AmendCause, GroupAmend, GroupCommon, GroupManifest, RULE_DISTRICT, ShardEntry, UrlPolicy,
    manifest_digest, sign_amend, sign_manifest, state_code,
};
use wardens_protocol::state::{ElectionState, FailReason};
use wardens_protocol::wire::{
    ElectionInfo, GroupKind, GroupObject, GroupObjectsResponse, encode, routes,
};
use wardens_sdk::group::{GroupView, Hubs, WatchOptions, watch_group};

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_watcher_follows_a_rerun_after_the_group_ended() {
    let sk = UserSigningKey::from_seed(&[5; 32]);
    let mut routes_map: HashMap<String, (u16, Vec<u8>)> = HashMap::new();
    // The server's URL goes into the manifest, so bind first with an empty route table.
    let table = std::sync::Arc::new(std::sync::Mutex::new(HashMap::new()));
    let t2 = table.clone();
    let url = serve(std::sync::Arc::new(move |m: &str, p: &str, _: &[u8]| {
        t2.lock()
            .unwrap()
            .get(&format!("{m} {p}"))
            .cloned()
            .unwrap_or((404, b"none".to_vec()))
    }))
    .await;
    let _ = static_routes(HashMap::new());
    let ended = now() - 1_000;
    let mut m = GroupManifest {
        group_id: [0; 32],
        group_nonce: [6; 32],
        organizer_pk: sk.public_key().as_bytes().to_vec(),
        start: ended - 100,
        end: ended,
        rule: RULE_DISTRICT,
        common: GroupCommon {
            nu: 3,
            theta: 2,
            quorum_q: 2,
            num_fields: 1,
            max_value: 1,
            flags: wardens_protocol::params::FLAG_VERIFIED,
            committee: vec![[1; 32], [2; 32], [3; 32]],
            policy: vec![1],
        },
        shards: vec![ShardEntry {
            census_root: [0; 32],
            size: 1_000,
            election_id: [0x10; 32],
            params_digest: [0; 32],
            urls: vec![url.clone()],
        }],
    };
    m.group_id = m.compute_group_id();
    let signed = sign_manifest(&m, &sk, &mut common::rng(7)).unwrap();
    let digest = manifest_digest(&signed.bytes);
    let a = GroupAmend {
        group_id: m.group_id,
        manifest_digest: digest,
        index: 0,
        attempt: 1,
        prev_election_id: [0x10; 32],
        prev_state: state_code(ElectionState::Failed(FailReason::TallyTimeout)),
        cause: AmendCause::Failed,
        election_id: [0x20; 32],
        params_digest: [0; 32],
        urls: vec![url.clone()],
    };
    let amend = sign_amend(&a, &sk, &mut common::rng(8)).unwrap();
    let objects = GroupObjectsResponse {
        objects: vec![
            GroupObject {
                kind: GroupKind::Manifest,
                object: signed.clone(),
            },
            GroupObject {
                kind: GroupKind::Amend,
                object: amend,
            },
        ],
    };
    // The rerun is closing long before its own end.
    let mut params = election().params.clone();
    params.election_id = [0x20; 32];
    params.end = now() + 3_600;
    let info = ElectionInfo {
        params,
        organizer_sig: Vec::new(),
        state: ElectionState::Closing,
        key_set: None,
        batch_count: 0,
        log_head: None,
        close_sig: None,
    };
    routes_map.insert(
        format!("GET {}", routes::groups(&m.group_id)),
        (200, encode(&objects).unwrap()),
    );
    routes_map.insert(
        format!("GET {}", routes::election(&[0x20; 32])),
        (200, encode(&info).unwrap()),
    );
    *table.lock().unwrap() = routes_map;
    // The view a voter or watcher starts from has no amendment yet.
    let view = GroupView {
        manifest: m.clone(),
        signed,
        digest,
        amendments: Vec::new(),
    };
    let opts = WatchOptions {
        interval: Duration::from_millis(100),
        urls: UrlPolicy {
            loopback_http: true,
        },
        rounds: Some(1),
    };
    let seen = watch_group(&Hubs::any(Duration::from_secs(10)), &view, opts, |_| {}).await;
    let what: Vec<(u16, [u8; 32], &str)> = seen
        .iter()
        .map(|o| (o.index, o.election_id, o.what.as_str()))
        .collect();
    assert!(
        what.contains(&(0, [0x20; 32], "amendment seen: attempt 1")),
        "{what:?}"
    );
    assert!(
        what.contains(&(0, [0x20; 32], "closing or later")),
        "{what:?}"
    );
}
