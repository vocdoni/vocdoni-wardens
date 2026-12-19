//! Gate G3 and G4 (S2): `verify_group` bounds the amendment reads and each shard by
//! `shard_deadline`, names every hub that did not answer, and counts a shard that ran out of
//! time, or whose hubs never answered, as not covered with its whole census.
mod common;

use std::sync::Arc;
use std::time::Duration;

use common::{Handler, serve};
use wardens_crypto::UserSigningKey;
use wardens_protocol::complaint_testing::{DecapsComplaintVerifier, lookup_in};
use wardens_protocol::group::{
    GroupCommon, GroupManifest, RULE_DISTRICT, ShardEntry, UrlPolicy, manifest_digest,
    sign_manifest,
};
use wardens_protocol::params::{FLAG_VERIFIED, TrustedWardens};
use wardens_protocol::wire::{GroupObjectsResponse, encode};
use wardens_sdk::group::{Gap, GroupCheckError, GroupOptions, GroupStatus, Hubs, verify_group};

const DEAD: &str = "http://127.0.0.1:9";

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_slow_or_silent_hub_leaves_its_shard_uncovered_with_its_census() {
    // Answers the group read at once and every other read after the deadline.
    let handler: Handler = Arc::new(|_, path: &str, _| {
        if path.starts_with("/v1/groups/") {
            return (
                200,
                encode(&GroupObjectsResponse { objects: vec![] }).unwrap(),
            );
        }
        std::thread::sleep(Duration::from_secs(4));
        (404, b"late".to_vec())
    });
    let slow = serve(handler).await;
    let sk = UserSigningKey::from_seed(&[5; 32]);
    let mut m = GroupManifest {
        group_id: [0; 32],
        group_nonce: [6; 32],
        organizer_pk: sk.public_key().as_bytes().to_vec(),
        start: 1,
        end: 2,
        rule: RULE_DISTRICT,
        common: GroupCommon {
            nu: 3,
            theta: 2,
            quorum_q: 2,
            num_fields: 1,
            max_value: 1,
            flags: FLAG_VERIFIED,
            committee: vec![[1; 32], [2; 32], [3; 32]],
            policy: vec![1],
        },
        shards: [(slow.clone(), 1_000u32), (DEAD.to_string(), 1_200)]
            .into_iter()
            .enumerate()
            .map(|(i, (url, size))| ShardEntry {
                census_root: [i as u8; 32],
                size,
                election_id: [0x10 + i as u8; 32],
                params_digest: [0; 32],
                urls: vec![url],
            })
            .collect(),
    };
    m.group_id = m.compute_group_id();
    let signed = sign_manifest(&m, &sk, &mut common::rng(7)).unwrap();
    let digest = manifest_digest(&signed.bytes);
    let complaints = DecapsComplaintVerifier::new(lookup_in(Vec::new()));
    let mut opts = GroupOptions {
        shard_deadline: Duration::from_secs(1),
        urls: UrlPolicy {
            loopback_http: true,
        },
        ..GroupOptions::default()
    };
    let hubs = Hubs::any(Duration::from_secs(30));
    // A shard is never checked without its complaints.
    assert!(matches!(
        verify_group(&hubs, &signed, &digest, &TrustedWardens::default(), opts).await,
        Err(GroupCheckError::NoComplaintVerifier)
    ));
    opts.complaints = Some(&complaints);
    let o = verify_group(&hubs, &signed, &digest, &TrustedWardens::default(), opts)
        .await
        .unwrap();
    let GroupStatus::Incomplete {
        not_covered,
        voters_not_covered,
        ..
    } = &o.status
    else {
        panic!("{:?}", o.status)
    };
    assert_eq!(*voters_not_covered, 2_200, "both censuses");
    assert_eq!(
        not_covered
            .iter()
            .map(|n| (n.index, n.voters, n.reason.clone()))
            .collect::<Vec<_>>(),
        [(0, 1_000, Gap::Unavailable), (1, 1_200, Gap::Unavailable)]
    );
    assert_eq!(o.unasked, [DEAD.to_string()]);
}
