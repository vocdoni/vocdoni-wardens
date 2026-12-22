//! Records the verified-election transcript that `wardens-sdk-wasm`'s fixture tests replay
//! (`crates/wardens-sdk-wasm/tests/fixtures/verified.*`; `legacy-p16x4.*`, `legacy-b6c5.*`,
//! `legacy-b6c6.*` and `legacy-b7c7.*` are the protocol 12, 13 and 14 recordings of earlier suites,
//! kept for the legacy path). Run by hand after a format change:
//! `cargo test --release -p wardens-e2e-verified --test record_fixture -- --ignored`.

#[allow(dead_code)]
mod common;

use std::time::Duration;

use common::{Cluster, Setup, build_ballots, expected_tally, receipt};
use rand::SeedableRng;
use rand::rngs::StdRng;
use wardens_ballot::mode::BallotMode;
use wardens_complaint::wardens::WardensComplaintVerifier;
use wardens_protocol::state::ElectionState;
use wardens_protocol::wire::routes;
use wardens_sdk::{verify_ballot_counted_light, verify_verified_election};

/// ν = 3, θ = 2, three voters of weight 1, two fields of 0..=1: batch 0 holds every first
/// ballot, batch 1 voter 0's revote.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "writes crates/wardens-sdk-wasm/tests/fixtures; run by hand"]
async fn record_verified_fixture() {
    let c = Cluster::start_with("record-fixture", 3, Setup::default()).await;
    let mut rng = StdRng::seed_from_u64(0xF1C5);
    let mode = BallotMode {
        num_fields: 2,
        min_value: 0,
        max_value: 1,
        unique_values: false,
        cost_exponent: 1,
        max_value_sum: 2,
        min_value_sum: 0,
        cost_from_weight: false,
        weighted: false,
    };
    let e = c.create_election(&mut rng, 2, mode, 1, &[1, 1, 1]).await;
    let ballots = vec![
        (0, vec![1, 0]),
        (1, vec![0, 1]),
        (2, vec![1, 1]),
        (0, vec![0, 1]),
    ];
    let envelopes: Vec<_> = (build_ballots(&e, &ballots, 300).into_iter())
        .map(|(env, _)| env)
        .collect();
    c.submit(&e, envelopes[..3].to_vec()).await;
    c.submit(&e, envelopes[3..].to_vec()).await;
    c.close(&e).await;
    let r = c.wait_terminal(&e, Duration::from_secs(180)).await;
    assert_eq!(r.state, ElectionState::Finished, "{r:?}");
    let tally = r.result.expect("result").tally;
    let fields = (e.policy.packing())
        .decode_tally(e.policy.mode.num_fields, &tally)
        .expect("decode tally");
    assert_eq!(fields, expected_tally(&e, &ballots));

    // Without a validator, so no ballot proof is recorded: each is about 0.6 MB.
    let rec = c.client.clone().recording();
    let out = verify_verified_election(&rec, &e.id(), &c.trusted, &WardensComplaintVerifier, None)
        .await
        .expect("verify");
    assert_eq!(out.tally, tally);
    let counted = receipt(&e, &envelopes[3].package);
    let superseded = receipt(&e, &envelopes[0].package);
    for r in [counted, superseded] {
        let light = verify_ballot_counted_light(&rec, &e.id(), &c.trusted, &e.policy.wardens, &r)
            .await
            .expect("fetch");
        assert_eq!(light.is_ok(), r == counted);
    }
    let mut t = rec.transcript().expect("recording");
    // The policy route's answer on a verified hub: the registered policy's encoding.
    t.responses
        .insert(routes::policy(&e.id()), (200, e.policy.encode()));

    let dir =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../wardens-sdk-wasm/tests/fixtures");
    std::fs::create_dir_all(&dir).expect("fixtures dir");
    std::fs::write(dir.join("verified.transcript"), t.encode().expect("encode")).expect("write");
    let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
    let trusted: String = (1..=3)
        .map(|i| {
            format!(
                "{} warden-{i}\n",
                hex(c.warden_key(i).public_key().as_bytes())
            )
        })
        .collect();
    let tally: Vec<String> = tally.iter().map(|v| format!("\"{v}\"")).collect();
    let meta = format!(
        "{{\n  \"electionId\": \"{}\",\n  \"paramsHex\": \"{}\",\n  \"tally\": [{}],\n  \
         \"counted\": \"{}\",\n  \"superseded\": \"{}\",\n  \"trusted\": \"{}\"\n}}\n",
        hex(&e.id()),
        hex(&e.policy.wardens.canonical()),
        tally.join(", "),
        hex(&counted),
        hex(&superseded),
        trusted.replace('\n', "\\n"),
    );
    std::fs::write(dir.join("verified.json"), meta).expect("write");
    c.shutdown().await;
}
