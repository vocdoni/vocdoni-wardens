//! End-to-end timing of one verified election with hidden revotes (root README, "Measured
//! numbers"): a real hub and ν warden nodes in this process, every real proof system. The tally
//! proofs run one at a time, so each warden's time is its own and memory stays at one proof's. An
//! epoch's submission stays under the 48 MiB verified batch cap (about 30 ballots).
//!
//! `VOTERS=200 REVOTE_PCT=20 NU=7 THETA=3 PER_EPOCH=25 E2E_PROVE_THREADS=8 \
//!   cargo run --release -p e2e --example election_bench`

#[path = "../tests/common/mod.rs"]
mod common;

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use ballot::mode::BallotMode;
use ballot::params::Level;
use circuit::validator::StarkValidator;
use common::{Cluster, Revotes, Setup, build_ballots, expected_tally, timeouts, verifiers};
use node::dummy::StarkDummyProver;
use rand::rngs::StdRng;
use rand::{RngExt, SeedableRng};
use selection::wardens::WardensSelectionProver;
use tally_poc::wardens::WardensTallyProver;
use wardens_crypto::{Digest, EncapsKey, Fp, SharedKey};
use wardens_hub::HubTimeouts;
use wardens_hub::dummy::DummyProver;
use wardens_protocol::VoterId;
use wardens_protocol::ceremony::VerifiedKeySet;
use wardens_protocol::package::{BallotEnvelope, pkg_digest};
use wardens_protocol::params::ElectionParams;
use wardens_protocol::selection::{
    SelectionError, SelectionOutput, SelectionProver, SelectionStatement, SelectionWitness,
};
use wardens_protocol::state::ElectionState;
use wardens_protocol::tally_proof::{TallyProofError, TallyProver, TallyStatement};
use wardens_protocol::validator::BallotValidator;
use wardens_protocol::wire::DummyMaterial;
use wardens_protocol::zero::{ZeroError, ZeroProver};
use wardens_sdk::{fetch_verified_election_data, verify_ballot_included, verify_verified_election};
use zero::wardens::WardensZeroProver;

type Times = Arc<Mutex<Vec<Duration>>>;

fn timed<T>(times: &Times, f: impl FnOnce() -> T) -> T {
    let t = Instant::now();
    let v = f();
    times.lock().expect("times").push(t.elapsed());
    v
}

struct TimedDummies(StarkDummyProver, Times);

impl DummyProver for TimedDummies {
    fn prove(
        &self,
        keys: &VerifiedKeySet,
        voter_id: &VoterId,
        material: &DummyMaterial,
    ) -> Result<BallotEnvelope, String> {
        timed(&self.1, || self.0.prove(keys, voter_id, material))
    }
}

struct TimedSelection(Times);

impl SelectionProver for TimedSelection {
    fn prove(
        &self,
        st: &SelectionStatement<'_>,
        w: &SelectionWitness<'_>,
    ) -> Result<SelectionOutput, SelectionError> {
        timed(&self.0, || WardensSelectionProver.prove(st, w))
    }
}

struct TimedZero(Times);

impl ZeroProver for TimedZero {
    fn deal(
        &self,
        params: &ElectionParams,
        dealer: u8,
        eks: &[EncapsKey],
    ) -> Result<(Vec<u8>, Vec<u8>), ZeroError> {
        timed(&self.0, || WardensZeroProver.deal(params, dealer, eks))
    }
}

/// One tally proof at a time across all wardens.
struct TimedTally(Times, Arc<Mutex<()>>);

impl TallyProver for TimedTally {
    fn prove(
        &self,
        st: &TallyStatement<'_>,
        keys: &[SharedKey],
        zero_keys: &[SharedKey],
        flag_key: &Digest,
        sums: &[Fp],
    ) -> Result<Vec<u8>, TallyProofError> {
        let _one = self.1.lock().expect("serial");
        timed(&self.0, || {
            WardensTallyProver.prove(st, keys, zero_keys, flag_key, sums)
        })
    }
}

fn env(name: &str, default: usize) -> usize {
    std::env::var(name)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

fn stats(name: &str, times: &Times) {
    let t = times.lock().expect("times");
    let n = t.len().max(1) as f64;
    let sum: f64 = t.iter().map(Duration::as_secs_f64).sum();
    let max = t.iter().max().copied().unwrap_or_default();
    println!(
        "| {name} | {} | {:.2} s | {:.2} s | {:.2} s |",
        t.len(),
        sum / n,
        max.as_secs_f64(),
        sum
    );
}

fn mode() -> BallotMode {
    BallotMode {
        num_fields: 8,
        min_value: 0,
        max_value: 3,
        unique_values: false,
        cost_exponent: 1,
        max_value_sum: 16,
        min_value_sum: 1,
        cost_from_weight: false,
        weighted: true,
    }
}

#[tokio::main(flavor = "multi_thread", worker_threads = 8)]
async fn main() {
    let (voters, pct) = (env("VOTERS", 200), env("REVOTE_PCT", 20));
    let (nu, theta) = (env("NU", 7) as u8, env("THETA", 3) as u8);
    let per_epoch = env("PER_EPOCH", 25).max(1);
    let (dummy_t, sel_t, zero_t, tally_t) = (
        Times::default(),
        Times::default(),
        Times::default(),
        Times::default(),
    );
    let dummy_validator = Arc::new(StarkValidator::new());
    let serial = Arc::new(Mutex::new(()));
    let setup = Setup {
        provers: (1..=nu)
            .map(|i| {
                let p: Arc<dyn TallyProver> = Arc::new(TimedTally(tally_t.clone(), serial.clone()));
                (i, p)
            })
            .collect(),
        dummy_prover: Some(Arc::new(TimedDummies(
            StarkDummyProver::new(dummy_validator.clone()),
            dummy_t.clone(),
        ))),
        selection_prover: Some(Arc::new(TimedSelection(sel_t.clone()))),
        zero_prover: Some(Arc::new(TimedZero(zero_t.clone()))),
        timeouts: Some(HubTimeouts {
            ack_timeout: Duration::from_secs(300),
            nack_grace: Duration::from_secs(60),
            tally_deadline: Duration::from_secs(3600),
            ready_deadline: Duration::from_secs(600),
            partial_grace: Duration::from_secs(5),
            selection_deadline: Duration::from_secs(1800),
            ..timeouts()
        }),
        ..Setup::default()
    };
    let t0 = Instant::now();
    let c = Cluster::start_with("election-bench", nu, setup).await;
    let started = t0.elapsed();
    let mut rng = StdRng::seed_from_u64(0xBE_7C);
    let weights: Vec<u64> = (0..voters).map(|_| rng.random_range(1..=10)).collect();
    let revotes = Revotes {
        dummies: 64,
        dummies_min: 1,
        dummies_max: 3,
        max_epoch_intake: 1024,
        ..Revotes::default()
    };
    let t = Instant::now();
    let e = (c.create_election(&mut rng, theta, mode(), 10, Level::L0, &weights, revotes)).await;
    let ceremony = t.elapsed();
    dummy_validator
        .register(e.policy.clone())
        .expect("register");

    let mut ballots: Vec<(usize, Vec<u64>)> = (0..voters)
        .map(|i| (i, (0..8).map(|f| ((i + f) % 4) as u64).collect::<Vec<_>>()))
        .map(|(i, mut v)| {
            v[7] = v[7].max(1);
            (i, v)
        })
        .collect();
    let n_revotes = voters * pct / 100;
    for k in 0..n_revotes {
        ballots.push(((k * 7) % voters, vec![1, 0, 0, 0, 0, 0, 0, 1]));
    }
    let t = Instant::now();
    let built = build_ballots(&e, &ballots, 1);
    let ballot_wall = t.elapsed();
    let ballot_t = Times::new(Mutex::new(built.iter().map(|(_, d)| *d).collect()));
    let envs: Vec<BallotEnvelope> = built.into_iter().map(|(env, _)| env).collect();

    // First ballots in epochs of `per_epoch`, then the revotes in their own epochs.
    let epoch_t = Times::default();
    let (first, later) = envs.split_at(voters);
    for chunk in first.chunks(per_epoch).chain(later.chunks(per_epoch)) {
        let t = Instant::now();
        let r = c.submit(&e, chunk.to_vec()).await;
        assert!(r.quarantined.is_empty() && r.refused.is_empty());
        epoch_t.lock().expect("times").push(t.elapsed());
    }

    let t = Instant::now();
    c.close(&e).await;
    let r = c.wait_terminal(&e, Duration::from_secs(7200)).await;
    let close = t.elapsed();
    assert_eq!(r.state, ElectionState::Finished, "{r:?}");
    let fields = (e.policy.packing())
        .decode_tally(8, &r.result.expect("result").tally)
        .expect("decode");
    assert_eq!(fields, expected_tally(&e, &ballots));
    let logged = c.logged(&e).await;

    let t = Instant::now();
    verify_verified_election(&c.client, &e.id(), &c.trusted, &verifiers(None))
        .await
        .expect("verify");
    let verify = t.elapsed();
    let audit = e.auditor();
    let audit: Option<&dyn BallotValidator> = Some(&audit);
    let t = Instant::now();
    verify_verified_election(&c.client, &e.id(), &c.trusted, &verifiers(audit))
        .await
        .expect("verify with audit");
    let verify_audit = t.elapsed();
    let t = Instant::now();
    let data = fetch_verified_election_data(
        &c.client,
        &e.id(),
        &c.trusted,
        false,
        verifiers(None).complaints,
    )
    .await
    .expect("fetch");
    let fetch = t.elapsed();
    let receipt = pkg_digest(&envs[0].package);
    let t = Instant::now();
    verify_ballot_included(
        &c.trusted,
        &e.policy.wardens,
        &receipt,
        &data,
        &verifiers(None),
    )
    .expect("included");
    let check = t.elapsed();
    let proofs: usize = data.evidence.proofs.iter().map(|(_, p)| p.len()).sum();
    let sel = data
        .evidence
        .selection
        .as_ref()
        .map_or(0, |s| s.proof.len());

    println!(
        "\n{voters} voters, {n_revotes} revotes, nu = {nu}, theta = {theta}, {} lanes, \
         {logged} logged entries ({} dummies), cluster start {started:?}, ceremony with zero \
         packages {ceremony:?}\n",
        e.policy.wardens.num_fields,
        logged - envs.len()
    );
    println!("| Step | Count | Mean | Max | Total |\n|---|---|---|---|---|");
    stats("ballot proof (native, this run)", &ballot_t);
    stats(
        &format!("admission per epoch ({per_epoch} ballots)"),
        &epoch_t,
    );
    stats("dummy ballot proof (hub)", &dummy_t);
    stats("zero proof (per warden, at the ceremony)", &zero_t);
    stats("selection proof (hub)", &sel_t);
    stats("tally proof (per warden, one at a time)", &tally_t);
    println!(
        "\nballot proofs wall {ballot_wall:?}; close to Finished {close:?}; verify_verified_election \
         {verify:?} ({verify_audit:?} with the ballot audit); fetch {fetch:?}; voter check on fetched \
         data {check:?}; selection proof {:.2} MB; tally proofs {:.2} MB together",
        sel as f64 / 1e6,
        proofs as f64 / 1e6
    );
    c.shutdown().await;
}
