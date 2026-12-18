//! Admission: parallel signature checks keep per-envelope results, order and duplicate
//! detection identical to a sequential pass.
mod common;

use common::*;
use wardens_hub::admission::admit_each;
use wardens_hub::store::QueueIn;
use wardens_protocol::package::BallotEnvelope;
use wardens_protocol::params::Census;
use wardens_protocol::params::ElectionParams;
use wardens_protocol::validator::{BallotValidator, NoProofValidator};
use wardens_protocol::wire::AdmissionError;

/// [`admit_each`] at `now`: the admitted envelopes in order, or every refusal by position.
fn admit_at(
    params: &ElectionParams,
    census: &Census,
    validator: &dyn BallotValidator,
    envelopes: Vec<BallotEnvelope>,
    now: u64,
) -> Result<Vec<QueueIn>, Vec<(u32, AdmissionError)>> {
    let (mut ok, mut errors) = (Vec::new(), Vec::new());
    for (pos, r) in admit_each(params, Some(census), validator, envelopes, now)
        .into_iter()
        .enumerate()
    {
        match r {
            Ok(row) => ok.push(row),
            Err(e) => errors.push((pos as u32, e)),
        }
    }
    if errors.is_empty() {
        Ok(ok)
    } else {
        Err(errors)
    }
}

/// [`admit_at`] now, on a copy, so one batch can be checked several ways.
fn admit(
    params: &ElectionParams,
    census: &Census,
    validator: &dyn BallotValidator,
    envelopes: &[BallotEnvelope],
) -> Result<Vec<QueueIn>, Vec<(u32, AdmissionError)>> {
    admit_at(params, census, validator, envelopes.to_vec(), now_s())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mixed_batch_keeps_order_and_duplicates() {
    let c = Cluster::start("admission_mixed", 3, |_| {}).await;
    let mut org = Org::new(40, &ElectionSpec::new(3, 2, 2, 2, 60));
    let vks = c.ready(&mut org).await;
    let census = Census::new(unit_census(&org.census));

    let mut envs: Vec<_> = (0..60).map(|v| org.ballot(&vks, v, &[1, 2])).collect();
    let mut expected = Vec::new();
    for (i, env) in envs.iter_mut().enumerate().filter(|(i, _)| i % 7 == 3) {
        env.voter_sig[10] ^= 1;
        expected.push((i as u32, AdmissionError::BadVoterSignature));
    }
    // Duplicates of earlier valid envelopes land at the end, after the parallel chunks.
    for src in [0usize, 5, 20] {
        envs.push(envs[src].clone());
        expected.push((envs.len() as u32 - 1, AdmissionError::DuplicatePackage));
    }

    let run = |e: &[_]| admit(&org.params, &census, &NoProofValidator, e);
    let errs = run(&envs).unwrap_err();
    assert_eq!(errs, expected);
    assert_eq!(
        admit_at(
            &org.params,
            &census,
            &NoProofValidator,
            envs.clone(),
            now_s()
        )
        .unwrap_err(),
        expected
    );
    // The same verdicts, one envelope at a time (sequential path).
    for (pos, e) in &expected {
        if *e == AdmissionError::BadVoterSignature {
            let one = run(std::slice::from_ref(&envs[*pos as usize])).unwrap_err();
            assert_eq!(one, vec![(0, *e)]);
        }
    }

    // Valid envelopes alone are admitted in submission order.
    let good: Vec<_> = envs[..60]
        .iter()
        .enumerate()
        .filter(|(i, _)| i % 7 != 3)
        .map(|(_, e)| e.clone())
        .collect();
    let admitted = run(&good).unwrap();
    // Each goes on in the public form, nothing else changed; the hub keeps the ciphertexts.
    let public: Vec<_> = good.iter().map(|e| org.public(e)).collect();
    let queued: Vec<_> = admitted.iter().map(|r| r.envelope.clone()).collect();
    assert_eq!(queued, public);
    for (e, row) in good.iter().zip(&admitted) {
        assert_eq!(row.digest, org.digest(e));
        let cts = &row.cts;
        let want: Vec<Vec<u8>> = (1..=org.params.nu)
            .map(|i| org.ct(e, i).as_bytes().to_vec())
            .collect();
        assert_eq!(*cts, want);
    }

    // SPEC.md "Ballot order": a `cast_at` more than CLOCK_SKEW ahead of the hub's clock is
    // refused, though inside `[start, end + CLOCK_SKEW]`; at the bound it is admitted.
    use wardens_protocol::package::CLOCK_SKEW;
    let now = now_s();
    let ahead = org.ballot_at(&vks, 0, &[1, 2], now + CLOCK_SKEW + 1);
    let at_bound = org.ballot_at(&vks, 1, &[1, 2], now + CLOCK_SKEW);
    let batch = vec![at_bound.clone(), ahead.clone()];
    let errs = admit_at(&org.params, &census, &NoProofValidator, batch, now);
    assert_eq!(
        errs.unwrap_err(),
        vec![(1, AdmissionError::CastAtOutOfWindow)]
    );
    let later = admit_at(
        &org.params,
        &census,
        &NoProofValidator,
        vec![ahead],
        now + 1,
    );
    assert_eq!(later.unwrap().len(), 1);
    c.kill().await;
}
