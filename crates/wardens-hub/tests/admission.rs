//! Batch admission: parallel signature checks keep per-envelope results, order and duplicate
//! detection identical to a sequential pass.
mod common;

use common::*;
use wardens_hub::admission::{CensusSet, admit, admit_owned};
use wardens_protocol::validator::NoProofValidator;
use wardens_protocol::wire::AdmissionError;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mixed_batch_keeps_order_and_duplicates() {
    let c = Cluster::start("admission_mixed", 3, |_| {}).await;
    let mut org = Org::new(40, &ElectionSpec::new(3, 2, 2, 2, 60));
    let vks = c.ready(&mut org).await;
    let census = CensusSet::new(org.census.iter().copied());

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
        admit_owned(&org.params, &census, &NoProofValidator, envs.clone()).unwrap_err(),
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
    let packages: Vec<_> = good.iter().map(|e| e.package.clone()).collect();
    assert_eq!(admitted.packages, packages);
    c.kill().await;
}
