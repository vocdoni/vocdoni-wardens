//! Ballot building: every ballot carries a real ballot STARK, proved in parallel before the timed
//! submission phase (the simulator measures the real cost, so there is no fake proof).
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;

use anyhow::{Result, anyhow};
use wardens_circuit::circuit::ElectionCircuit;
use wardens_circuit::voter::build_ballot;
use wardens_crypto::{UserSigningKey, os_rng};
use wardens_protocol::ceremony::VerifiedKeySet;
use wardens_protocol::package::BallotEnvelope;

use crate::workload::Plan;

/// Runs `f(i)` for every `i < n` on `threads` OS threads; results in index order.
pub fn par_map<T: Send>(n: usize, threads: usize, f: impl Fn(usize) -> Option<T> + Sync) -> Vec<T> {
    let next = AtomicUsize::new(0);
    let parts: Vec<Vec<(usize, T)>> = std::thread::scope(|s| {
        let hs: Vec<_> = (0..threads.max(1))
            .map(|_| {
                s.spawn(|| {
                    let mut v = Vec::new();
                    loop {
                        let i = next.fetch_add(1, Ordering::Relaxed);
                        if i >= n {
                            break;
                        }
                        if let Some(x) = f(i) {
                            v.push((i, x));
                        }
                    }
                    v
                })
            })
            .collect();
        hs.into_iter().filter_map(|h| h.join().ok()).collect()
    });
    let mut all: Vec<(usize, T)> = parts.into_iter().flatten().collect();
    all.sort_by_key(|(i, _)| *i);
    all.into_iter().map(|(_, x)| x).collect()
}

/// The ballots of one plan, in plan order, with what each cost.
pub struct Built {
    pub envelopes: Vec<BallotEnvelope>,
    /// Package, proof and signature of each ballot.
    pub build_ms: Vec<f64>,
    pub proof_bytes: Vec<usize>,
    pub wall_secs: f64,
}

/// Builds and proves every ballot of `plan` on `threads` threads, in plan order. One cast time
/// per election: ties go to log order (SPEC.md "Ballot order"), so a revote planned after its
/// voter's first ballot counts however the builds interleave.
pub fn build_all(
    circuit: &ElectionCircuit,
    keys: &VerifiedKeySet,
    plan: &Plan,
    threads: usize,
) -> Result<Built> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(keys.params.start, |d| d.as_secs());
    let at = now.clamp(keys.params.start, keys.params.end);
    let t0 = Instant::now();
    // The voter key is derived per ballot so only `threads` large ML-DSA keys live at once.
    let out = par_map(plan.ballots.len(), threads, |b| {
        let pb = plan.ballots.get(b)?;
        let sk = UserSigningKey::from_seed(plan.voter_seeds.get(pb.voter)?);
        let t = Instant::now();
        match build_ballot(circuit, keys, &sk, &pb.votes, 1, at, &mut os_rng()) {
            Ok(env) => Some((env, t.elapsed().as_secs_f64() * 1e3)),
            Err(err) => {
                tracing::error!(%err, "ballot build failed");
                None
            }
        }
    });
    if out.len() != plan.ballots.len() {
        return Err(anyhow!(
            "built {} of {} ballots",
            out.len(),
            plan.ballots.len()
        ));
    }
    let wall_secs = t0.elapsed().as_secs_f64();
    let proof_bytes = out
        .iter()
        .map(|(e, _)| e.validity_proof.as_ref().map_or(0, Vec::len))
        .collect();
    let (envelopes, build_ms) = out.into_iter().unzip();
    Ok(Built {
        envelopes,
        build_ms,
        proof_bytes,
        wall_secs,
    })
}
