//! Collected measurements, percentiles, DB sizes and the custody-check and aggregate micro-benchmarks.
use std::path::Path;
use std::time::Instant;

use anyhow::{Context, Result};
use rand::RngExt;
use wardens_crypto::lattice::{
    CommitmentSum, Matrix, Opening, OpeningSum, R_LEN, check_aggregate, commit,
};
use wardens_crypto::{Fp, KemDecapsKey, KemSeed, os_rng};
use wardens_protocol::ceremony::VerifiedKeySet;
use wardens_protocol::package::{build_package, check_full_share, parse_full_package};
use wardens_protocol::params::{ElectionParams, Eligibility, PARAMS_VERSION};

/// Nearest-rank percentile (`p` in 0..=100) of `samples`; 0.0 for an empty slice.
pub fn percentile(samples: &[f64], p: f64) -> f64 {
    if samples.is_empty() {
        return 0.0;
    }
    let mut v = samples.to_vec();
    v.sort_by(f64::total_cmp);
    let rank = ((p / 100.0) * v.len() as f64).ceil() as usize;
    v.get(rank.clamp(1, v.len()) - 1).copied().unwrap_or(0.0)
}

/// Warden open time per package, with the source of the number.
#[derive(Clone, Debug, PartialEq)]
pub struct OpenTime {
    pub label: String,
    pub packages: u64,
    pub mean_us: f64,
    /// Only the micro-benchmark has per-package samples.
    pub p50_us: Option<f64>,
    pub p95_us: Option<f64>,
}

/// On-disk size in bytes of one component's files.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DbSize {
    pub name: String,
    pub db: u64,
    pub wal: u64,
    pub shm: u64,
    pub secrets: u64,
}

/// Aggregation cost: the sums of `packages` commitments and openings, and one `check_aggregate`.
#[derive(Clone, Debug, PartialEq)]
pub struct AggregateBench {
    pub packages: u64,
    pub sums_ms: f64,
    pub check_ms: f64,
}

/// The wardens' body counters (`WardenHandle::metrics`), summed over the running wardens.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WardenBodies {
    pub wardens: usize,
    /// The sum of every warden's snapshot: labeled fetches, failures and the verified set.
    pub sum: wardens_node::metrics::Snapshot,
}

impl WardenBodies {
    pub fn add(&mut self, s: &wardens_node::metrics::Snapshot) {
        let t = &mut self.sum;
        self.wardens += 1;
        t.bodies_fetched_total += s.bodies_fetched_total;
        t.body_fetch_failures_total += s.body_fetch_failures_total;
        for (a, b) in t.bodies_fetched.iter_mut().zip(s.bodies_fetched) {
            *a += b;
        }
        for (ra, rb) in t.body_fetch_failures.iter_mut().zip(s.body_fetch_failures) {
            for (a, b) in ra.iter_mut().zip(rb) {
                *a += b;
            }
        }
        t.verified_set_entries += s.verified_set_entries;
        t.verified_set_evictions_total += s.verified_set_evictions_total;
    }
}

#[derive(Clone, Debug, Default)]
pub struct Metrics {
    pub package_bytes: usize,
    pub envelope_bytes: usize,
    pub build_ms: Vec<f64>,
    /// Bytes of each ballot's validity proof.
    pub proof_bytes: Vec<usize>,
    /// Wall time of building every ballot, on all build threads.
    pub build_wall_secs: f64,
    pub open_nodes: Option<OpenTime>,
    pub open_bench: Option<OpenTime>,
    /// In-process runs only: a separate warden process opens no metrics socket.
    pub warden_bodies: Option<WardenBodies>,
    pub aggregate_bench: Option<AggregateBench>,
    pub ack_ms: Vec<f64>,
    pub ballots: usize,
    pub submit_secs: f64,
    pub tally_secs: f64,
    pub db_before_close: Vec<DbSize>,
    pub db_final: Vec<DbSize>,
}

impl Metrics {
    /// Ballots per second over the submission phase (HTTP submit to certificate, build excluded).
    pub fn throughput(&self) -> f64 {
        if self.submit_secs > 0.0 {
            self.ballots as f64 / self.submit_secs
        } else {
            0.0
        }
    }
}

fn file_len(p: &Path) -> Result<u64> {
    Ok(std::fs::metadata(p)?.len())
}

fn tree_len(p: &Path) -> Result<u64> {
    let mut total = 0;
    for entry in std::fs::read_dir(p)? {
        let entry = entry?;
        let meta = entry.metadata()?;
        total += if meta.is_dir() {
            tree_len(&entry.path())?
        } else {
            meta.len()
        };
    }
    Ok(total)
}

/// Sums `*.db`, `*-wal`, `*-shm` files in `dir` and everything under `dir/secrets`.
pub fn db_size(name: &str, dir: &Path) -> Result<DbSize> {
    let mut s = DbSize {
        name: name.to_string(),
        db: 0,
        wal: 0,
        shm: 0,
        secrets: 0,
    };
    for entry in std::fs::read_dir(dir).with_context(|| format!("reading {}", dir.display()))? {
        let entry = entry?;
        let file = entry.file_name().to_string_lossy().into_owned();
        let path = entry.path();
        if file == "secrets" && entry.metadata()?.is_dir() {
            s.secrets = tree_len(&path)?;
        } else if file.ends_with("-wal") {
            s.wal += file_len(&path)?;
        } else if file.ends_with("-shm") {
            s.shm += file_len(&path)?;
        } else if file.ends_with(".db") {
            s.db += file_len(&path)?;
        }
    }
    Ok(s)
}

fn bench_params(nu: u8, theta: u8, nf: u8, max_value: u64) -> ElectionParams {
    ElectionParams {
        version: PARAMS_VERSION,
        election_id: [1; 32],
        organizer_nonce: [2; 32],
        nu,
        theta,
        quorum_q: theta,
        num_fields: nf,
        max_value,
        start: 0,
        end: 1,
        flags: 0,
        organizer_pk: Vec::new(),
        eligibility: Eligibility::Census {
            root: [0; 32],
            size: 1,
        },
        ballot_rules: [0x52; 32],
        committee: (0..nu).map(|i| [i; 32]).collect(),
    }
}

/// Local `check_share` micro-benchmark: builds `n` packages for a throw-away key set of the same
/// shape and times the custody check (decapsulation, seed, `A·r = t0`) of warden 1 on each. Not a
/// measurement of a running warden.
pub fn check_share_bench(nu: u8, theta: u8, nf: u8, max_value: u64, n: usize) -> Result<OpenTime> {
    let mut rng = os_rng();
    let dks: Vec<KemDecapsKey> = (0..nu)
        .map(|_| KemDecapsKey::from_seed(&KemSeed::generate(&mut rng)))
        .collect();
    let params = bench_params(nu, theta, nf, max_value);
    let matrix = Matrix::for_election(&params.election_id)?;
    let keys = VerifiedKeySet {
        params: params.clone(),
        params_digest: [0; 32],
        key_set_digest: [0; 32],
        genesis: [0; 32],
        eks: dks.iter().map(KemDecapsKey::encaps_key).collect(),
    };
    let dk = dks.first().context("nu is zero")?;
    let mut samples = Vec::with_capacity(n);
    for _ in 0..n {
        let votes: Vec<u64> = (0..nf).map(|_| rng.random_range(0..=max_value)).collect();
        let bytes = build_package(&keys, &matrix, &[3; 32], 1, params.start, &votes, &mut rng)?;
        let pkg = parse_full_package(&params, &bytes)?;
        let t = Instant::now();
        let opened = check_full_share(&params, &matrix, 1, dk, &pkg)?;
        samples.push(t.elapsed().as_secs_f64() * 1e6);
        drop(opened);
    }
    let mean = samples.iter().sum::<f64>() / samples.len().max(1) as f64;
    Ok(OpenTime {
        label: format!("local check_share micro-benchmark, {n} packages"),
        packages: n as u64,
        mean_us: mean,
        p50_us: Some(percentile(&samples, 50.0)),
        p95_us: Some(percentile(&samples, 95.0)),
    })
}

/// Local aggregation micro-benchmark: `n` random commitments with their openings, then the time
/// to sum them and to run one `check_aggregate` on the result.
pub fn aggregate_bench(nf: u8, n: usize) -> Result<AggregateBench> {
    let mut rng = os_rng();
    let matrix = Matrix::for_election(&[1; 32])?;
    let lanes = usize::from(nf);
    let mut commitments = Vec::with_capacity(n);
    let mut openings = Vec::with_capacity(n);
    for _ in 0..n {
        let s: Vec<Fp> = (0..lanes).map(|_| Fp::random(&mut rng)).collect();
        let r: Vec<i8> = (0..R_LEN).map(|_| rng.random_range(-127..=127)).collect();
        commitments.push(commit(&matrix, &s, &r)?);
        openings.push(Opening {
            s: s.into(),
            r: r.into(),
        });
    }
    let t = Instant::now();
    let mut csum = CommitmentSum::new(lanes);
    let mut osum = OpeningSum::new(lanes);
    for (c, o) in commitments.iter().zip(&openings) {
        csum.add(c)?;
        osum.add(o)?;
    }
    let sums_ms = t.elapsed().as_secs_f64() * 1e3;
    let r = wardens_crypto::lattice::decode_r(&osum.encode_r()?)?;
    let t = Instant::now();
    check_aggregate(&matrix, osum.s(), &r, &csum, osum.count())
        .map_err(|e| anyhow::anyhow!("aggregate check failed: {e}"))?;
    let check_ms = t.elapsed().as_secs_f64() * 1e3;
    Ok(AggregateBench {
        packages: n as u64,
        sums_ms,
        check_ms,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn percentiles_are_correct() {
        let v: Vec<f64> = (1..=100).rev().map(f64::from).collect();
        assert_eq!(percentile(&v, 50.0), 50.0);
        assert_eq!(percentile(&v, 95.0), 95.0);
        assert_eq!(percentile(&v, 100.0), 100.0);
        assert_eq!(percentile(&v, 0.0), 1.0);
        assert_eq!(percentile(&[4.0, 1.0, 3.0, 2.0], 50.0), 2.0);
        assert_eq!(percentile(&[7.0], 95.0), 7.0);
        assert_eq!(percentile(&[], 50.0), 0.0);
    }
}
