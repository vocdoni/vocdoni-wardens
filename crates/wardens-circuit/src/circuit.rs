//! `ElectionCircuit`: the prover and verifier of one election's ballots. The statement and its
//! setup are the same for every ballot and are built once, with the public config, from the
//! policy alone.

use ballot::params::StarkElectionParams;
use ballot::public::{LayoutError, public_values};
use p3_batch_stark::{BatchProof, ProverData};
use p3_field::PrimeCharacteristicRing;
use wardens_protocol::package::{Package, PackageWitness};

use crate::blind::{self, RingValues};
use crate::config::{Config, ConfigError, ProverConfig, PublicConfig, Val};
use crate::stark::{self, StarkError};
use crate::statement::{CircuitError, Statement};
use crate::tables::{Table, fill_ring};
use crate::wire::{WireError, decode_proof, encode_proof};
use crate::witness::{BallotWitness, Traces, WitnessError};

/// Why no proof was produced. Carries no witness data.
#[derive(Debug, thiserror::Error)]
pub enum ProveError {
    #[error("weight outside [1, max_weight]")]
    Weight,
    #[error("package is for another election")]
    Package,
    #[error(transparent)]
    Witness(#[from] WitnessError),
    #[error(transparent)]
    Circuit(#[from] CircuitError),
    #[error(transparent)]
    Entropy(#[from] ConfigError),
    #[error(transparent)]
    Stark(#[from] StarkError),
    #[error(transparent)]
    Wire(#[from] WireError),
    #[error("the proof does not verify against its own package")]
    SelfCheck,
    #[error("package: {0}")]
    Build(String),
    #[error("public values: {0}")]
    Layout(#[from] LayoutError),
    /// Every attempt drew a LogUp `beta` in the base field (each about 2^-64).
    #[error("lookup challenge in the base field on every attempt")]
    BaseFieldChallenge,
}

/// Why a proof is rejected.
#[derive(Debug, thiserror::Error)]
pub enum VerifyError {
    #[error("public values: {0}")]
    Layout(#[from] LayoutError),
    #[error(transparent)]
    Wire(#[from] WireError),
    #[error(transparent)]
    Circuit(#[from] CircuitError),
    #[error(transparent)]
    Stark(#[from] StarkError),
    #[error("lookup challenge in the base field: the blind ring would not hide the terminals")]
    BaseFieldChallenge,
}

/// Proofs drawn before giving up on a base-field LogUp `beta` (STATEMENT.md §BLIND).
const PROVE_ATTEMPTS: usize = 3;

/// A proof with its secret, ring-filled traces (zeroed on drop).
pub(crate) struct Proved {
    pub proof: BatchProof<Config>,
    pub traces: Traces,
}

/// A statement with its setup, built once per election.
pub(crate) struct Setup {
    pub statement: Statement,
    pub pd: ProverData<Config>,
}

/// Milliseconds of each phase of one [`ElectionCircuit::prove_timed`] call.
#[derive(Clone, Copy, Debug, Default)]
pub struct ProvePhases {
    /// Native checks and witness: weight range, package opening, TMSS schedule.
    pub witness_ms: f64,
    /// Statement and setup; zero, they are built once per election.
    pub setup_ms: f64,
    /// Public values, blind ring and the trace of every table.
    pub trace_ms: f64,
    /// STARK proving and proof encoding.
    pub prove_ms: f64,
}

/// Lap timer over the caller's millisecond clock.
struct Clock<'a> {
    now: &'a dyn Fn() -> f64,
    last: f64,
    phases: ProvePhases,
}

impl<'a> Clock<'a> {
    fn new(now: &'a dyn Fn() -> f64) -> Self {
        Clock {
            now,
            last: now(),
            phases: ProvePhases::default(),
        }
    }

    /// Milliseconds since the previous lap.
    fn lap(&mut self) -> f64 {
        let t = (self.now)();
        let d = t - self.last;
        self.last = t;
        d
    }
}

fn no_clock() -> f64 {
    0.0
}

pub struct ElectionCircuit {
    params: StarkElectionParams,
    cached: Setup,
}

impl ElectionCircuit {
    /// Validates the policy and builds the statement and its setup.
    pub fn new(params: StarkElectionParams) -> Result<ElectionCircuit, CircuitError> {
        params.validate()?;
        let cached = Self::setup(&params)?;
        Ok(ElectionCircuit { params, cached })
    }

    pub fn params(&self) -> &StarkElectionParams {
        &self.params
    }

    /// Statement and setup from the policy alone, public config only.
    fn setup(params: &StarkElectionParams) -> Result<Setup, CircuitError> {
        let statement = Statement::new(params)?;
        let pd = stark::setup(&PublicConfig::new(), &statement.tables, &statement.heights)?;
        Ok(Setup { statement, pd })
    }

    /// Proves `pkg` from its witness for the voter's census `weight`: checks everything
    /// natively first, fills the blind ring from OS entropy, proves with `cfg` and encodes the
    /// proof.
    pub fn prove(
        &self,
        cfg: &ProverConfig,
        pkg: &Package,
        w: &PackageWitness,
        weight: u64,
    ) -> Result<Vec<u8>, ProveError> {
        self.prove_timed(cfg, pkg, w, weight, &no_clock)
            .map(|(proof, _)| proof)
    }

    /// [`prove`](Self::prove) with the time of each phase, read from `now` in milliseconds from
    /// any origin; the caller brings the clock because `std::time::Instant` panics on wasm32.
    pub fn prove_timed(
        &self,
        cfg: &ProverConfig,
        pkg: &Package,
        w: &PackageWitness,
        weight: u64,
        now: &dyn Fn() -> f64,
    ) -> Result<(Vec<u8>, ProvePhases), ProveError> {
        let mut clock = Clock::new(now);
        self.check(pkg, weight)?;
        clock.phases.witness_ms += clock.lap();
        let Proved { proof, traces } = self.prove_checked(cfg, pkg, w, weight, &mut clock)?;
        drop(traces);
        let bytes = self.encode(&proof)?;
        clock.phases.prove_ms += clock.lap();
        Ok((bytes, clock.phases))
    }

    pub(crate) fn encode(&self, proof: &BatchProof<Config>) -> Result<Vec<u8>, ProveError> {
        Ok(encode_proof(proof)?)
    }

    #[cfg(test)]
    pub(crate) fn prove_parts(
        &self,
        cfg: &ProverConfig,
        pkg: &Package,
        w: &PackageWitness,
        weight: u64,
    ) -> Result<Proved, ProveError> {
        self.check(pkg, weight)?;
        self.prove_checked(cfg, pkg, w, weight, &mut Clock::new(&no_clock))
    }

    /// The native checks: package of this election and weight in `[1, max_weight]`.
    fn check(&self, pkg: &Package, weight: u64) -> Result<(), ProveError> {
        let p = &self.params;
        if pkg.election_id != p.wardens.election_id {
            return Err(ProveError::Package);
        }
        if weight == 0 || weight > p.max_weight {
            return Err(ProveError::Weight);
        }
        Ok(())
    }

    /// Witness, traces and the STARK proof of `pkg` at `weight`. A proof
    /// whose LogUp `beta` is in the base field is discarded and proved again with fresh salts
    /// and ring values (STATEMENT.md §BLIND).
    fn prove_checked(
        &self,
        cfg: &ProverConfig,
        pkg: &Package,
        w: &PackageWitness,
        weight: u64,
        clock: &mut Clock,
    ) -> Result<Proved, ProveError> {
        let s = &self.cached;
        let st = &s.statement;
        clock.phases.setup_ms += clock.lap();
        let bw = BallotWitness::new(&self.params, st, pkg, w, weight)?;
        clock.phases.witness_ms += clock.lap();
        let pvs = self.instance_pvs(st, pkg, weight)?;
        let mut traces = bw.traces(st, &RingValues::from_os(st.tables.len())?)?;
        drop(bw);
        clock.phases.trace_ms += clock.lap();
        let mut fresh = None;
        for _ in 0..PROVE_ATTEMPTS {
            let proof = stark::prove(
                fresh.as_ref().unwrap_or(cfg),
                &s.pd,
                &st.tables,
                &traces.0,
                &pvs,
            )?;
            if blind::ring_hides(&st.tables, &pvs, &proof, &s.pd.common) {
                return Ok(Proved { proof, traces });
            }
            fresh = Some(ProverConfig::from_os()?);
            fill_ring(
                &st.tables,
                &mut traces.0,
                &RingValues::from_os(st.tables.len())?,
            );
        }
        Err(ProveError::BaseFieldChallenge)
    }

    /// Public values of every instance: only T_tmss has any, built from the package, the
    /// census weight and the policy (F6).
    fn instance_pvs(
        &self,
        st: &Statement,
        pkg: &Package,
        weight: u64,
    ) -> Result<Vec<Vec<Val>>, LayoutError> {
        let pv = public_values(&self.params, pkg, weight)?;
        Ok((st.tables.iter())
            .map(|t| match t {
                Table::Tmss(_) => pv.iter().map(|&x| Val::from_u64(x)).collect(),
                _ => vec![],
            })
            .collect())
    }

    /// Verifies untrusted proof bytes for `pkg` and the voter's census `weight`: public values
    /// from the package, the weight and the policy, never from the proof; a weight outside
    /// `[1, max_weight]`, the size cap and strict decoding are checked before verification.
    pub fn verify(&self, pkg: &Package, weight: u64, proof: &[u8]) -> Result<(), VerifyError> {
        let pvs = self.instance_pvs(&self.cached.statement, pkg, weight)?;
        let proof = decode_proof(proof)?;
        self.verify_pvs(&pvs, &proof)
    }

    /// The STARK part of `verify`. A proof whose LogUp `beta` is in the base field is refused,
    /// as the prover never emits one.
    #[cfg(test)]
    pub(crate) fn verify_statement(
        &self,
        pkg: &Package,
        weight: u64,
        proof: &BatchProof<Config>,
    ) -> Result<(), VerifyError> {
        let pvs = self.instance_pvs(&self.cached.statement, pkg, weight)?;
        self.verify_pvs(&pvs, proof)
    }

    fn verify_pvs(&self, pvs: &[Vec<Val>], proof: &BatchProof<Config>) -> Result<(), VerifyError> {
        let s = &self.cached;
        let st = &s.statement;
        stark::verify(
            &PublicConfig::new(),
            &s.pd.common,
            &st.tables,
            &st.heights,
            proof,
            pvs,
        )?;
        if !blind::ring_hides(&st.tables, pvs, proof, &s.pd.common) {
            return Err(VerifyError::BaseFieldChallenge);
        }
        Ok(())
    }
}

/// The prover's paths with the native checks bypassed, and AC9 on every table of the batch
/// (F13: unit tests, they need the secret traces).
#[cfg(test)]
mod prover_tests {
    use std::sync::{Arc, OnceLock};

    use ballot::mode::BallotMode;
    use ballot::public::{PV_CTX, PV_E, PV_NONCE, PV_PKG_DIGEST};
    use ballot::testing::{Fixture, fixture};
    use rand::SeedableRng;
    use rand::rngs::StdRng;

    use super::*;
    use crate::blind::{unmasked_terminal, with_base_field_beta, with_ring_disabled};
    use crate::groups::with_disabled;
    use crate::tables::tmss::TMSS_W;

    const VOTES: [u64; 4] = [3, 0, 2, 1];
    const WEIGHT: u64 = 3;

    fn mode() -> BallotMode {
        BallotMode {
            num_fields: 4,
            min_value: 0,
            max_value: 3,
            unique_values: false,
            cost_exponent: 1,
            max_value_sum: 12,
            min_value_sum: 0,
            cost_from_weight: false,
            weighted: true,
        }
    }

    fn fx() -> &'static Arc<Fixture> {
        static F: OnceLock<Arc<Fixture>> = OnceLock::new();
        F.get_or_init(|| fixture(3, 2, mode(), 10, 4, 23))
    }

    fn circuit() -> &'static ElectionCircuit {
        static C: OnceLock<ElectionCircuit> = OnceLock::new();
        C.get_or_init(|| ElectionCircuit::new(fx().policy.clone()).unwrap())
    }

    fn ballot(voter: usize, weight: u64) -> (Package, PackageWitness) {
        let (_, pkg, w) = fx().ballot(voter, &VOTES, weight, &mut StdRng::seed_from_u64(8));
        (pkg, w)
    }

    fn terminals(p: &BatchProof<Config>) -> Vec<Option<crate::config::Challenge>> {
        p.lookup_terminals.iter().map(|t| t.map(|t| t.0)).collect()
    }

    #[test]
    fn honest_proof_verifies() {
        let (pkg, w) = ballot(1, WEIGHT);
        let cfg = ProverConfig::from_os().unwrap();
        let bytes = circuit().prove(&cfg, &pkg, &w, WEIGHT).unwrap();
        circuit().verify(&pkg, WEIGHT, &bytes).unwrap();
        let st = &circuit().cached.statement;
        assert_eq!(st.tables.len(), 3);
        assert!(matches!(st.tables[0], Table::Ballot(_)));
        assert!(matches!(st.tables[1], Table::Tmss(_)));
        assert!(matches!(st.tables[2], Table::Keccak(_)));
    }

    /// Audit F1: the prover refuses a weight outside `[1, max_weight]` and one its package was
    /// not packed with; the verifier refuses one outside the range before decoding.
    #[test]
    fn weight_outside_the_range_is_refused_natively() {
        let (pkg, w) = ballot(1, WEIGHT);
        let cfg = ProverConfig::from_os().unwrap();
        let max = fx().policy.max_weight;
        for bad in [0, max + 1, wardens_crypto::P + 1] {
            let res = circuit().prove(&cfg, &pkg, &w, bad);
            assert!(matches!(res, Err(ProveError::Weight)), "{bad}: {res:?}");
            let res = circuit().verify(&pkg, bad, &[]);
            assert!(
                matches!(res, Err(VerifyError::Layout(LayoutError::Weight))),
                "{bad}: {res:?}"
            );
        }
        let res = circuit().prove(&cfg, &pkg, &w, WEIGHT + 1);
        assert!(matches!(res, Err(ProveError::Witness(_))), "{res:?}");
    }

    const OOD: &str = "OodEvaluationMismatch";

    /// Traces of a package packed with `WEIGHT + 1`, proved under the public weight `WEIGHT`
    /// with the native checks bypassed.
    fn proof_with_public_weight_below_the_trace(c: &ElectionCircuit) -> (Package, Proved) {
        let (pkg, w) = ballot(0, WEIGHT + 1);
        let st = &c.cached.statement;
        let bw = BallotWitness::new(&c.params, st, &pkg, &w, WEIGHT + 1).unwrap();
        let traces = bw
            .traces(st, &RingValues::from_os(st.tables.len()).unwrap())
            .unwrap();
        let pvs = c.instance_pvs(st, &pkg, WEIGHT).unwrap();
        let cfg = ProverConfig::from_os().unwrap();
        let proof = stark::prove(&cfg, &c.cached.pd, &st.tables, &traces.0, &pvs).unwrap();
        (pkg, Proved { proof, traces })
    }

    /// Audit test 6: a trace whose weight differs from the public weight is rejected by `TMSS-W`.
    #[test]
    fn neg_tmss_w_trace_weight_differs_from_public() {
        let c = circuit();
        let (pkg, p) = proof_with_public_weight_below_the_trace(c);
        match c.verify_statement(&pkg, WEIGHT, &p.proof) {
            Err(VerifyError::Stark(StarkError::Verify(e))) => assert!(e.contains(OOD), "{e}"),
            other => panic!("not rejected: {other:?}"),
        }
        assert!(
            c.verify(&pkg, WEIGHT, &c.encode(&p.proof).unwrap())
                .is_err()
        );
    }

    /// With `TMSS-W` off the same proof verifies for the public weight: no other constraint
    /// ties the weight T_ballot packs with to the census weight.
    #[test]
    fn kill_tmss_w_trace_weight_differs_from_public_verifies() {
        with_disabled(&[TMSS_W], || {
            let c = ElectionCircuit::new(fx().policy.clone()).unwrap();
            let (pkg, p) = proof_with_public_weight_below_the_trace(&c);
            c.verify(&pkg, WEIGHT, &c.encode(&p.proof).unwrap())
                .unwrap();
        });
    }

    /// The verifier computes ctx from the package (F10, F14): a proof whose nonce and package
    /// digest are another package's but whose ctx is its own satisfies every constraint, as none
    /// reads the nonce or the digest, and is still rejected for that package.
    #[test]
    fn ctx_is_recomputed_from_the_package_nonce() {
        let (pkg, w) = ballot(0, WEIGHT);
        let c = circuit();
        let (s, st) = (&c.cached, &c.cached.statement);
        let bw = BallotWitness::new(&c.params, st, &pkg, &w, WEIGHT).unwrap();
        let traces = bw
            .traces(st, &RingValues::from_os(st.tables.len()).unwrap())
            .unwrap();
        let mut other = pkg.clone();
        other.nonce[31] ^= 1;
        let own = c.instance_pvs(st, &other, WEIGHT).unwrap();
        let mut pvs = c.instance_pvs(st, &pkg, WEIGHT).unwrap();
        let tmss = st
            .tables
            .iter()
            .position(|t| matches!(t, Table::Tmss(_)))
            .unwrap();
        for i in (PV_NONCE..PV_CTX).chain(PV_PKG_DIGEST..PV_E) {
            pvs[tmss][i] = own[tmss][i];
        }
        let cfg = ProverConfig::from_os().unwrap();
        let proof = stark::prove(&cfg, &s.pd, &st.tables, &traces.0, &pvs).unwrap();
        let verify = |pvs: &[Vec<Val>]| {
            stark::verify(
                &PublicConfig::new(),
                &s.pd.common,
                &st.tables,
                &st.heights,
                &proof,
                pvs,
            )
        };
        verify(&pvs).unwrap();
        let differ: Vec<usize> = (0..own[tmss].len())
            .filter(|&i| own[tmss][i] != pvs[tmss][i])
            .collect();
        assert!(!differ.is_empty() && differ.iter().all(|i| (PV_CTX..PV_CTX + 8).contains(i)));
        let res = c.verify_statement(&other, WEIGHT, &proof);
        assert!(
            matches!(res, Err(VerifyError::Stark(StarkError::Verify(_)))),
            "{res:?}"
        );
        assert!(
            c.verify(&other, WEIGHT, &c.encode(&proof).unwrap())
                .is_err()
        );
    }

    /// A base-field LogUp `beta` (forced: a real one has probability about 2^-64) is never emitted:
    /// the prover proves again and gives up after `PROVE_ATTEMPTS`; the verifier refuses it.
    #[test]
    fn base_field_beta_is_reproved_and_refused() {
        let (pkg, w) = ballot(0, WEIGHT);
        let cfg = ProverConfig::from_os().unwrap();
        let prove = || circuit().prove(&cfg, &pkg, &w, WEIGHT);
        let (bytes, left) = with_base_field_beta(PROVE_ATTEMPTS - 1, prove);
        assert_eq!(left, 0, "the prover did not check every attempt");
        let bytes = bytes.unwrap();
        circuit().verify(&pkg, WEIGHT, &bytes).unwrap();
        let (res, left) = with_base_field_beta(1, || circuit().verify(&pkg, WEIGHT, &bytes));
        assert!(
            matches!(res, Err(VerifyError::BaseFieldChallenge)),
            "{res:?}"
        );
        assert_eq!(left, 0);
        let (res, _) = with_base_field_beta(PROVE_ATTEMPTS, prove);
        assert!(
            matches!(res, Err(ProveError::BaseFieldChallenge)),
            "{res:?}"
        );
    }

    /// AC9(a): two proofs of one witness differ in bytes and in every table's terminal.
    #[test]
    fn ac9a_every_terminal_differs_between_proofs() {
        let (pkg, w) = ballot(2, WEIGHT);
        let cfg = ProverConfig::from_os().unwrap();
        let [a, b] = [0, 1].map(|_| circuit().prove_parts(&cfg, &pkg, &w, WEIGHT).unwrap());
        let (ta, tb) = (terminals(&a.proof), terminals(&b.proof));
        assert_eq!(ta.len(), 3);
        for (i, (x, y)) in ta.iter().zip(&tb).enumerate() {
            assert!(x.is_some() && y.is_some(), "table {i} is outside the ring");
            assert_ne!(x, y, "table {i}");
        }
        let bytes = |p: &Proved| circuit().encode(&p.proof).unwrap();
        assert_ne!(bytes(&a), bytes(&b));
    }

    /// AC9(b): with the ring on, no table publishes the terminal an observer recomputes
    /// from the witness and the public challenges; with the ring off, every table does.
    #[test]
    fn ac9b_ring_masks_every_terminal() {
        let (pkg, w) = ballot(3, WEIGHT);
        let check = |c: &ElectionCircuit, masked: bool| {
            let cfg = ProverConfig::from_os().unwrap();
            let Proved { proof, traces, .. } = c.prove_parts(&cfg, &pkg, &w, WEIGHT).unwrap();
            let s = &c.cached;
            let pvs = c.instance_pvs(&s.statement, &pkg, WEIGHT).unwrap();
            let tables = &s.statement.tables;
            assert_eq!(tables.len(), 3);
            for i in 0..tables.len() {
                let unmasked = unmasked_terminal(tables, i, &traces.0, &pvs, &proof, &s.pd.common);
                assert!(unmasked.is_some(), "table {i} has no data bus");
                let published = terminals(&proof)[i];
                if masked {
                    assert_ne!(unmasked, published, "table {i}");
                } else {
                    assert_eq!(unmasked, published, "table {i}");
                }
            }
            c.verify_statement(&pkg, WEIGHT, &proof).unwrap();
        };
        check(circuit(), true);
        with_ring_disabled(|| {
            let c = ElectionCircuit::new(fx().policy.clone()).unwrap();
            check(&c, false);
        });
    }
}
