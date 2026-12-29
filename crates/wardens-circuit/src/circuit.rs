//! `ElectionCircuit`: the prover and verifier of one election's ballots. The statement, the
//! election's lattice matrix and the setup are the same for every ballot and are built once,
//! with the public config, from the policy alone.

use std::sync::Arc;

use p3_batch_stark::{BatchProof, ProverData};
use p3_field::PrimeCharacteristicRing;
use wardens_ballot::cost::OverBudget;
use wardens_ballot::params::{PROOF_SUITE, StarkElectionParams};
use wardens_ballot::public::{LayoutError, public_values};
use wardens_crypto::lattice::Matrix;
use wardens_protocol::package::{Package, PackageWitness, pkg_digest};
use wardens_protocol::tags::hash::BALLOT_HEDGE;
use zeroize::Zeroizing;

use crate::blind::{self, RingValues};
use crate::config::{Config, ConfigError, ProverConfig, PublicConfig, Val, ballot_profile};
use crate::stark::{self, StarkError};
use crate::statement::{CircuitError, Statement};
use crate::tables::{Table, fill_ring};
use crate::wire::{WireError, decode_proof_for, encode_proof};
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
    /// Proofs of a legacy suite are verified, never made.
    #[error("the election's proof suite is verification only")]
    LegacySuite,
    #[error("public values: {0}")]
    Layout(#[from] LayoutError),
    /// The policy's estimated prover memory is over the browser budget (`wardens_ballot::cost`).
    #[error(transparent)]
    Budget(#[from] OverBudget),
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
    /// Native checks and witness: weight range, ballot rules, the commitment of every warden.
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
    matrix: Arc<Matrix>,
    pub(crate) cached: Setup,
}

impl ElectionCircuit {
    /// Validates the policy, expands the election's matrix and builds the statement and its
    /// setup under the profile of the policy's suite.
    pub fn new(params: StarkElectionParams) -> Result<ElectionCircuit, CircuitError> {
        params.validate()?;
        let matrix = Arc::new(Matrix::for_election(&params.wardens.election_id)?);
        let cached = Self::setup(&params, matrix.clone())?;
        Ok(ElectionCircuit {
            params,
            matrix,
            cached,
        })
    }

    pub fn params(&self) -> &StarkElectionParams {
        &self.params
    }

    /// The election's lattice matrix (`Matrix::for_election`), which packages commit with.
    pub fn matrix(&self) -> &Arc<Matrix> {
        &self.matrix
    }

    /// Statement and setup from the policy and the matrix, public config only: T_ntt's LogUp
    /// packing budget of the layout, the bus widths and the multiplicity height bound.
    pub(crate) fn setup(
        params: &StarkElectionParams,
        matrix: Arc<Matrix>,
    ) -> Result<Setup, CircuitError> {
        let statement = Statement::new(params, matrix)?;
        let pd = stark::setup_with_budgets(
            &public_config(params)?,
            &statement.tables,
            &statement.heights,
            &budgets(&statement.tables),
        )?;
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

    /// The native checks: a current suite, package of this election and weight in
    /// `[1, max_weight]`.
    fn check(&self, pkg: &Package, weight: u64) -> Result<(), ProveError> {
        let p = &self.params;
        if p.suite() != PROOF_SUITE {
            return Err(ProveError::LegacySuite);
        }
        if pkg.election_id != p.wardens.election_id {
            return Err(ProveError::Package);
        }
        if weight == 0 || weight > p.max_weight {
            return Err(ProveError::Weight);
        }
        Ok(())
    }

    /// Witness, traces and the STARK proof of `pkg` at `weight`. Salts, random codewords and
    /// ring values are hedged with the witness (`hedge_mix`). A proof whose LogUp `beta` is in
    /// the base field is discarded and proved again with fresh ones (STATEMENT.md §BLIND).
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
        let bw = BallotWitness::new(&self.params, &self.matrix, pkg, w, weight)?;
        clock.phases.witness_ms += clock.lap();
        let pvs = self.instance_pvs(st, pkg, weight)?;
        let mix = hedge_mix(pkg, w);
        let mut traces = bw.traces(st, &RingValues::hedged(st.tables.len(), &mix)?)?;
        drop(bw);
        clock.phases.trace_ms += clock.lap();
        let mut cfg = cfg.hedged_by(&mix);
        let public = public_config(&self.params)?;
        for _ in 0..PROVE_ATTEMPTS {
            let proof = stark::prove(&cfg, &s.pd, &st.tables, &traces.0, &pvs)?;
            if blind::ring_hides(&public, &st.tables, &pvs, &proof, &s.pd.common) {
                return Ok(Proved { proof, traces });
            }
            cfg = ProverConfig::hedged(&mix)?;
            fill_ring(
                &st.tables,
                &mut traces.0,
                &RingValues::hedged(st.tables.len(), &mix)?,
            );
        }
        Err(ProveError::BaseFieldChallenge)
    }

    /// Public values of every instance: only T_prod has any, built from the package, the
    /// eligibility weight and the policy.
    pub(crate) fn instance_pvs(
        &self,
        st: &Statement,
        pkg: &Package,
        weight: u64,
    ) -> Result<Vec<Vec<Val>>, LayoutError> {
        let pv = public_values(&self.params, pkg, weight)?;
        Ok((st.tables.iter())
            .map(|t| match t {
                Table::Prod(_) => pv.iter().map(|&x| Val::from_u64(x)).collect(),
                _ => vec![],
            })
            .collect())
    }

    /// Verifies untrusted proof bytes for `pkg` and the voter's census `weight`: public values
    /// from the package, the weight and the policy, never from the proof; a weight outside
    /// `[1, max_weight]`, the size cap and strict decoding are checked before verification.
    pub fn verify(&self, pkg: &Package, weight: u64, proof: &[u8]) -> Result<(), VerifyError> {
        let st = &self.cached.statement;
        let pvs = self.instance_pvs(st, pkg, weight)?;
        let proof = decode_proof_for(proof, st.tables.len(), proof_version(&self.params))?;
        self.verify_pvs(&pvs, &proof)
    }

    /// The STARK part of `verify`. A proof whose LogUp `beta` is in the base field is refused,
    /// as the prover never emits one.
    pub(crate) fn verify_pvs(
        &self,
        pvs: &[Vec<Val>],
        proof: &BatchProof<Config>,
    ) -> Result<(), VerifyError> {
        let s = &self.cached;
        let st = &s.statement;
        // One config for both: the ring replay must follow the profile the proof was checked under.
        let public = public_config(&self.params)?;
        stark::verify(&public, &s.pd.common, &st.tables, &st.heights, proof, pvs)?;
        if !blind::ring_hides(&public, &st.tables, pvs, proof, &s.pd.common) {
            return Err(VerifyError::BaseFieldChallenge);
        }
        Ok(())
    }
}

/// The ballot proof version of the policy's suite, its first byte (`wire` asserts it).
fn proof_version(params: &StarkElectionParams) -> u8 {
    params.suite()[0]
}

/// The public config of the policy's suite; a suite without a ballot profile here fails.
pub(crate) fn public_config(params: &StarkElectionParams) -> Result<PublicConfig, CircuitError> {
    let profile = ballot_profile(proof_version(params)).ok_or(CircuitError::Suite)?;
    Ok(PublicConfig::ballot(profile))
}

/// The hedge of the ballot prover's randomness: the witness (seeds and Shamir coefficients) and
/// the package digest, so a weak or repeating RNG alone does not expose the proof's salts.
fn hedge_mix(pkg: &Package, w: &PackageWitness) -> Zeroizing<[u8; 32]> {
    let coeffs: usize = w.coeffs.iter().map(|c| c.len()).sum();
    let mut buf = Zeroizing::new(Vec::with_capacity(32 * w.seeds.len() + 8 * coeffs));
    for seed in &w.seeds {
        buf.extend_from_slice(&seed[..]);
    }
    for x in w.coeffs.iter().flat_map(|c| c.iter()) {
        buf.extend_from_slice(&x.value().to_le_bytes());
    }
    let digest = pkg_digest(&pkg.to_bytes());
    Zeroizing::new(wardens_crypto::h_secret(BALLOT_HEDGE, &[&buf, &digest]))
}

/// LogUp packing budget per table: the layout's on T_ntt, so its 256 range lookups per row share
/// fewer aux columns; the free budget elsewhere.
pub(crate) fn budgets(tables: &[Table]) -> Vec<usize> {
    (tables.iter())
        .map(|t| match t {
            Table::Ntt(a) => a.layout().pack,
            _ => 0,
        })
        .collect()
}

/// Native refusals and the base-field `beta` retry on the real statement; the cheats of every
/// group and the hiding suite are in `statement_tests`.
#[cfg(test)]
mod prover_tests {
    use std::sync::{Arc, OnceLock};

    use rand::SeedableRng;
    use rand::rngs::StdRng;
    use wardens_ballot::mode::BallotMode;
    use wardens_ballot::testing::{Fixture, fixture};

    use super::*;
    use crate::blind::with_base_field_beta;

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

    #[test]
    fn honest_proof_verifies() {
        let (pkg, w) = ballot(1, WEIGHT);
        let cfg = ProverConfig::from_os().unwrap();
        let bytes = circuit().prove(&cfg, &pkg, &w, WEIGHT).unwrap();
        circuit().verify(&pkg, WEIGHT, &bytes).unwrap();
        assert_eq!(**circuit().matrix(), *fx().matrix);
    }

    /// The prover refuses a weight outside `[1, max_weight]` and one its package was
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

    /// The recorded `0xB5` (P16x4) and `0xB6` (P64x4) proofs pass the blind-ring replay under
    /// their own profile's config, which `verify` selects from the policy's suite, and so verify.
    #[test]
    fn a_legacy_proof_verifies_through_the_ring_replay() {
        use wardens_ballot::validator::policy_of;
        use wardens_protocol::package::parse_package;
        use wardens_protocol::params::ElectionParams;

        use crate::config::LEGACY_BALLOTS;

        let recorded: [[&[u8]; 4]; 2] = [
            [
                include_bytes!("../tests/fixtures/p16x4.params"),
                include_bytes!("../tests/fixtures/p16x4.policy"),
                include_bytes!("../tests/fixtures/p16x4.package"),
                include_bytes!("../tests/fixtures/p16x4.proof"),
            ],
            [
                include_bytes!("../tests/fixtures/b6c6.params"),
                include_bytes!("../tests/fixtures/b6c6.policy"),
                include_bytes!("../tests/fixtures/b6c6.package"),
                include_bytes!("../tests/fixtures/b6c6.proof"),
            ],
        ];
        for ([params, policy, package, bytes], legacy) in recorded.into_iter().zip(LEGACY_BALLOTS) {
            let params = ElectionParams::decode_canonical(params).unwrap();
            let policy = policy_of(&params, policy).unwrap();
            let pkg = parse_package(&params, package).unwrap();
            let c = ElectionCircuit::new(policy).unwrap();
            let public = public_config(c.params()).unwrap();
            assert_eq!(public.profile(), legacy.fri);
            let (st, common) = (&c.cached.statement, &c.cached.pd.common);
            let pvs = c.instance_pvs(st, &pkg, 1).unwrap();
            let proof = decode_proof_for(bytes, st.tables.len(), legacy.version).unwrap();
            assert!(blind::ring_hides(&public, &st.tables, &pvs, &proof, common));
            c.verify(&pkg, 1, bytes).unwrap();
        }
    }

    /// A base-field LogUp `beta` (forced: a real one has probability about 2^-64) is never emitted:
    /// the prover proves again with fresh salts and ring pairs and gives up after
    /// `PROVE_ATTEMPTS`; the verifier refuses it.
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
}
