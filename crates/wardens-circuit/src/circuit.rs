//! `ElectionCircuit`: the prover and verifier of one election's ballots. At L0 the
//! statement and its setup are the same for every ballot and are built once, with the public
//! config, from the policy alone.

use std::sync::Arc;

use ballot::cspvk::CspVk;
use ballot::keccak_ref::Sponge;
use ballot::mldsa_ref::{
    C_TILDE_LEN, MldsaError, MldsaWitness, credential_message, verify_with_witness, w1_encode,
};
use ballot::params::{Level, StarkElectionParams};
use ballot::public::{LayoutError, public_values};
use csp::{Credential, credential_digest};
use p3_batch_stark::{BatchProof, ProverData};
use p3_field::PrimeCharacteristicRing;
use wardens_protocol::package::{Package, PackageWitness};

use crate::blind::{self, RingValues};
use crate::config::{Config, ConfigError, ProverConfig, PublicConfig, Val};
use crate::stark::{self, StarkError};
use crate::statement::{CircuitError, LevelExtras, Statement, extras_len, per_election};
use crate::tables::{Table, fill_ring};
use crate::wire::{WireError, decode_proof, encode_proof};
use crate::witness::{BallotWitness, Traces, WitnessError};

/// Why no proof was produced. Carries no witness data.
#[derive(Debug, thiserror::Error)]
pub enum ProveError {
    #[error("credential: {0}")]
    Credential(csp::VerifyError),
    #[error("credential weight above the policy's max_weight")]
    Weight,
    #[error("credential signature: {0}")]
    Mldsa(MldsaError),
    /// SampleInBall needs a second squeeze block (honest probability about 2^-140); the
    /// statement fixes one block, so this credential cannot be proved.
    #[error("credential challenge needs more than one sampleinball squeeze block")]
    Exhausted,
    #[error("package is for another election or voter")]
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
    #[error("public c_tilde is not the challenge of the credential digest and w1")]
    Challenge,
    #[error("lookup challenge in the base field: the blind ring would not hide the terminals")]
    BaseFieldChallenge,
}

/// Proofs drawn before giving up on a base-field LogUp `beta` (STATEMENT.md §BLIND).
const PROVE_ATTEMPTS: usize = 3;

/// A proof with its secret, ring-filled traces (zeroed on drop) and its public extras.
pub(crate) struct Proved {
    pub proof: BatchProof<Config>,
    pub traces: Traces,
    pub extras: Option<LevelExtras>,
}

/// A statement with its setup: built once per election at L0, per ballot at L1/L2.
pub(crate) struct Setup {
    pub statement: Statement,
    pub pd: ProverData<Config>,
}

/// Milliseconds of each phase of one [`ElectionCircuit::prove_timed`] call.
#[derive(Clone, Copy, Debug, Default)]
pub struct ProvePhases {
    /// Native checks and witness: credential, ML-DSA witness, package opening, TMSS schedule.
    pub witness_ms: f64,
    /// Per-ballot statement and setup; zero at L0, whose setup is per election.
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

/// What the native credential checks hand to the prover.
struct Checked {
    weight: u64,
    mldsa: Option<Box<MldsaWitness>>,
    extras: Option<LevelExtras>,
}

pub struct ElectionCircuit {
    params: StarkElectionParams,
    vk: Arc<CspVk>,
    cached: Option<Setup>,
}

impl ElectionCircuit {
    /// Validates the policy, derives the CSP verifier constants and, at L0, builds the
    /// statement and its setup.
    pub fn new(params: StarkElectionParams) -> Result<ElectionCircuit, CircuitError> {
        params.validate()?;
        let vk = Arc::new(CspVk::new(&params.csp_pk)?);
        let mut c = ElectionCircuit {
            params,
            vk,
            cached: None,
        };
        if per_election(c.params.level) {
            c.cached = Some(c.setup(None)?);
        }
        Ok(c)
    }

    pub fn params(&self) -> &StarkElectionParams {
        &self.params
    }

    /// The CSP verification key of the credential tables.
    pub fn vk(&self) -> &Arc<CspVk> {
        &self.vk
    }

    /// Statement and setup from the policy and the ballot's public extras, public config only.
    pub(crate) fn setup(&self, extras: Option<&LevelExtras>) -> Result<Setup, CircuitError> {
        let statement = Statement::new(&self.params, &self.vk, extras)?;
        let pd = stark::setup(&PublicConfig::new(), &statement.tables, &statement.heights)?;
        Ok(Setup { statement, pd })
    }

    /// Proves `pkg` from its witness and the voter's credential: checks everything natively
    /// first, fills the blind ring from OS entropy, proves with `cfg` and encodes the proof.
    pub fn prove(
        &self,
        cfg: &ProverConfig,
        pkg: &Package,
        w: &PackageWitness,
        cred: &Credential,
    ) -> Result<Vec<u8>, ProveError> {
        self.prove_timed(cfg, pkg, w, cred, &no_clock)
            .map(|(proof, _)| proof)
    }

    /// [`prove`](Self::prove) with the time of each phase, read from `now` in milliseconds from
    /// any origin; the caller brings the clock because `std::time::Instant` panics on wasm32.
    pub fn prove_timed(
        &self,
        cfg: &ProverConfig,
        pkg: &Package,
        w: &PackageWitness,
        cred: &Credential,
        now: &dyn Fn() -> f64,
    ) -> Result<(Vec<u8>, ProvePhases), ProveError> {
        let mut clock = Clock::new(now);
        let checked = self.check(pkg, cred)?;
        clock.phases.witness_ms += clock.lap();
        let Proved {
            proof,
            traces,
            extras,
        } = self.prove_checked(cfg, pkg, w, checked, &mut clock)?;
        drop(traces);
        let bytes = self.encode(&proof, extras.as_ref())?;
        clock.phases.prove_ms += clock.lap();
        Ok((bytes, clock.phases))
    }

    pub(crate) fn encode(
        &self,
        proof: &BatchProof<Config>,
        extras: Option<&LevelExtras>,
    ) -> Result<Vec<u8>, ProveError> {
        let extras = (extras.map(|x| x.encode(self.params.level)))
            .map(|x| x.ok_or(CircuitError::Extras))
            .transpose()?;
        Ok(encode_proof(proof, extras.as_deref())?)
    }

    #[cfg(test)]
    pub(crate) fn prove_parts(
        &self,
        cfg: &ProverConfig,
        pkg: &Package,
        w: &PackageWitness,
        cred: &Credential,
    ) -> Result<Proved, ProveError> {
        let checked = self.check(pkg, cred)?;
        self.prove_checked(cfg, pkg, w, checked, &mut Clock::new(&no_clock))
    }

    /// The native checks: package of this election, credential of this voter within
    /// `max_weight`, and the ML-DSA witness of its signature.
    fn check(&self, pkg: &Package, cred: &Credential) -> Result<Checked, ProveError> {
        let p = &self.params;
        if pkg.election_id != p.wardens.election_id {
            return Err(ProveError::Package);
        }
        let weight = cred
            .verify(&p.csp_pk, &pkg.election_id, &pkg.voter_id)
            .map_err(ProveError::Credential)?;
        if weight > p.max_weight {
            return Err(ProveError::Weight);
        }
        let digest = credential_digest(&pkg.election_id, &pkg.voter_id, weight);
        let mldsa = verify_with_witness(&self.vk, &credential_message(&digest), &cred.signature)
            .map_err(|e| match e {
                MldsaError::Exhausted => ProveError::Exhausted,
                e => ProveError::Mldsa(e),
            })?;
        let extras = LevelExtras::from_witness(p.level, &mldsa, weight);
        Ok(Checked {
            weight,
            mldsa: Some(Box::new(mldsa)),
            extras,
        })
    }

    /// Proves witnesses without the native checks, to show that the STARK alone rejects.
    #[cfg(test)]
    pub(crate) fn prove_witness(
        &self,
        cfg: &ProverConfig,
        pkg: &Package,
        w: &PackageWitness,
        weight: u64,
        mldsa: Option<Box<MldsaWitness>>,
        extras: Option<LevelExtras>,
    ) -> Result<Proved, ProveError> {
        let checked = Checked {
            weight,
            mldsa,
            extras,
        };
        self.prove_checked(cfg, pkg, w, checked, &mut Clock::new(&no_clock))
    }

    /// Setup (per ballot at L1/L2), witness, traces and the STARK proof of `checked`. A proof
    /// whose LogUp `beta` is in the base field is discarded and proved again with fresh salts
    /// and ring values (STATEMENT.md §BLIND).
    fn prove_checked(
        &self,
        cfg: &ProverConfig,
        pkg: &Package,
        w: &PackageWitness,
        checked: Checked,
        clock: &mut Clock,
    ) -> Result<Proved, ProveError> {
        let Checked {
            weight,
            mldsa,
            extras,
        } = checked;
        let owned;
        let s = match &self.cached {
            Some(s) => s,
            None => {
                owned = self.setup(extras.as_ref())?;
                &owned
            }
        };
        let st = &s.statement;
        clock.phases.setup_ms += clock.lap();
        let mut bw = BallotWitness::new(&self.params, st, pkg, w, weight)?;
        if let Some(m) = mldsa {
            bw = bw.with_credential(m);
        }
        clock.phases.witness_ms += clock.lap();
        let pvs = self.instance_pvs(st, pkg, extras.as_ref())?;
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
                return Ok(Proved {
                    proof,
                    traces,
                    extras,
                });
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
    /// policy and, at L2, the public weight (F6).
    fn instance_pvs(
        &self,
        st: &Statement,
        pkg: &Package,
        extras: Option<&LevelExtras>,
    ) -> Result<Vec<Vec<Val>>, LayoutError> {
        let pv = public_values(&self.params, pkg, extras.and_then(|x| x.weight))?;
        Ok((st.tables.iter())
            .map(|t| match t {
                Table::Tmss(_) => pv.iter().map(|&x| Val::from_u64(x)).collect(),
                _ => vec![],
            })
            .collect())
    }

    /// Verifies untrusted proof bytes for `pkg`: public values from the package and the policy,
    /// never from the proof; size cap and strict decoding before verification. At L2 the
    /// extras are checked natively against the CSP key before the per-ballot setup; at L1 the
    /// STARK itself derives `c_tilde` from the digest and `w1`.
    pub fn verify(&self, pkg: &Package, proof: &[u8]) -> Result<(), VerifyError> {
        let level = self.params.level;
        let (proof, extras) = decode_proof(proof, extras_len(level))?;
        let extras = (extras_len(level).is_some())
            .then(|| LevelExtras::decode(level, &extras))
            .transpose()?;
        if let Some(x) = extras.as_ref().filter(|_| level == Level::L2) {
            self.check_challenge(pkg, x)?;
        }
        self.verify_statement(pkg, &proof, extras.as_ref())
    }

    /// L2: `c_tilde = SHAKE256(μ || w1Encode(w1), 48)`, `μ = SHAKE256(tr || 0 || 0 || M, 64)`,
    /// with `tr` from the trusted CSP key and `M` from the credential digest of the package's
    /// eid and voter_id and the public weight. The STARK proves `w1` from `c = SampleInBall(c_tilde)`.
    fn check_challenge(&self, pkg: &Package, x: &LevelExtras) -> Result<(), VerifyError> {
        let (Some(c_tilde), Some(w1), Some(weight)) = (&x.c_tilde, &x.w1, x.weight) else {
            return Err(CircuitError::Extras.into());
        };
        if pkg.election_id != self.params.wardens.election_id {
            return Err(LayoutError::WrongElection.into());
        }
        let digest = credential_digest(&pkg.election_id, &pkg.voter_id, weight);
        let mut xof = Sponge::shake256();
        xof.absorb(&self.vk.tr);
        xof.absorb(&[0, 0]);
        xof.absorb(&credential_message(&digest));
        let mut mu = [0u8; 64];
        xof.squeeze(&mut mu);
        let mut xof = Sponge::shake256();
        xof.absorb(&mu);
        xof.absorb(&w1_encode(w1));
        let mut ct = [0u8; C_TILDE_LEN];
        xof.squeeze(&mut ct);
        if ct != *c_tilde {
            return Err(VerifyError::Challenge);
        }
        Ok(())
    }

    /// The STARK part of `verify`, with the statement rebuilt from the policy and the extras. A
    /// proof whose LogUp `beta` is in the base field is refused, as the prover never emits one.
    pub(crate) fn verify_statement(
        &self,
        pkg: &Package,
        proof: &BatchProof<Config>,
        extras: Option<&LevelExtras>,
    ) -> Result<(), VerifyError> {
        let owned;
        let s = match &self.cached {
            Some(s) => s,
            None => {
                owned = self.setup(extras)?;
                &owned
            }
        };
        let st = &s.statement;
        let pvs = self.instance_pvs(st, pkg, extras)?;
        stark::verify(
            &PublicConfig::new(),
            &s.pd.common,
            &st.tables,
            &st.heights,
            proof,
            &pvs,
        )?;
        if !blind::ring_hides(&st.tables, &pvs, proof, &s.pd.common) {
            return Err(VerifyError::BaseFieldChallenge);
        }
        Ok(())
    }
}

/// L2 paths with the native checks bypassed (`prove_witness`, `verify_statement`), to show what
/// the STARK alone rejects and what only the native `c_tilde` check does.
#[cfg(test)]
mod l2_tests {
    use std::sync::{Arc, OnceLock};

    use ballot::mode::BallotMode;
    use ballot::testing::{Fixture, fixture};
    use csp::{Allowlist, CspSigningKey, Issuer, MemoryStore};
    use rand::SeedableRng;
    use rand::rngs::StdRng;

    use super::*;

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

    struct L2 {
        f: Arc<Fixture>,
        c: ElectionCircuit,
    }

    fn l2() -> &'static L2 {
        static L2: OnceLock<L2> = OnceLock::new();
        L2.get_or_init(|| {
            let f = fixture(3, 2, mode(), 10, 4, Level::L2, 21);
            let c = ElectionCircuit::new(f.policy.clone()).unwrap();
            L2 { f, c }
        })
    }

    fn ballot(voter: usize, weight: u64) -> (Package, PackageWitness) {
        let (_, pkg, w) = l2()
            .f
            .ballot(voter, &VOTES, weight, &mut StdRng::seed_from_u64(5));
        (pkg, w)
    }

    /// The witness of `cred`'s signature under `vk`, for the message of `(voter_id, weight)`.
    fn mldsa(vk: &CspVk, pkg: &Package, weight: u64, cred: &Credential) -> Box<MldsaWitness> {
        let digest = credential_digest(&pkg.election_id, &pkg.voter_id, weight);
        Box::new(verify_with_witness(vk, &credential_message(&digest), &cred.signature).unwrap())
    }

    /// Proves the given witnesses without the native checks; returns the proof and its extras.
    fn forge(
        pkg: &Package,
        w: &PackageWitness,
        ballot_weight: u64,
        m: Box<MldsaWitness>,
        extras_weight: u64,
    ) -> (BatchProof<Config>, LevelExtras) {
        let x = LevelExtras::from_witness(Level::L2, &m, extras_weight).unwrap();
        let cfg = ProverConfig::from_os().unwrap();
        let p = l2()
            .c
            .prove_witness(&cfg, pkg, w, ballot_weight, Some(m), Some(x))
            .unwrap();
        (p.proof, p.extras.unwrap())
    }

    fn full_verify(
        pkg: &Package,
        proof: &BatchProof<Config>,
        x: &LevelExtras,
    ) -> Result<(), VerifyError> {
        let bytes = l2().c.encode(proof, Some(x)).unwrap();
        l2().c.verify(pkg, &bytes)
    }

    #[test]
    fn l2_honest_proof_verifies_and_extras_round_trip() {
        let (pkg, w) = ballot(0, WEIGHT);
        let cred = l2().f.credential(0, WEIGHT);
        let cfg = ProverConfig::from_os().unwrap();
        let bytes = l2().c.prove(&cfg, &pkg, &w, &cred).unwrap();
        l2().c.verify(&pkg, &bytes).unwrap();
        let (_, extras) = decode_proof(&bytes, extras_len(Level::L2)).unwrap();
        let x = LevelExtras::decode(Level::L2, &extras).unwrap();
        assert_eq!(x.encode(Level::L2).unwrap(), extras);
        assert_eq!(x.weight, Some(WEIGHT));
    }

    #[test]
    fn l2_signature_under_another_csp_key() {
        let (pkg, w) = ballot(0, WEIGHT);
        let eid = pkg.election_id;
        let other = Issuer::new(CspSigningKey::from_seed(&[0x42; 32]), MemoryStore::new());
        let allow = Allowlist::from_csv(eid, &format!("x,{WEIGHT}\n")).unwrap();
        let cred = other
            .issue(&allow, &eid, &"x".to_string(), &pkg.voter_id)
            .unwrap();
        let vk = CspVk::new(&other.public_key()).unwrap();
        let (proof, x) = forge(&pkg, &w, WEIGHT, mldsa(&vk, &pkg, WEIGHT, &cred), WEIGHT);
        // The election key's tr gives another μ, and its Â, T̂ another identity.
        let res = full_verify(&pkg, &proof, &x);
        assert!(matches!(res, Err(VerifyError::Challenge)), "{res:?}");
        let res = l2().c.verify_statement(&pkg, &proof, Some(&x));
        assert!(matches!(res, Err(VerifyError::Stark(_))), "{res:?}");
    }

    #[test]
    fn l2_credential_for_another_weight() {
        // Lanes packed with weight 4, credential for weight 3.
        let (pkg, w) = ballot(0, WEIGHT + 1);
        let cred = l2().f.credential(0, WEIGHT);
        let m = || mldsa(l2().c.vk(), &pkg, WEIGHT, &cred);
        // Public weight of the credential: the signature checks, TMSS-WPV does not.
        let (proof, x) = forge(&pkg, &w, WEIGHT + 1, m(), WEIGHT);
        let res = full_verify(&pkg, &proof, &x);
        assert!(matches!(res, Err(VerifyError::Stark(_))), "{res:?}");
        // Public weight of the ballot: the signature does not check.
        let (proof, x) = forge(&pkg, &w, WEIGHT + 1, m(), WEIGHT + 1);
        let res = full_verify(&pkg, &proof, &x);
        assert!(matches!(res, Err(VerifyError::Challenge)), "{res:?}");
    }

    /// At L2 only the native check ties the signature to `voter_id`: the STARK proves `w1`
    /// from the public `c_tilde`, and `c_tilde` is checked against the package's digest.
    #[test]
    fn l2_credential_of_another_voter() {
        let (pkg, w) = ballot(0, WEIGHT);
        let cred = l2().f.credential(1, WEIGHT);
        let (_, pkg1, _) = l2()
            .f
            .ballot(1, &VOTES, WEIGHT, &mut StdRng::seed_from_u64(5));
        let (proof, x) = forge(
            &pkg,
            &w,
            WEIGHT,
            mldsa(l2().c.vk(), &pkg1, WEIGHT, &cred),
            WEIGHT,
        );
        let res = full_verify(&pkg, &proof, &x);
        assert!(matches!(res, Err(VerifyError::Challenge)), "{res:?}");
    }

    /// Changed public extras are rejected by the STARK itself (PubC, PubW1, TMSS-WPV), not
    /// only by the native `c_tilde` check.
    #[test]
    fn l2_changed_public_extras_fail_the_stark() {
        let (pkg, w) = ballot(2, WEIGHT);
        let cred = l2().f.credential(2, WEIGHT);
        let (proof, x) = forge(
            &pkg,
            &w,
            WEIGHT,
            mldsa(l2().c.vk(), &pkg, WEIGHT, &cred),
            WEIGHT,
        );
        l2().c.verify_statement(&pkg, &proof, Some(&x)).unwrap();
        let mut edits = [x.clone(), x.clone(), x.clone()];
        if let Some(w1) = edits[0].w1.as_mut() {
            w1[3][100] ^= 1;
        }
        if let Some(ct) = edits[1].c_tilde.as_mut() {
            ct[0] ^= 1;
        }
        edits[2].weight = Some(WEIGHT + 1);
        for (n, e) in edits.iter().enumerate() {
            let res = l2().c.verify_statement(&pkg, &proof, Some(e));
            assert!(
                matches!(res, Err(VerifyError::Stark(_))),
                "edit {n}: {res:?}"
            );
            let res = full_verify(&pkg, &proof, e);
            assert!(
                matches!(res, Err(VerifyError::Challenge)),
                "edit {n}: {res:?}"
            );
        }
    }
}

/// L1 paths with the native checks bypassed: the weight is private, so only the STARK ties the
/// ballot's weight to the credential (F9).
#[cfg(test)]
mod l1_tests {
    use std::sync::{Arc, OnceLock};

    use ballot::mode::BallotMode;
    use ballot::testing::{Fixture, fixture};
    use rand::SeedableRng;
    use rand::rngs::StdRng;

    use super::*;
    use crate::tables::pubdata::w1_limbs;
    use crate::tables::sponge::testkit::c_tilde_of;
    use crate::tables::sponge::{PERMS_L1, absorb};

    const VOTES: [u64; 4] = [3, 0, 2, 1];
    const WEIGHT: u64 = 3;

    struct L1 {
        f: Arc<Fixture>,
        c: ElectionCircuit,
    }

    fn l1() -> &'static L1 {
        static L1: OnceLock<L1> = OnceLock::new();
        L1.get_or_init(|| {
            let mode = BallotMode {
                num_fields: 4,
                min_value: 0,
                max_value: 3,
                unique_values: false,
                cost_exponent: 1,
                max_value_sum: 12,
                min_value_sum: 0,
                cost_from_weight: false,
                weighted: true,
            };
            let f = fixture(3, 2, mode, 10, 4, Level::L1, 22);
            let c = ElectionCircuit::new(f.policy.clone()).unwrap();
            L1 { f, c }
        })
    }

    fn ballot(voter: usize, weight: u64) -> (Package, PackageWitness) {
        let (_, pkg, w) = l1()
            .f
            .ballot(voter, &VOTES, weight, &mut StdRng::seed_from_u64(7));
        (pkg, w)
    }

    fn assert_bus_rejects(res: Result<(), VerifyError>) {
        match res {
            Err(VerifyError::Stark(StarkError::Verify(e))) => assert!(e.contains("Lookup"), "{e}"),
            other => panic!("not rejected by a bus: {other:?}"),
        }
    }

    #[test]
    fn l1_honest_proof_publishes_only_c_tilde() {
        let (pkg, w) = ballot(1, WEIGHT);
        let cred = l1().f.credential(1, WEIGHT);
        let cfg = ProverConfig::from_os().unwrap();
        let bytes = l1().c.prove(&cfg, &pkg, &w, &cred).unwrap();
        l1().c.verify(&pkg, &bytes).unwrap();
        let (_, extras) = decode_proof(&bytes, extras_len(Level::L1)).unwrap();
        let vk = l1().c.vk();
        let digest = credential_digest(&pkg.election_id, &pkg.voter_id, WEIGHT);
        let m = verify_with_witness(vk, &credential_message(&digest), &cred.signature).unwrap();
        assert_eq!(extras, m.c_tilde);
    }

    /// F9: ballot tables for weight `w + 1`, credential and T_poly for `w`, the sponge honest on
    /// the digest of `w + 1`. Its challenge is not the credential's (`ctilde`); publishing it
    /// instead gives another `c` than T_poly's (`c_coef`).
    #[test]
    fn neg_dig_send_other_weight_l1() {
        let (pkg, w) = ballot(0, WEIGHT + 1);
        let cred = l1().f.credential(0, WEIGHT);
        let vk = l1().c.vk();
        let digest = credential_digest(&pkg.election_id, &pkg.voter_id, WEIGHT + 1);
        let forged = || {
            let own = credential_digest(&pkg.election_id, &pkg.voter_id, WEIGHT);
            let mut m =
                verify_with_witness(vk, &credential_message(&own), &cred.signature).unwrap();
            m.keccak_inputs = absorb(PERMS_L1, &vk.tr, &digest, &w1_limbs(&m.w1)[..], |_, _| {});
            Box::new(m)
        };
        let m = forged();
        let real = LevelExtras::from_witness(Level::L1, &m, WEIGHT).unwrap();
        let sponge = LevelExtras {
            c_tilde: Some(c_tilde_of(&m.keccak_inputs)),
            ..LevelExtras::default()
        };
        assert_ne!(real, sponge);
        drop(m);
        let cfg = ProverConfig::from_os().unwrap();
        for x in [real, sponge] {
            let p = (l1().c)
                .prove_witness(&cfg, &pkg, &w, WEIGHT + 1, Some(forged()), Some(x.clone()))
                .unwrap();
            assert_bus_rejects(l1().c.verify_statement(&pkg, &p.proof, Some(&x)));
            let bytes = l1().c.encode(&p.proof, Some(&x)).unwrap();
            assert_bus_rejects(l1().c.verify(&pkg, &bytes));
        }
    }
}

/// L0 (nothing of the credential public): the prover's paths with the native checks bypassed,
/// and AC9 on every table of the L0 batch (F13: unit tests, they need the secret traces).
#[cfg(test)]
mod l0_tests {
    use std::sync::{Arc, OnceLock};

    use ballot::keccak_ref::keccak_f1600;
    use ballot::mldsa_ref::{SIB_BLOCK, SibTrace, sample_in_ball_block};
    use ballot::mode::BallotMode;
    use ballot::testing::{Fixture, fixture};
    use rand::SeedableRng;
    use rand::rngs::StdRng;

    use super::*;
    use crate::blind::{unmasked_terminal, with_base_field_beta, with_ring_disabled};
    use crate::tables::pubdata::w1_limbs;
    use crate::tables::sponge::{PERMS_L0, absorb};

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
        F.get_or_init(|| fixture(3, 2, mode(), 10, 4, Level::L0, 23))
    }

    fn l0() -> &'static ElectionCircuit {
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
    fn l0_honest_proof_has_no_public_extras() {
        let (pkg, w) = ballot(1, WEIGHT);
        let cfg = ProverConfig::from_os().unwrap();
        let bytes = l0()
            .prove(&cfg, &pkg, &w, &fx().credential(1, WEIGHT))
            .unwrap();
        l0().verify(&pkg, &bytes).unwrap();
        let (_, extras) = decode_proof(&bytes, None).unwrap();
        assert!(extras.is_empty());
        let st = &l0().cached.as_ref().unwrap().statement;
        assert_eq!(st.tables.len(), 7);
        assert!(matches!(st.tables[5], Table::Sib(_)));
    }

    /// F9: ballot tables for weight `w + 1`, credential and T_poly for `w`, T_sponge and T_sib
    /// honest on the digest of `w + 1`: T_sib's `c` is not the one T_poly verifies (`c_coef`).
    #[test]
    fn neg_dig_send_other_weight_l0() {
        let (pkg, w) = ballot(0, WEIGHT + 1);
        let cred = fx().credential(0, WEIGHT);
        let vk = l0().vk();
        let own = credential_digest(&pkg.election_id, &pkg.voter_id, WEIGHT);
        let mut m = verify_with_witness(vk, &credential_message(&own), &cred.signature).unwrap();
        let digest = credential_digest(&pkg.election_id, &pkg.voter_id, WEIGHT + 1);
        m.keccak_inputs = absorb(PERMS_L0, &vk.tr, &digest, &w1_limbs(&m.w1)[..], |_, _| {});
        let mut out = m.keccak_inputs[PERMS_L0 - 1];
        keccak_f1600(&mut out);
        let mut squeeze = [0u8; SIB_BLOCK];
        for (dst, src) in squeeze
            .iter_mut()
            .zip(out.iter().flat_map(|l| l.to_le_bytes()))
        {
            *dst = src;
        }
        let (c, accepts) = sample_in_ball_block(&squeeze).unwrap();
        assert_ne!(c, m.c);
        m.sib = SibTrace { squeeze, accepts };
        let cfg = ProverConfig::from_os().unwrap();
        let p = (l0().prove_witness(&cfg, &pkg, &w, WEIGHT + 1, Some(Box::new(m)), None)).unwrap();
        match l0().verify_statement(&pkg, &p.proof, None) {
            Err(VerifyError::Stark(StarkError::Verify(e))) => assert!(e.contains("Lookup"), "{e}"),
            other => panic!("not rejected by a bus: {other:?}"),
        }
        let bytes = l0().encode(&p.proof, None).unwrap();
        assert!(l0().verify(&pkg, &bytes).is_err());
    }

    /// A base-field LogUp `beta` (forced: a real one has probability about 2^-64) is never emitted:
    /// the prover proves again and gives up after `PROVE_ATTEMPTS`; the verifier refuses it.
    #[test]
    fn base_field_beta_is_reproved_and_refused() {
        let (pkg, w) = ballot(0, WEIGHT);
        let cred = fx().credential(0, WEIGHT);
        let cfg = ProverConfig::from_os().unwrap();
        let prove = || l0().prove(&cfg, &pkg, &w, &cred);
        let (bytes, left) = with_base_field_beta(PROVE_ATTEMPTS - 1, prove);
        assert_eq!(left, 0, "the prover did not check every attempt");
        let bytes = bytes.unwrap();
        l0().verify(&pkg, &bytes).unwrap();
        let (res, left) = with_base_field_beta(1, || l0().verify(&pkg, &bytes));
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

    /// AC9(a) at L0: two proofs of one witness differ in bytes and in every table's terminal.
    #[test]
    fn ac9a_l0_every_terminal_differs_between_proofs() {
        let (pkg, w) = ballot(2, WEIGHT);
        let cred = fx().credential(2, WEIGHT);
        let cfg = ProverConfig::from_os().unwrap();
        let [a, b] = [0, 1].map(|_| l0().prove_parts(&cfg, &pkg, &w, &cred).unwrap());
        let (ta, tb) = (terminals(&a.proof), terminals(&b.proof));
        assert_eq!(ta.len(), 7);
        for (i, (x, y)) in ta.iter().zip(&tb).enumerate() {
            assert!(x.is_some() && y.is_some(), "table {i} is outside the ring");
            assert_ne!(x, y, "table {i}");
        }
        let bytes = |p: &Proved| l0().encode(&p.proof, None).unwrap();
        assert_ne!(bytes(&a), bytes(&b));
    }

    /// AC9(b) at L0: with the ring on, no table publishes the terminal an observer recomputes
    /// from the witness and the public challenges; with the ring off, every table does.
    #[test]
    fn ac9b_l0_ring_masks_every_terminal() {
        let (pkg, w) = ballot(3, WEIGHT);
        let cred = fx().credential(3, WEIGHT);
        let check = |c: &ElectionCircuit, masked: bool| {
            let cfg = ProverConfig::from_os().unwrap();
            let Proved { proof, traces, .. } = c.prove_parts(&cfg, &pkg, &w, &cred).unwrap();
            let s = c.cached.as_ref().unwrap();
            let pvs = c.instance_pvs(&s.statement, &pkg, None).unwrap();
            let tables = &s.statement.tables;
            assert_eq!(tables.len(), 7);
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
            c.verify_statement(&pkg, &proof, None).unwrap();
        };
        check(l0(), true);
        with_ring_disabled(|| {
            let c = ElectionCircuit::new(fx().policy.clone()).unwrap();
            check(&c, false);
        });
    }
}
