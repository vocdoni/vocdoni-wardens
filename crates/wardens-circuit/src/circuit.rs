//! `ElectionCircuit`: the prover and verifier of one election's ballots. The statement and its
//! setup are the same for every ballot and are built once, with the public config, from the
//! policy alone.

use std::sync::Arc;

use ballot::cspvk::CspVk;
use ballot::handle::handle;
use ballot::mldsa_ref::{MldsaError, MldsaWitness, credential_message, verify_with_witness};
use ballot::params::StarkElectionParams;
use ballot::public::{LayoutError, public_values};
use ballot::witness::VoterWitness;
use csp::Credential;
use p3_batch_stark::{BatchProof, ProverData};
use p3_field::PrimeCharacteristicRing;
use wardens_protocol::package::Package;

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
    /// The enrolment secret and rho do not give the package's handle.
    #[error("package handle is not the voter's")]
    Handle,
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
    /// Native checks and witness: credential, ML-DSA witness, package opening, TMSS schedule.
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

/// What the native credential checks hand to the prover.
struct Checked {
    weight: u64,
    mldsa: Option<Box<MldsaWitness>>,
}

pub struct ElectionCircuit {
    params: StarkElectionParams,
    vk: Arc<CspVk>,
    cached: Setup,
}

impl ElectionCircuit {
    /// Validates the policy, derives the CSP verifier constants and builds the statement and
    /// its setup.
    pub fn new(params: StarkElectionParams) -> Result<ElectionCircuit, CircuitError> {
        params.validate()?;
        let vk = Arc::new(CspVk::new(&params.csp_pk)?);
        let cached = Self::setup(&params, &vk)?;
        Ok(ElectionCircuit { params, vk, cached })
    }

    pub fn params(&self) -> &StarkElectionParams {
        &self.params
    }

    /// The CSP verification key of the credential tables.
    pub fn vk(&self) -> &Arc<CspVk> {
        &self.vk
    }

    /// Statement and setup from the policy alone, public config only.
    fn setup(params: &StarkElectionParams, vk: &Arc<CspVk>) -> Result<Setup, CircuitError> {
        let statement = Statement::new(params, vk)?;
        let pd = stark::setup(&PublicConfig::new(), &statement.tables, &statement.heights)?;
        Ok(Setup { statement, pd })
    }

    /// Proves `pkg` from its witness and the voter's credential: checks everything natively
    /// first, fills the blind ring from OS entropy, proves with `cfg` and encodes the proof.
    pub fn prove(
        &self,
        cfg: &ProverConfig,
        pkg: &Package,
        w: &VoterWitness,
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
        w: &VoterWitness,
        cred: &Credential,
        now: &dyn Fn() -> f64,
    ) -> Result<(Vec<u8>, ProvePhases), ProveError> {
        let mut clock = Clock::new(now);
        let checked = self.check(pkg, w, cred)?;
        clock.phases.witness_ms += clock.lap();
        let Proved { proof, traces } = self.prove_checked(cfg, pkg, w, checked, &mut clock)?;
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
        w: &VoterWitness,
        cred: &Credential,
    ) -> Result<Proved, ProveError> {
        let checked = self.check(pkg, w, cred)?;
        self.prove_checked(cfg, pkg, w, checked, &mut Clock::new(&no_clock))
    }

    /// The native checks: package of this election whose handle the enrolment secret and rho
    /// give, credential of the secret's voter_id within `max_weight`, and the ML-DSA witness of
    /// its signature.
    fn check(
        &self,
        pkg: &Package,
        w: &VoterWitness,
        cred: &Credential,
    ) -> Result<Checked, ProveError> {
        let p = &self.params;
        let eid = &p.wardens.election_id;
        if pkg.election_id != *eid {
            return Err(ProveError::Package);
        }
        let vid = w.handle.voter_id();
        if handle(eid, &vid, &w.handle.rho) != pkg.voter_id {
            return Err(ProveError::Handle);
        }
        let weight = cred
            .verify(&p.csp_pk, eid, &vid)
            .map_err(ProveError::Credential)?;
        if weight > p.max_weight {
            return Err(ProveError::Weight);
        }
        let msg = credential_message(eid, &vid, weight);
        let mldsa = verify_with_witness(&self.vk, &msg, &cred.signature).map_err(|e| match e {
            MldsaError::Exhausted => ProveError::Exhausted,
            e => ProveError::Mldsa(e),
        })?;
        Ok(Checked {
            weight,
            mldsa: Some(Box::new(mldsa)),
        })
    }

    /// Proves witnesses without the native checks, to show that the STARK alone rejects.
    #[cfg(test)]
    pub(crate) fn prove_witness(
        &self,
        cfg: &ProverConfig,
        pkg: &Package,
        w: &VoterWitness,
        weight: u64,
        mldsa: Option<Box<MldsaWitness>>,
    ) -> Result<Proved, ProveError> {
        let checked = Checked { weight, mldsa };
        self.prove_checked(cfg, pkg, w, checked, &mut Clock::new(&no_clock))
    }

    /// Witness, traces and the STARK proof of `checked`. A proof
    /// whose LogUp `beta` is in the base field is discarded and proved again with fresh salts
    /// and ring values (STATEMENT.md §BLIND).
    fn prove_checked(
        &self,
        cfg: &ProverConfig,
        pkg: &Package,
        w: &VoterWitness,
        checked: Checked,
        clock: &mut Clock,
    ) -> Result<Proved, ProveError> {
        let Checked { weight, mldsa } = checked;
        let s = &self.cached;
        let st = &s.statement;
        clock.phases.setup_ms += clock.lap();
        let mut bw = BallotWitness::new(&self.params, st, pkg, w, weight)?;
        if let Some(m) = mldsa {
            bw = bw.with_credential(m);
        }
        clock.phases.witness_ms += clock.lap();
        let pvs = self.instance_pvs(st, pkg)?;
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

    /// Public values of every instance: only T_tmss has any, built from the package and the
    /// policy (F6).
    fn instance_pvs(&self, st: &Statement, pkg: &Package) -> Result<Vec<Vec<Val>>, LayoutError> {
        let pv = public_values(&self.params, pkg)?;
        Ok((st.tables.iter())
            .map(|t| match t {
                Table::Tmss(_) => pv.iter().map(|&x| Val::from_u64(x)).collect(),
                _ => vec![],
            })
            .collect())
    }

    /// Verifies untrusted proof bytes for `pkg`: public values from the package and the policy,
    /// never from the proof; size cap and strict decoding before verification.
    pub fn verify(&self, pkg: &Package, proof: &[u8]) -> Result<(), VerifyError> {
        let proof = decode_proof(proof)?;
        self.verify_statement(pkg, &proof)
    }

    /// The STARK part of `verify`. A proof whose LogUp `beta` is in the base field is refused,
    /// as the prover never emits one.
    pub(crate) fn verify_statement(
        &self,
        pkg: &Package,
        proof: &BatchProof<Config>,
    ) -> Result<(), VerifyError> {
        let s = &self.cached;
        let st = &s.statement;
        let pvs = self.instance_pvs(st, pkg)?;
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

/// The prover's paths with the native checks bypassed, and AC9 on every table of the batch
/// (F13: unit tests, they need the secret traces).
#[cfg(test)]
mod l0_tests {
    use std::sync::{Arc, OnceLock};

    use ballot::keccak_ref::keccak_f1600;
    use ballot::mldsa_ref::{SIB_BLOCK, SibTrace, sample_in_ball_block};
    use ballot::mode::BallotMode;
    use ballot::public::{PV_CTX, PV_E, PV_NONCE, PV_PKG_DIGEST};
    use ballot::testing::{Fixture, fixture};
    use ballot::witness::VoterWitness;
    use csp::{Allowlist, CspSigningKey, Issuer, MemoryStore};
    use rand::SeedableRng;
    use rand::rngs::StdRng;
    use wardens_protocol::package::{build_package_with_witness, parse_package};

    use super::*;
    use crate::blind::{unmasked_terminal, with_base_field_beta, with_ring_disabled};
    use crate::tables::pubdata::w1_limbs;
    use crate::tables::sponge::{PERM_SIB, absorb, cred_words};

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

    fn l0() -> &'static ElectionCircuit {
        static C: OnceLock<ElectionCircuit> = OnceLock::new();
        C.get_or_init(|| ElectionCircuit::new(fx().policy.clone()).unwrap())
    }

    fn ballot(voter: usize, weight: u64) -> (Package, VoterWitness) {
        let (_, pkg, w) = fx().ballot(voter, &VOTES, weight, &mut StdRng::seed_from_u64(8));
        (pkg, w)
    }

    fn terminals(p: &BatchProof<Config>) -> Vec<Option<crate::config::Challenge>> {
        p.lookup_terminals.iter().map(|t| t.map(|t| t.0)).collect()
    }

    #[test]
    fn l0_honest_proof_verifies() {
        let (pkg, w) = ballot(1, WEIGHT);
        let cfg = ProverConfig::from_os().unwrap();
        let bytes = l0()
            .prove(&cfg, &pkg, &w, &fx().credential(1, WEIGHT))
            .unwrap();
        l0().verify(&pkg, &bytes).unwrap();
        let st = &l0().cached.statement;
        assert_eq!(st.tables.len(), 6);
        assert!(matches!(st.tables[2], Table::Keccak(_)));
        assert!(matches!(st.tables[4], Table::Sib(_)));
    }

    const LOOKUP: &str = "Lookup";
    const OOD: &str = "OodEvaluationMismatch";

    fn mldsa(
        vk: &CspVk,
        eid: &[u8; 32],
        voter_id: &[u8; 32],
        weight: u64,
        sig: &[u8],
    ) -> MldsaWitness {
        verify_with_witness(vk, &credential_message(eid, voter_id, weight), sig).unwrap()
    }

    /// `m` with T_sponge's permutations recomputed on μ of `eid`, `voter_id` and `weight`, and
    /// the SampleInBall squeeze that follows: only T_poly's `c` is still the signature's.
    fn responge(
        mut m: MldsaWitness,
        eid: &[u8; 32],
        voter_id: &[u8; 32],
        weight: u64,
    ) -> MldsaWitness {
        let w1 = w1_limbs(&m.w1);
        let words = cred_words(voter_id, weight);
        m.keccak_inputs = absorb(&l0().vk().tr, eid, &words, &w1[..], |_, _| {});
        let mut out = m.keccak_inputs[PERM_SIB];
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
        m
    }

    /// `m` proved for `pkg` with the native checks bypassed: the STARK rejects with `want`, and
    /// so does `verify` on the encoded proof.
    fn assert_rejected(pkg: &Package, w: &VoterWitness, weight: u64, m: MldsaWitness, want: &str) {
        let cfg = ProverConfig::from_os().unwrap();
        let p = (l0().prove_witness(&cfg, pkg, w, weight, Some(Box::new(m)))).unwrap();
        match l0().verify_statement(pkg, &p.proof) {
            Err(VerifyError::Stark(StarkError::Verify(e))) => assert!(e.contains(want), "{e}"),
            other => panic!("not rejected: {other:?}"),
        }
        let bytes = l0().encode(&p.proof).unwrap();
        assert!(l0().verify(pkg, &bytes).is_err());
    }

    /// F9: a credential of weight `w` proved as `w + 1`. With its own sponge, T_sponge absorbs `w`
    /// while T_tmss sends `w + 1` (`cred`); with a sponge honest on μ of `w + 1`, T_sib's `c` is
    /// not the one T_poly verifies (`c_coef`).
    #[test]
    fn neg_tmss_cred_other_weight_l0() {
        let (pkg, w) = ballot(0, WEIGHT + 1);
        let sig = fx().credential(0, WEIGHT).signature;
        let (eid, vid) = (pkg.election_id, w.handle.voter_id());
        let m = || mldsa(l0().vk(), &eid, &vid, WEIGHT, &sig);
        assert_rejected(&pkg, &w, WEIGHT + 1, m(), LOOKUP);
        let m = responge(m(), &eid, &vid, WEIGHT + 1);
        assert_rejected(&pkg, &w, WEIGHT + 1, m, LOOKUP);
    }

    /// Voter 1's credential for voter 0's package: T_sponge absorbs voter 1's id while T_tmss
    /// sends voter 0's (`cred`); with a sponge on voter 0's μ, `c` is not the signature's.
    #[test]
    fn neg_tmss_cred_voter_id_other_credential_l0() {
        let (pkg, w) = ballot(0, WEIGHT);
        let other = fx().voter_id(1);
        let sig = fx().credential(1, WEIGHT).signature;
        let eid = pkg.election_id;
        let m = || mldsa(l0().vk(), &eid, &other, WEIGHT, &sig);
        assert_rejected(&pkg, &w, WEIGHT, m(), LOOKUP);
        let m = responge(m(), &eid, &fx().voter_id(0), WEIGHT);
        assert_rejected(&pkg, &w, WEIGHT, m, LOOKUP);
    }

    /// Voter 1's enrolment secret with voter 0's credential: T_tmss derives and sends voter 1's
    /// id (`cred`). With voter 1's own credential and voter 0's handle, only the handle is
    /// wrong (`HDL-T`).
    #[test]
    fn l0_enrolment_secret_of_another_voter_is_rejected() {
        let cfg = ProverConfig::from_os().unwrap();
        let (pkg1, w1) = ballot(1, WEIGHT);
        let eid = pkg1.election_id;
        let cred = fx().credential(0, WEIGHT);
        let res = l0().prove(&cfg, &pkg1, &w1, &cred);
        assert!(matches!(res, Err(ProveError::Credential(_))), "{res:?}");
        let m = mldsa(l0().vk(), &eid, &fx().voter_id(0), WEIGHT, &cred.signature);
        assert_rejected(&pkg1, &w1, WEIGHT, m, LOOKUP);
        let (pkg0, mut w) = ballot(0, WEIGHT);
        w.handle.sk_v = fx().secrets[1];
        let cred = fx().credential(1, WEIGHT);
        let res = l0().prove(&cfg, &pkg0, &w, &cred);
        assert!(matches!(res, Err(ProveError::Handle)), "{res:?}");
        let m = mldsa(l0().vk(), &eid, &fx().voter_id(1), WEIGHT, &cred.signature);
        assert_rejected(&pkg0, &w, WEIGHT, m, OOD);
    }

    /// The package's handle under another rho, or the voter's handle in another election (in a
    /// package built for it, so its ctx, `e` and `h` hold): the trace's handle row is not the
    /// public one (`HDL-T`). The prover refuses both natively.
    #[test]
    fn l0_handle_of_another_rho_or_election_is_rejected() {
        let (pkg, mut w) = ballot(0, WEIGHT);
        let cred = fx().credential(0, WEIGHT);
        let vid = fx().voter_id(0);
        let cfg = ProverConfig::from_os().unwrap();
        let mut eid = pkg.election_id;
        eid[31] ^= 1;
        let mut t_pkg = pkg.clone();
        t_pkg.voter_id = handle(&eid, &vid, &w.handle.rho);
        let res = l0().prove(&cfg, &t_pkg, &w, &cred);
        assert!(matches!(res, Err(ProveError::Handle)), "{res:?}");
        let m = || mldsa(l0().vk(), &pkg.election_id, &vid, WEIGHT, &cred.signature);
        let p = fx().policy.packing();
        let lanes = p.pack(&fx().policy.mode, &VOTES, WEIGHT).unwrap();
        let t = handle(&eid, &vid, &w.handle.rho);
        let mut rng = StdRng::seed_from_u64(9);
        let (bytes, package) =
            build_package_with_witness(&fx().keys, &t, &lanes, &mut rng).unwrap();
        let other = parse_package(&fx().policy.wardens, &bytes).unwrap();
        let other_w = VoterWitness {
            package,
            handle: fx().secret(0, w.handle.rho),
        };
        let res = l0().prove(&cfg, &other, &other_w, &cred);
        assert!(matches!(res, Err(ProveError::Handle)), "{res:?}");
        assert_rejected(&other, &other_w, WEIGHT, m(), OOD);
        crate::groups::with_disabled(&[crate::tables::tmss::HDL_T], || {
            let p = l0().prove_witness(&cfg, &other, &other_w, WEIGHT, Some(Box::new(m())));
            l0().verify_statement(&other, &p.unwrap().proof).unwrap();
        });
        w.handle.rho[0] ^= 1;
        let res = l0().prove(&cfg, &pkg, &w, &cred);
        assert!(matches!(res, Err(ProveError::Handle)), "{res:?}");
        assert_rejected(&pkg, &w, WEIGHT, m(), OOD);
    }

    /// A credential the same CSP signed for another election: T_sponge's fixed eid is not the
    /// one absorbed (SPG-FIX); with a sponge on this election's μ, `c` is not the signature's.
    #[test]
    fn neg_spg_fix_eid_other_election_l0() {
        let (pkg, w) = ballot(0, WEIGHT);
        let mut other = pkg.election_id;
        other[0] ^= 1;
        let allow = Allowlist::from_csv(other, &format!("other-election,{WEIGHT}\n")).unwrap();
        let vid = fx().voter_id(0);
        let cred = (fx().csp)
            .issue(&allow, &other, &"other-election".into(), &vid)
            .unwrap();
        let m = || mldsa(l0().vk(), &other, &vid, WEIGHT, &cred.signature);
        assert_rejected(&pkg, &w, WEIGHT, m(), OOD);
        let m = responge(m(), &pkg.election_id, &vid, WEIGHT);
        assert_rejected(&pkg, &w, WEIGHT, m, LOOKUP);
    }

    /// A signature under another CSP key, with the witness of that key's `CspVk`: its `tr` is
    /// not the fixed one (SPG-FIX), and T_poly holds the election key's Â and T̂.
    #[test]
    fn neg_spg_fix_other_csp_key_l0() {
        let (pkg, w) = ballot(0, WEIGHT);
        let eid = pkg.election_id;
        let csp = Issuer::new(CspSigningKey::from_seed(&[0x42; 32]), MemoryStore::new());
        let allow = Allowlist::from_csv(eid, &format!("x,{WEIGHT}\n")).unwrap();
        let vid = fx().voter_id(0);
        let cred = csp.issue(&allow, &eid, &"x".into(), &vid).unwrap();
        let vk = CspVk::new(&csp.public_key()).unwrap();
        let m = mldsa(&vk, &eid, &vid, WEIGHT, &cred.signature);
        assert_rejected(&pkg, &w, WEIGHT, m, OOD);
    }

    /// The verifier computes ctx from the package (F10, F14): a proof whose nonce and package
    /// digest are another package's but whose ctx is its own satisfies every constraint, as none
    /// reads the nonce or the digest, and is still rejected for that package.
    #[test]
    fn ctx_is_recomputed_from_the_package_nonce() {
        let (pkg, w) = ballot(0, WEIGHT);
        let c = l0();
        let (s, st) = (&c.cached, &c.cached.statement);
        let checked = c.check(&pkg, &w, &fx().credential(0, WEIGHT)).unwrap();
        let mut bw = BallotWitness::new(&c.params, st, &pkg, &w, WEIGHT).unwrap();
        bw = bw.with_credential(checked.mldsa.unwrap());
        let traces = bw
            .traces(st, &RingValues::from_os(st.tables.len()).unwrap())
            .unwrap();
        let mut other = pkg.clone();
        other.nonce[31] ^= 1;
        let own = c.instance_pvs(st, &other).unwrap();
        let mut pvs = c.instance_pvs(st, &pkg).unwrap();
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
        let res = c.verify_statement(&other, &proof);
        assert!(
            matches!(res, Err(VerifyError::Stark(StarkError::Verify(_)))),
            "{res:?}"
        );
        assert!(c.verify(&other, &c.encode(&proof).unwrap()).is_err());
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
        assert_eq!(ta.len(), 6);
        for (i, (x, y)) in ta.iter().zip(&tb).enumerate() {
            assert!(x.is_some() && y.is_some(), "table {i} is outside the ring");
            assert_ne!(x, y, "table {i}");
        }
        let bytes = |p: &Proved| l0().encode(&p.proof).unwrap();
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
            let s = &c.cached;
            let pvs = c.instance_pvs(&s.statement, &pkg).unwrap();
            let tables = &s.statement.tables;
            assert_eq!(tables.len(), 6);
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
            c.verify_statement(&pkg, &proof).unwrap();
        };
        check(l0(), true);
        with_ring_disabled(|| {
            let c = ElectionCircuit::new(fx().policy.clone()).unwrap();
            check(&c, false);
        });
    }
}
