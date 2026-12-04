//! `ElectionCircuit`: the prover and verifier of one election's ballots. At L0 and Dev the
//! statement and its setup are the same for every ballot and are built once, with the public
//! config, from the policy alone.

use std::sync::Arc;

use ballot::cspvk::CspVk;
use ballot::params::StarkElectionParams;
use ballot::public::{LayoutError, public_values};
use csp::Credential;
use p3_batch_stark::{BatchProof, ProverData};
use p3_field::PrimeCharacteristicRing;
use wardens_protocol::package::{Package, PackageWitness};

use crate::blind::RingValues;
use crate::config::{Config, ConfigError, ProverConfig, PublicConfig, Val};
use crate::stark::{self, StarkError};
use crate::statement::{CircuitError, Statement, extras_len, per_election};
use crate::tables::Table;
use crate::wire::{WireError, decode_proof, encode_proof};
use crate::witness::{BallotWitness, Traces, WitnessError};

/// Why no proof was produced. Carries no witness data.
#[derive(Debug, thiserror::Error)]
pub enum ProveError {
    #[error("credential: {0}")]
    Credential(csp::VerifyError),
    #[error("credential weight above the policy's max_weight")]
    Weight,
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
}

/// A proof with its secret, ring-filled traces (zeroed on drop).
pub(crate) struct Proved {
    pub proof: BatchProof<Config>,
    pub traces: Traces,
}

/// The statement of L0/Dev with its setup, built once per election.
struct Cached {
    statement: Statement,
    pd: ProverData<Config>,
}

pub struct ElectionCircuit {
    params: StarkElectionParams,
    vk: Option<Arc<CspVk>>,
    cached: Option<Cached>,
}

impl ElectionCircuit {
    /// Validates the policy and, at L0/Dev, builds the statement and its setup.
    pub fn new(params: StarkElectionParams) -> Result<ElectionCircuit, CircuitError> {
        params.validate()?;
        // L1/L2 set up per ballot from the proof's extras (their tasks add that path).
        if !per_election(params.level) {
            return Err(CircuitError::UnsupportedLevel);
        }
        let vk = None;
        let statement = Statement::new(&params, vk.as_ref(), None)?;
        let pd = stark::setup(&PublicConfig::new(), &statement.tables, &statement.heights)?;
        Ok(ElectionCircuit {
            params,
            vk,
            cached: Some(Cached { statement, pd }),
        })
    }

    pub fn params(&self) -> &StarkElectionParams {
        &self.params
    }

    /// The CSP verification key of the credential tables (L2 and below).
    pub fn vk(&self) -> Option<&Arc<CspVk>> {
        self.vk.as_ref()
    }

    fn cached(&self) -> Result<&Cached, CircuitError> {
        self.cached.as_ref().ok_or(CircuitError::UnsupportedLevel)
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
        let Proved { proof, traces } = self.prove_parts(cfg, pkg, w, cred)?;
        drop(traces);
        Ok(encode_proof(&proof, None)?)
    }

    pub(crate) fn prove_parts(
        &self,
        cfg: &ProverConfig,
        pkg: &Package,
        w: &PackageWitness,
        cred: &Credential,
    ) -> Result<Proved, ProveError> {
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
        let c = self.cached()?;
        let st = &c.statement;
        let bw = BallotWitness::new(p, st, pkg, w, weight)?;
        let pvs = self.instance_pvs(st, pkg)?;
        let rho = RingValues::from_os(st.tables.len())?;
        let traces = bw.traces(st, &rho)?;
        let proof = stark::prove(cfg, &c.pd, &st.tables, &traces.0, &pvs)?;
        Ok(Proved { proof, traces })
    }

    /// Public values of every instance: only T_tmss has any, built from the package and the
    /// policy (F6).
    fn instance_pvs(&self, st: &Statement, pkg: &Package) -> Result<Vec<Vec<Val>>, LayoutError> {
        let pv = public_values(&self.params, pkg, None)?;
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
        let c = self.cached()?;
        let st = &c.statement;
        let pvs = self.instance_pvs(st, pkg)?;
        let (proof, _) = decode_proof(proof, extras_len(self.params.level))?;
        stark::verify(
            &PublicConfig::new(),
            &c.pd.common,
            &st.tables,
            &st.heights,
            &proof,
            &pvs,
        )?;
        Ok(())
    }
}

#[cfg(all(test, feature = "dev-no-credential"))]
mod tests {
    use ballot::mode::BallotMode;
    use ballot::params::Level;
    use ballot::testing::fixture;
    use rand::SeedableRng;
    use rand::rngs::StdRng;

    use super::*;
    use crate::blind::unmasked_terminal;

    /// AC9(b) on the production path (R-T9a-1): the prover fills the ring from OS entropy, so
    /// no table publishes the terminal an observer recomputes from the witness. With rho zero
    /// the two would be equal (`blind::tests::ac9b_ring_masks_terminal`).
    #[test]
    fn ac9b_production_ring_masks_every_terminal() {
        let mode = BallotMode {
            num_fields: 4,
            min_value: 0,
            max_value: 15,
            unique_values: false,
            cost_exponent: 1,
            max_value_sum: 60,
            min_value_sum: 0,
            cost_from_weight: false,
            weighted: false,
        };
        let f = fixture(3, 2, mode, 9, 4, Level::DevNoCredential, 5);
        let (_, pkg, w) = f.ballot(1, &[1, 2, 3, 4], 2, &mut StdRng::seed_from_u64(6));
        let c = ElectionCircuit::new(f.policy.clone()).unwrap();
        let cfg = ProverConfig::from_os().unwrap();
        let Proved { proof, traces } = c.prove_parts(&cfg, &pkg, &w, &f.credential(1, 2)).unwrap();
        let cached = c.cached().unwrap();
        let pvs = c.instance_pvs(&cached.statement, &pkg).unwrap();
        let tables = &cached.statement.tables;
        for i in 0..tables.len() {
            let unmasked = unmasked_terminal(tables, i, &traces.0, &pvs, &proof, &cached.pd.common);
            let published = proof.lookup_terminals[i].map(|t| t.0);
            assert!(unmasked.is_some() && published.is_some(), "table {i}");
            assert_ne!(unmasked, published, "table {i}");
        }
        stark::verify(
            &PublicConfig::new(),
            &cached.pd.common,
            tables,
            &cached.statement.heights,
            &proof,
            &pvs,
        )
        .unwrap();
    }
}
