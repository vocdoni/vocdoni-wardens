//! The statement of one election: its table set in ring order (= instance order) and heights,
//! derived from the policy alone (plan §Levels). The verifier rebuilds it; nothing here comes
//! from a proof.

use std::sync::Arc;

use ballot::cspvk::CspVk;
use ballot::mldsa_ref::MldsaError;
use ballot::params::{Level, PolicyError, StarkElectionParams};

use crate::stark::StarkError;
use crate::tables::Table;
use crate::tables::ballot::BallotAir;
use crate::tables::blake3::Blake3Table;
use crate::tables::keccak::KeccakTable;
use crate::tables::poly::PolyAir;
use crate::tables::sib::SibAir;
use crate::tables::sponge::{SPONGE_PERMS, SpongeAir, SpongeError};
use crate::tables::tmss::{TmssAir, TmssError};

#[derive(Debug, thiserror::Error)]
pub enum CircuitError {
    #[error(transparent)]
    Policy(#[from] PolicyError),
    #[error("table shape: {0}")]
    Table(#[from] TmssError),
    #[error("table shape: {0}")]
    Sponge(#[from] SpongeError),
    #[error(transparent)]
    Stark(#[from] StarkError),
    #[error("another policy is registered for this election")]
    Conflict,
    #[error("csp key: {0}")]
    Mldsa(#[from] MldsaError),
}

/// Tables in instance order and their heights.
#[derive(Clone, Debug)]
pub struct Statement {
    pub level: Level,
    pub tables: Vec<Table>,
    pub heights: Vec<usize>,
}

impl Statement {
    /// Nothing of the credential is public: T_sib derives `c` from the sponge's squeeze.
    pub fn new(p: &StarkElectionParams, vk: &Arc<CspVk>) -> Result<Statement, CircuitError> {
        p.validate()?;
        let tmss = TmssAir::new(p.wardens.nu, p.wardens.theta, p.packing().lanes)?;
        let blake3 = Blake3Table::new(tmss.hash_rows())?;
        let tables = vec![
            Table::Ballot(BallotAir::new(p)?),
            Table::Tmss(tmss),
            Table::Blake3(blake3),
            Table::Keccak(KeccakTable::new(SPONGE_PERMS)?),
            Table::Sponge(SpongeAir::new(&vk.tr, &p.wardens.election_id)),
            Table::Sib(SibAir),
            Table::Poly(PolyAir::new(vk.clone())),
        ];
        let heights = tables.iter().map(Table::height).collect();
        Ok(Statement {
            level: p.level,
            tables,
            heights,
        })
    }
}
