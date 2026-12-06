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
    #[error("the ballot mode admits no valid ballot even at max_weight (no dummy ballot either)")]
    NoValidBallot,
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
        let w = &p.wardens;
        let tmss = TmssAir::new(w.nu, w.theta, p.packing().lanes, w.election_id)?;
        let keccak = KeccakTable::new(SPONGE_PERMS + tmss.perms())?;
        let tables = vec![
            Table::Ballot(BallotAir::new(p)?),
            Table::Tmss(tmss),
            Table::Keccak(keccak),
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

#[cfg(test)]
mod tests {
    use ballot::mode::BallotMode;
    use ballot::testing::fixture;

    use super::*;

    /// One permutation per warden, voter_id and the handle: T_keccak holds `10 + ν + 2`, 512 rows
    /// up to ν = 9 and 1024 from ν = 10.
    #[test]
    fn keccak_height_steps_between_nu_9_and_10() {
        let mode = BallotMode {
            num_fields: 4,
            min_value: 0,
            max_value: 15,
            unique_values: false,
            cost_exponent: 1,
            max_value_sum: 60,
            min_value_sum: 0,
            cost_from_weight: false,
            weighted: true,
        };
        for (nu, height) in [
            (1u8, 512),
            (5, 512),
            (9, 512),
            (10, 1024),
            (11, 1024),
            (16, 1024),
        ] {
            let f = fixture(nu, nu.div_ceil(2), mode, 1 << 20, 4, 1);
            let vk = Arc::new(CspVk::new(&f.policy.csp_pk).unwrap());
            let st = Statement::new(&f.policy, &vk).unwrap();
            let keccak = (st.tables.iter().zip(&st.heights)).find_map(|(t, &h)| match t {
                Table::Keccak(k) => Some((k.perms(), h)),
                _ => None,
            });
            assert_eq!(
                keccak,
                Some((SPONGE_PERMS + usize::from(nu) + 2, height)),
                "nu {nu}"
            );
        }
    }
}
