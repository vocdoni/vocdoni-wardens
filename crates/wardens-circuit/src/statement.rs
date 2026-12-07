//! The statement of one election: its table set in ring order (= instance order) and heights,
//! derived from the policy alone. The verifier rebuilds it; nothing here comes from a proof.

use ballot::params::{PolicyError, StarkElectionParams};

use crate::stark::StarkError;
use crate::tables::Table;
use crate::tables::ballot::BallotAir;
use crate::tables::keccak::{KeccakError, KeccakTable};
use crate::tables::tmss::{TmssAir, TmssError};

#[derive(Debug, thiserror::Error)]
pub enum CircuitError {
    #[error(transparent)]
    Policy(#[from] PolicyError),
    #[error("table shape: {0}")]
    Table(#[from] TmssError),
    #[error("table shape: {0}")]
    Keccak(#[from] KeccakError),
    #[error(transparent)]
    Stark(#[from] StarkError),
    #[error("another policy is registered for this election")]
    Conflict,
}

/// Tables in instance order and their heights.
#[derive(Clone, Debug)]
pub struct Statement {
    pub tables: Vec<Table>,
    pub heights: Vec<usize>,
}

impl Statement {
    pub fn new(p: &StarkElectionParams) -> Result<Statement, CircuitError> {
        p.validate()?;
        let tmss = TmssAir::new(p.wardens.nu, p.wardens.theta, p.packing().lanes)?;
        let keccak = KeccakTable::new(tmss.perms())?;
        let tables = vec![
            Table::Ballot(BallotAir::new(p)?),
            Table::Tmss(tmss),
            Table::Keccak(keccak),
        ];
        let heights = tables.iter().map(Table::height).collect();
        Ok(Statement { tables, heights })
    }
}

#[cfg(test)]
mod tests {
    use ballot::mode::BallotMode;
    use ballot::testing::fixture;

    use super::*;

    /// One permutation per warden: T_keccak holds `ν`, 128 rows up to ν = 5, 256 up to ν = 10
    /// and 512 from ν = 11.
    #[test]
    fn keccak_height_steps_with_nu() {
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
            (1u8, 128),
            (5, 128),
            (6, 256),
            (10, 256),
            (11, 512),
            (16, 512),
        ] {
            let f = fixture(nu, nu.div_ceil(2), mode, 1 << 20, 4, 1);
            let st = Statement::new(&f.policy).unwrap();
            assert_eq!(st.tables.len(), 3);
            let keccak = (st.tables.iter().zip(&st.heights)).find_map(|(t, &h)| match t {
                Table::Keccak(k) => Some((k.perms(), h)),
                _ => None,
            });
            assert_eq!(keccak, Some((usize::from(nu), height)), "nu {nu}");
        }
    }
}
