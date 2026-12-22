//! The statement of one election: its table set in ring order (= instance order) and heights,
//! derived from the policy and the election's lattice matrix. The verifier rebuilds it; nothing
//! here comes from a proof.

use std::sync::Arc;

use wardens_ballot::layout::layout;
use wardens_ballot::params::{PolicyError, StarkElectionParams};
use wardens_crypto::lattice::{LatticeError, Matrix};

use crate::stark::StarkError;
use crate::tables::Table;
use crate::tables::ballot::BallotAir;
use crate::tables::ntt::NttAir;
use crate::tables::prod::ProdAir;
use crate::tables::range::RangeAir;

#[derive(Debug, thiserror::Error)]
pub enum CircuitError {
    #[error(transparent)]
    Policy(#[from] PolicyError),
    #[error("lattice matrix: {0}")]
    Matrix(#[from] LatticeError),
    #[error(transparent)]
    Stark(#[from] StarkError),
    #[error("another policy is registered for this election")]
    Conflict,
    #[error("the election's proof suite is not accepted here")]
    Suite,
}

/// Tables in instance order and their heights.
#[derive(Clone, Debug)]
pub struct Statement {
    pub tables: Vec<Table>,
    pub heights: Vec<usize>,
}

impl Statement {
    /// Ballot, Ntt, Prod, Range: the ring order of STATEMENT.md §Statement, in the layout of the
    /// policy's suite. `matrix` must be `Matrix::for_election` of the policy's election.
    pub fn new(p: &StarkElectionParams, matrix: Arc<Matrix>) -> Result<Statement, CircuitError> {
        p.validate()?;
        let nu = usize::from(p.wardens.nu);
        let theta = usize::from(p.wardens.theta);
        let lanes = usize::from(p.packing().lanes);
        let l = layout(p);
        let tables = vec![
            Table::Ballot(BallotAir::new(p)?),
            Table::Ntt(NttAir::new(nu, l)),
            Table::Prod(ProdAir::new(nu, theta, lanes, matrix, l)),
            Table::Range(RangeAir),
        ];
        let heights = tables.iter().map(Table::height).collect();
        Ok(Statement { tables, heights })
    }

    pub(crate) fn ntt(&self) -> Option<&NttAir> {
        self.tables.iter().find_map(|t| match t {
            Table::Ntt(a) => Some(a),
            _ => None,
        })
    }

    #[cfg(test)]
    pub(crate) fn prod(&self) -> Option<&ProdAir> {
        self.tables.iter().find_map(|t| match t {
            Table::Prod(a) => Some(a),
            _ => None,
        })
    }
}

#[cfg(test)]
mod tests {
    use wardens_ballot::mode::BallotMode;
    use wardens_ballot::testing::fixture;

    use super::*;

    /// T_ntt holds `18ν` rows (128 up to ν = 7, 256 up to 14, 512 above), T_prod `16ν`
    /// (128 up to ν = 8, 256 above) and T_range the 255 values of `[−127, 127]` (256).
    #[test]
    fn heights_step_with_nu() {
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
        for (nu, ntt, prod) in [
            (1u8, 128, 128),
            (7, 128, 128),
            (8, 256, 128),
            (9, 256, 256),
            (14, 256, 256),
            (15, 512, 256),
            (16, 512, 256),
        ] {
            let f = fixture(nu, nu.div_ceil(2), mode, 1 << 20, 4, 1);
            let st = Statement::new(&f.policy, f.matrix.clone()).unwrap();
            assert_eq!(st.heights, [128, ntt, prod, 256], "nu {nu}");
        }
    }
}
