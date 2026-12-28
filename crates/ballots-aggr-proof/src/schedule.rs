//! The round schedule of one ballot's verification (STATEMENT.md "Schedule"): which sumchecks
//! the source verifier folds, in transcript order, with how many variables and which degree.
//! A pure function of the source policy, layout and backend, shared by prover and verifier,
//! so the fold table's preprocessed columns are fixed before any proof exists.

use ballot_sumcheck_proof::pcs::Pcs;
use ballot_sumcheck_proof::prover::Prover;
use ballot_sumcheck_proof::statement::ballot::{BALLOT_ZC_DEGREE, ZC_G_DEGREE, ZC_T_S};
use ballot_sumcheck_proof::statement::layout::Layout;
use ballot_sumcheck_proof::sumcheck::SumcheckTrace;
use ballot_sumcheck_proof::verifier::VerifyRecord;

/// The largest round-polynomial degree of any source sumcheck (`ZC-G`); the fold table carries
/// `MAX_DEGREE + 1` evaluations per round and extrapolates the lower-degree ones.
pub const MAX_DEGREE: usize = 5;

/// One sumcheck of the schedule.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ScSpec {
    /// The source verifier's sumcheck label (`b"ZC-F-sc"`, …, `b"collapse"`).
    pub label: &'static [u8],
    /// Variables: rounds.
    pub vars: usize,
    /// Round-polynomial degree `d`: `d + 1` evaluations are sent per round.
    pub degree: usize,
}

/// The per-ballot schedule and its derived sizes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Schedule {
    pub sumchecks: Vec<ScSpec>,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ScheduleError {
    #[error("the verification record has {got} sumchecks, the schedule {want}")]
    Count { want: usize, got: usize },
    #[error("sumcheck {index}: label, degree or round count differs from the schedule")]
    Mismatch { index: usize },
    #[error("sumcheck {index}, round {round}: not degree + 1 evaluations")]
    RoundShape { index: usize, round: usize },
    #[error("a sumcheck degree above {MAX_DEGREE}")]
    Degree,
}

impl Schedule {
    /// The schedule of `source`: `ZC-F`, `ZC-P` when `unique_values`, `ZC-S`, `ZC-G`, `ZC-T`,
    /// `SC-SUM`, and the collapse sumcheck of `U-LIN-ML` with a multilinear backend
    /// (`ballot_sumcheck_proof::verifier`).
    pub fn of<P: Pcs>(source: &Prover<P>) -> Result<Self, ScheduleError> {
        let layout: &Layout = &source.layout;
        let log_n = layout.n.trailing_zeros() as usize;
        let bits = |len: usize| len.trailing_zeros() as usize;
        let mut sumchecks = vec![ScSpec {
            label: b"ZC-F-sc",
            vars: bits(layout.v.len),
            degree: BALLOT_ZC_DEGREE,
        }];
        if source.params.mode.unique_values {
            sumchecks.push(ScSpec {
                label: b"ZC-P-sc",
                vars: layout.dif.map(|b| bits(b.len)).unwrap_or(0),
                degree: BALLOT_ZC_DEGREE,
            });
        }
        sumchecks.push(ScSpec {
            label: b"ZC-S-sc",
            vars: bits(layout.s.len),
            degree: BALLOT_ZC_DEGREE,
        });
        sumchecks.push(ScSpec {
            label: b"ZC-G-sc",
            vars: log_n.saturating_sub(1),
            degree: ZC_G_DEGREE,
        });
        sumchecks.push(ScSpec {
            label: b"ZC-T-sc",
            vars: ZC_T_S,
            degree: BALLOT_ZC_DEGREE,
        });
        sumchecks.push(ScSpec {
            label: b"SC-SUM-sc",
            vars: log_n.saturating_sub(1),
            degree: BALLOT_ZC_DEGREE,
        });
        if P::MULTILINEAR {
            sumchecks.push(ScSpec {
                label: b"collapse",
                vars: log_n,
                degree: 2,
            });
        }
        if sumchecks.iter().any(|s| s.degree > MAX_DEGREE) {
            return Err(ScheduleError::Degree);
        }
        Ok(Self { sumchecks })
    }

    /// Fold rows one ballot occupies: the sum of every sumcheck's rounds.
    pub fn rows_per_ballot(&self) -> usize {
        self.sumchecks.iter().map(|s| s.vars).sum()
    }

    /// Checks a verification record against the schedule: same sumchecks, same shapes.
    pub fn check(&self, record: &VerifyRecord) -> Result<(), ScheduleError> {
        if record.sumchecks.len() != self.sumchecks.len() {
            return Err(ScheduleError::Count {
                want: self.sumchecks.len(),
                got: record.sumchecks.len(),
            });
        }
        for (index, (spec, trace)) in self.sumchecks.iter().zip(&record.sumchecks).enumerate() {
            check_trace(spec, trace, index)?;
        }
        Ok(())
    }
}

fn check_trace(spec: &ScSpec, t: &SumcheckTrace, index: usize) -> Result<(), ScheduleError> {
    if t.label != spec.label
        || t.degree != spec.degree
        || t.rounds.len() != spec.vars
        || t.challenges.len() != spec.vars
    {
        return Err(ScheduleError::Mismatch { index });
    }
    for (round, evals) in t.rounds.iter().enumerate() {
        if evals.len() != spec.degree + 1 {
            return Err(ScheduleError::RoundShape { index, round });
        }
    }
    Ok(())
}
