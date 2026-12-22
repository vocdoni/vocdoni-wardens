//! The shard prover and verifier (STATEMENT.md "Shard"): `k` ballot proofs of one election,
//! re-verified natively, their verification records laid into the tables, one batch STARK.

use ballot_sumcheck_proof::pcs::Pcs;
use ballot_sumcheck_proof::prover::{Prover, VerifyError};
use ballot_sumcheck_proof::verifier::VerifyRecord;
use p3_batch_stark::ProverData;
use p3_matrix::dense::RowMajorMatrix;
use wardens_protocol::package::Package;

use p3_field::PrimeCharacteristicRing;

use crate::config::{Config, P16X4, Profile, Val, config};
use crate::schedule::{Schedule, ScheduleError};
use crate::stark::{self, StarkError};
use crate::tables::Table;
use crate::tables::fold::{FoldAir, TraceError, fold_trace};
use crate::tables::io::{IoAir, io_trace};
use crate::wire::{self, WireError};

/// The most ballots one shard holds. At 60 rows per ballot the fold table reaches 2^22 rows,
/// whose extended domain of 2^26 is well inside Goldilocks's two-adicity; memory, not the
/// field, is what bounds a shard in practice (BENCHMARK.md).
pub const MAX_K: usize = 65_536;

/// Public words of a shard proof, absorbed by the STARK's challenger before any commitment
/// (STATEMENT.md "Transcript"): the domain string packed seven bytes per word behind its
/// length (six words), the shard proof version, the source profile's version byte, `k` and the
/// rows per ballot.
pub const PUBLIC_WORDS: usize = 10;

/// The public words of a shard of `k` ballots of a source profile and schedule.
pub fn public_words(source_version: u8, k: usize, rows_per_ballot: usize) -> Vec<Val> {
    let bytes = crate::DOMAIN.as_bytes();
    let mut words = vec![Val::from_u64(bytes.len() as u64)];
    for chunk in bytes.chunks(7) {
        let mut acc = [0u8; 8];
        for (i, b) in chunk.iter().enumerate() {
            if let Some(cell) = acc.get_mut(i) {
                *cell = *b;
            }
        }
        words.push(Val::from_u64(u64::from_le_bytes(acc)));
    }
    words.push(Val::from_u64(u64::from(wire::SHARD_PROOF_VERSION)));
    words.push(Val::from_u64(u64::from(source_version)));
    words.push(Val::from_u64(k as u64));
    words.push(Val::from_u64(rows_per_ballot as u64));
    words.resize(PUBLIC_WORDS, Val::ZERO);
    words
}

/// One ballot of a shard: its package, the eligibility weight and its source proof bytes.
pub struct ShardBallot<'a> {
    pub package: &'a Package,
    pub weight: u64,
    pub proof: &'a [u8],
}

#[derive(Debug, thiserror::Error)]
pub enum ShardError {
    #[error("a shard holds 1 to {MAX_K} ballots")]
    Count,
    #[error(transparent)]
    Schedule(#[from] ScheduleError),
    #[error("ballot {index}: the source proof is refused: {source}")]
    Source { index: usize, source: VerifyError },
    #[error(transparent)]
    Trace(#[from] TraceError),
    #[error(transparent)]
    Stark(#[from] StarkError),
    #[error(transparent)]
    Wire(#[from] WireError),
}

/// Prover and verifier of shards of `k` ballots of `source`'s election.
pub struct ShardProver<P: Pcs> {
    source: Prover<P>,
    k: usize,
    schedule: Schedule,
    profile: Profile,
    cfg: Config,
    airs: Vec<Table>,
    heights: Vec<usize>,
    pd: ProverData<Config>,
}

impl<P: Pcs + Sync> ShardProver<P> {
    /// Sets up the tables for shards of `k` ballots under the shard profile `P16X4`.
    pub fn new(source: Prover<P>, k: usize) -> Result<Self, ShardError> {
        Self::with_profile(source, k, P16X4)
    }

    pub fn with_profile(source: Prover<P>, k: usize, profile: Profile) -> Result<Self, ShardError> {
        if k == 0 || k > MAX_K {
            return Err(ShardError::Count);
        }
        let schedule = Schedule::of(&source)?;
        let airs = vec![
            Table::Fold(Box::new(FoldAir::new(schedule.clone(), k))),
            Table::Io(IoAir::new(schedule.clone(), k)),
        ];
        let heights: Vec<usize> = airs.iter().map(Table::height).collect();
        let cfg = config(profile);
        let pd = stark::setup(&cfg, profile, &airs, &heights)?;
        Ok(Self {
            source,
            k,
            schedule,
            profile,
            cfg,
            airs,
            heights,
            pd,
        })
    }

    pub fn k(&self) -> usize {
        self.k
    }

    pub fn schedule(&self) -> &Schedule {
        &self.schedule
    }

    pub fn profile(&self) -> Profile {
        self.profile
    }

    /// Table heights, fixed by the policy, the backend and `k`.
    pub fn heights(&self) -> &[usize] {
        &self.heights
    }

    pub fn source(&self) -> &Prover<P> {
        &self.source
    }

    /// Verifies every ballot proof natively, records its sumchecks and proves the shard.
    /// Fewer than `k` ballots leave the remaining rows zero. `records` then `prove_records`
    /// lets a caller drop the proof bytes before the STARK.
    pub fn prove(&self, ballots: &[ShardBallot<'_>]) -> Result<Vec<u8>, ShardError> {
        let records = self.records(ballots)?;
        self.prove_records(&records)
    }

    /// The verification records of `ballots`: every source proof is verified natively (in
    /// parallel with the `parallel` feature) and checked against the schedule.
    pub fn records(&self, ballots: &[ShardBallot<'_>]) -> Result<Vec<VerifyRecord>, ShardError> {
        if ballots.is_empty() || ballots.len() > self.k {
            return Err(ShardError::Count);
        }
        let one = |(index, b): (usize, &ShardBallot<'_>)| -> Result<VerifyRecord, ShardError> {
            let rec = self
                .source
                .verify_recorded(b.package, b.weight, b.proof)
                .map_err(|source| ShardError::Source { index, source })?;
            self.schedule.check(&rec)?;
            Ok(rec)
        };
        #[cfg(feature = "parallel")]
        {
            use rayon::prelude::*;
            ballots.par_iter().enumerate().map(one).collect()
        }
        #[cfg(not(feature = "parallel"))]
        {
            ballots.iter().enumerate().map(one).collect()
        }
    }

    /// Proves the shard from records of `records`: the STARK alone.
    pub fn prove_records(&self, records: &[VerifyRecord]) -> Result<Vec<u8>, ShardError> {
        if records.is_empty() || records.len() > self.k {
            return Err(ShardError::Count);
        }
        let mut traces = self.traces(records)?;
        apply_tamper(&mut traces);
        let pvs = self.public_values();
        let proof = stark::prove(&self.cfg, &self.pd, &self.airs, &traces, &pvs)?;
        Ok(wire::encode(&proof)?)
    }

    fn traces(&self, records: &[VerifyRecord]) -> Result<Vec<RowMajorMatrix<Val>>, ShardError> {
        let mut out = Vec::with_capacity(self.airs.len());
        for air in &self.airs {
            out.push(match air {
                Table::Fold(a) => fold_trace(a, records)?,
                Table::Io(a) => io_trace(a, records)?,
            });
        }
        Ok(out)
    }

    /// Verifies a shard proof's tables against the heights of this shape.
    pub fn verify(&self, bytes: &[u8]) -> Result<(), ShardError> {
        let proof = wire::decode(bytes)?;
        let pvs = self.public_values();
        stark::verify(
            &self.cfg,
            &self.pd.common,
            &self.airs,
            &self.heights,
            &proof,
            &pvs,
        )?;
        Ok(())
    }

    /// The fold and io tables, for tests that address rows.
    pub fn tables(&self) -> &[Table] {
        &self.airs
    }

    /// The STARK config of the shard proofs (public: nothing in it is secret).
    pub fn config(&self) -> &Config {
        &self.cfg
    }

    /// The common data of the shard proofs: lookups, preprocessed commitment, quotient cache.
    pub fn common(&self) -> &p3_batch_stark::CommonData<Config> {
        &self.pd.common
    }

    /// Decodes a shard proof without verifying it (the root proof reads its openings).
    pub fn decode(&self, bytes: &[u8]) -> Result<p3_batch_stark::BatchProof<Config>, ShardError> {
        Ok(wire::decode(bytes)?)
    }

    /// One public-value vector per table: the fold table's public words, none for io.
    pub fn public_values(&self) -> Vec<Vec<Val>> {
        let words = public_words(
            self.source.profile.version,
            self.k,
            self.schedule.rows_per_ballot(),
        );
        self.airs
            .iter()
            .map(|t| match t {
                Table::Fold(_) => words.clone(),
                Table::Io(_) => vec![],
            })
            .collect()
    }
}

// Test-only hook: a unit test mutates the traces after they are built, so negative tests
// reach the proof body with one check broken at a time (STATEMENT.md "Tests").
#[cfg(test)]
pub(crate) type TamperFn = Box<dyn Fn(&mut [RowMajorMatrix<Val>])>;
#[cfg(test)]
thread_local! {
    static TAMPER: core::cell::RefCell<Option<TamperFn>> = const { core::cell::RefCell::new(None) };
}

#[cfg(not(test))]
fn apply_tamper(_traces: &mut [RowMajorMatrix<Val>]) {}

#[cfg(test)]
fn apply_tamper(traces: &mut [RowMajorMatrix<Val>]) {
    TAMPER.with(|t| {
        if let Some(f) = t.borrow().as_ref() {
            f(traces);
        }
    });
}

/// Runs `body` with `f` applied to every proof's traces on this thread.
#[cfg(test)]
pub(crate) fn with_tamper<R>(f: TamperFn, body: impl FnOnce() -> R) -> R {
    struct Restore;
    impl Drop for Restore {
        fn drop(&mut self) {
            TAMPER.with(|t| *t.borrow_mut() = None);
        }
    }
    let _restore = Restore;
    TAMPER.with(|t| *t.borrow_mut() = Some(f));
    body()
}
