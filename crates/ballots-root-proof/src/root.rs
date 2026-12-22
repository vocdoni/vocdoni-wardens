//! The root prover and verifier (STATEMENT.md "Root"): `n` shard proofs of one shard shape,
//! each verified natively by the shard verifier, its transcript replayed for the challenges,
//! its openings run through the gate program, and one batch STARK over all of them.

use ballot_sumcheck_proof::field::K;
use ballot_sumcheck_proof::pcs::Pcs;
use ballots_aggr_proof::config::{Config, P16X4, Profile, Val, config};
use ballots_aggr_proof::shard::{ShardError, ShardProver};
use ballots_aggr_proof::stark::{self, StarkError};
use p3_batch_stark::ProverData;
use p3_field::PrimeCharacteristicRing;
use p3_matrix::dense::RowMajorMatrix;

use crate::program::{ChildShape, Program, ProgramError};
use crate::replay::{ReplayError, replay};
use crate::tables::Table;
use crate::tables::gate::{GateAir, TraceError, gate_trace};
use crate::wire::{self, WireError};

/// The most shard proofs one root holds.
pub const MAX_N: usize = 4096;

/// Public words of a root proof: the domain string packed seven bytes per word behind its
/// length (six words), the root proof version, `n`, the program's gate count, then the shard
/// proof's own public words (`ballots_aggr_proof::shard::PUBLIC_WORDS`).
pub const PUBLIC_WORDS: usize = 9 + ballots_aggr_proof::shard::PUBLIC_WORDS;

#[derive(Debug, thiserror::Error)]
pub enum RootError {
    #[error("a root holds exactly its `n` shard proofs, 1 ≤ n ≤ {MAX_N}")]
    Count,
    #[error("shard proof {index}: refused by the shard verifier: {source}")]
    Shard { index: usize, source: ShardError },
    #[error("shard proof {index}: {source}")]
    Replay { index: usize, source: ReplayError },
    #[error(transparent)]
    Program(#[from] ProgramError),
    #[error("shard proof {index}: the gate program rejects its openings: {source}")]
    Execute { index: usize, source: ProgramError },
    #[error(transparent)]
    Trace(#[from] TraceError),
    #[error(transparent)]
    Stark(#[from] StarkError),
    #[error(transparent)]
    Wire(#[from] WireError),
}

pub struct RootProver<'c, P: Pcs + Sync> {
    child: &'c ShardProver<P>,
    n: usize,
    profile: Profile,
    cfg: Config,
    airs: Vec<Table>,
    heights: Vec<usize>,
    pd: ProverData<Config>,
    child_log_heights: Vec<usize>,
}

impl<'c, P: Pcs + Sync> RootProver<'c, P> {
    pub fn new(child: &'c ShardProver<P>, n: usize) -> Result<Self, RootError> {
        Self::with_profile(child, n, P16X4)
    }

    pub fn with_profile(
        child: &'c ShardProver<P>,
        n: usize,
        profile: Profile,
    ) -> Result<Self, RootError> {
        if n == 0 || n > MAX_N {
            return Err(RootError::Count);
        }
        let child_log_heights: Vec<usize> = child
            .heights()
            .iter()
            .map(|h| h.trailing_zeros() as usize)
            .collect();
        let child_pvs = child.public_values();
        let program = Program::compile(&ChildShape {
            airs: child.tables(),
            common: child.common(),
            public_values: &child_pvs,
            log_heights: &child_log_heights,
            log_blowup: child.profile().log_blowup,
        })?;
        let airs = vec![Table::Gate(Box::new(GateAir::new(
            program,
            n,
            PUBLIC_WORDS,
        )))];
        let heights: Vec<usize> = airs.iter().map(Table::height).collect();
        let cfg = config(profile);
        let pd = stark::setup(&cfg, profile, &airs, &heights)?;
        Ok(Self {
            child,
            n,
            profile,
            cfg,
            airs,
            heights,
            pd,
            child_log_heights,
        })
    }

    pub fn n(&self) -> usize {
        self.n
    }

    pub fn profile(&self) -> Profile {
        self.profile
    }

    pub fn heights(&self) -> &[usize] {
        &self.heights
    }

    pub fn program(&self) -> &Program {
        match self.airs.first() {
            Some(Table::Gate(a)) => &a.program,
            None => unreachable_program(),
        }
    }

    pub fn tables(&self) -> &[Table] {
        &self.airs
    }

    /// The wire values of every shard proof: each is verified by the shard verifier, replayed
    /// for its challenges and run through the program. Exactly `n` proofs: an empty slot has
    /// no valid rows, since a constant or inverse gate cannot hold on zeros.
    pub fn wires(&self, proofs: &[&[u8]]) -> Result<Vec<Vec<K>>, RootError> {
        if proofs.len() != self.n {
            return Err(RootError::Count);
        }
        let child_pvs = self.child.public_values();
        let one = |(index, bytes): (usize, &&[u8])| -> Result<Vec<K>, RootError> {
            self.child
                .verify(bytes)
                .map_err(|source| RootError::Shard { index, source })?;
            let proof = self
                .child
                .decode(bytes)
                .map_err(|source| RootError::Shard { index, source })?;
            if proof.degree_bits != self.child_log_heights {
                return Err(RootError::Replay {
                    index,
                    source: ReplayError::Shape,
                });
            }
            let opening = replay(
                self.child.config(),
                self.child.tables(),
                self.child.common(),
                &child_pvs,
                &proof,
            )
            .map_err(|source| RootError::Replay { index, source })?;
            let inputs = self.program().input_values(&opening)?;
            self.program()
                .execute(&inputs)
                .map_err(|source| RootError::Execute { index, source })
        };
        #[cfg(feature = "parallel")]
        {
            use rayon::prelude::*;
            proofs.par_iter().enumerate().map(one).collect()
        }
        #[cfg(not(feature = "parallel"))]
        {
            proofs.iter().enumerate().map(one).collect()
        }
    }

    /// Proves the root over `proofs`.
    pub fn prove(&self, proofs: &[&[u8]]) -> Result<Vec<u8>, RootError> {
        let wires = self.wires(proofs)?;
        self.prove_wires(&wires)
    }

    /// The STARK alone, from the wire values of `wires`.
    pub fn prove_wires(&self, wires: &[Vec<K>]) -> Result<Vec<u8>, RootError> {
        if wires.len() != self.n {
            return Err(RootError::Count);
        }
        let mut traces: Vec<RowMajorMatrix<Val>> = Vec::with_capacity(self.airs.len());
        for air in &self.airs {
            traces.push(match air {
                Table::Gate(a) => gate_trace(a, wires)?,
            });
        }
        apply_tamper(&mut traces);
        let proof = stark::prove(
            &self.cfg,
            &self.pd,
            &self.airs,
            &traces,
            &self.public_values(),
        )?;
        Ok(wire::encode(&proof)?)
    }

    pub fn verify(&self, bytes: &[u8]) -> Result<(), RootError> {
        let proof = wire::decode(bytes)?;
        stark::verify(
            &self.cfg,
            &self.pd.common,
            &self.airs,
            &self.heights,
            &proof,
            &self.public_values(),
        )?;
        Ok(())
    }

    fn public_values(&self) -> Vec<Vec<Val>> {
        let mut words = vec![Val::from_u64(crate::DOMAIN.len() as u64)];
        for chunk in crate::DOMAIN.as_bytes().chunks(7) {
            let mut acc = [0u8; 8];
            for (i, b) in chunk.iter().enumerate() {
                if let Some(cell) = acc.get_mut(i) {
                    *cell = *b;
                }
            }
            words.push(Val::from_u64(u64::from_le_bytes(acc)));
        }
        words.push(Val::from_u64(u64::from(wire::ROOT_PROOF_VERSION)));
        words.push(Val::from_u64(self.n as u64));
        words.push(Val::from_u64(self.program().len() as u64));
        words.resize(9, Val::ZERO);
        if let Some(child) = self
            .child
            .public_values()
            .into_iter()
            .find(|v| !v.is_empty())
        {
            words.extend(child);
        }
        words.resize(PUBLIC_WORDS, Val::ZERO);
        self.airs.iter().map(|_| words.clone()).collect()
    }
}

fn unreachable_program() -> &'static Program {
    // `airs` always holds the gate table; a static empty program keeps the accessor total.
    static EMPTY: std::sync::OnceLock<Program> = std::sync::OnceLock::new();
    EMPTY.get_or_init(|| Program {
        gates: vec![],
        inputs: vec![],
        fanout: vec![],
    })
}

#[cfg(not(test))]
fn apply_tamper(_traces: &mut [RowMajorMatrix<Val>]) {}

#[cfg(test)]
pub(crate) type TamperFn = Box<dyn Fn(&mut [RowMajorMatrix<Val>])>;
#[cfg(test)]
thread_local! {
    static TAMPER: core::cell::RefCell<Option<TamperFn>> = const { core::cell::RefCell::new(None) };
}
#[cfg(test)]
fn apply_tamper(traces: &mut [RowMajorMatrix<Val>]) {
    TAMPER.with(|t| {
        if let Some(f) = t.borrow().as_ref() {
            f(traces);
        }
    });
}
/// Runs `body` with `f` applied to every root proof's traces on this thread.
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
