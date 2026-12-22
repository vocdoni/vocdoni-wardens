//! Native replay of a shard proof's transcript (STATEMENT.md "Replay"): the same phases the
//! batch-STARK verifier walks, through its public transcript type, up to the out-of-domain
//! point. It yields the challenges the gate program consumes: `ζ`, the constraint-folding `α`
//! and the LogUp challenges of every table, together with the openings read from the proof.
//! The shard proof is verified in full by `ShardProver::verify` before any of this is used.

use ballot_sumcheck_proof::field::K;
use ballots_aggr_proof::config::{Config, Val};
use ballots_aggr_proof::tables::Table;
use p3_air::BaseAir;
use p3_batch_stark::{BatchProof, BatchShape, BatchVerifierTranscript, CommonData};
use p3_field::{ExtensionField, PrimeCharacteristicRing};
use p3_lookup::LogUpGadget;
use p3_uni_stark::StarkGenericConfig;

#[derive(Debug, thiserror::Error)]
pub enum ReplayError {
    #[error("the proof's instance count or openings do not match the shard's tables")]
    Shape,
    #[error("transcript replay failed: {0}")]
    Transcript(String),
}

/// What the gate program reads of one table's opening.
#[derive(Clone, Debug)]
pub struct InstanceOpening {
    pub trace_local: Vec<K>,
    /// Zeros when the table reads no next row.
    pub trace_next: Vec<K>,
    pub preprocessed_local: Vec<K>,
    /// The permutation columns as `K` values (accumulator, then one per lookup).
    pub permutation_local: Vec<K>,
    pub permutation_next: Vec<K>,
    /// The LogUp terminal; zero for a table without lookups.
    pub terminal: K,
    /// Each quotient chunk's two basis coefficients, as the proof carries them.
    pub quotient_chunks: Vec<[K; 2]>,
    /// The lookup challenges of this table, two per lookup.
    pub lookup_challenges: Vec<K>,
}

/// A shard proof's challenges and openings.
#[derive(Clone, Debug)]
pub struct ShardOpening {
    pub zeta: K,
    pub alpha: K,
    pub degree_bits: Vec<usize>,
    pub instances: Vec<InstanceOpening>,
}

fn recompose(flat: &[K]) -> Result<Vec<K>, ReplayError> {
    let (pairs, rest) = flat.as_chunks::<2>();
    if !rest.is_empty() {
        return Err(ReplayError::Shape);
    }
    pairs
        .iter()
        .map(|c| {
            <K as ExtensionField<Val>>::from_ext_basis_coefficients(c).ok_or(ReplayError::Shape)
        })
        .collect()
}

/// Replays the transcript of `proof` for the shard shape `(airs, common, public_values)`.
pub fn replay(
    cfg: &Config,
    airs: &[Table],
    common: &CommonData<Config>,
    public_values: &[Vec<Val>],
    proof: &BatchProof<Config>,
) -> Result<ShardOpening, ReplayError> {
    let n = airs.len();
    if proof.opened_values.instances.len() != n
        || proof.degree_bits.len() != n
        || proof.lookup_terminals.len() != n
        || common.lookups.len() != n
        || public_values.len() != n
    {
        return Err(ReplayError::Shape);
    }
    let preprocessed_widths: Vec<usize> = (0..n)
        .map(|i| {
            common
                .preprocessed
                .as_ref()
                .and_then(|g| g.instances.get(i).and_then(|m| m.as_ref().map(|m| m.width)))
                .unwrap_or(0)
        })
        .collect();
    let num_lookup_instances = common
        .lookups
        .iter()
        .filter(|l| !l.as_ref().is_empty())
        .count();
    let shape = BatchShape {
        trace_widths: airs.iter().map(BaseAir::<Val>::width).collect(),
        public_value_counts: airs.iter().map(BaseAir::<Val>::num_public_values).collect(),
        preprocessed_widths,
        has_preprocessed_commitment: common.preprocessed.is_some(),
        num_lookup_instances,
        lookup_pow_bits: cfg.lookup_proof_of_work_bits(),
        has_randomization_commitment: false,
        ood_pow_bits: cfg.ood_proof_of_work_bits(),
    };
    let mut challenger = cfg.initialise_challenger();
    let mut tp = BatchVerifierTranscript::<_, Val, K, _>::new(&mut challenger, shape);
    tp.instance_bindings(&proof.degree_bits);
    tp.main_phase(proof.commitments.main.clone(), public_values);
    tp.preprocessed_phase(common.preprocessed.as_ref().map(|g| g.commitment.clone()));
    let challenges = match tp.lookup_phase(
        &common.lookups,
        &LogUpGadget::new(),
        proof.lookup_pow_witness,
    ) {
        Ok(c) => c,
        Err(e) => return Err(ReplayError::Transcript(format!("{e:?}"))),
    };
    let terminals: Vec<K> = proof
        .lookup_terminals
        .iter()
        .flatten()
        .map(|t| t.0)
        .collect();
    let alpha = tp.permutation_phase(proof.commitments.permutation.clone(), &terminals);
    tp.quotient_phase(
        proof.commitments.quotient_chunks.clone(),
        proof.commitments.random.clone(),
    );
    let zeta = match tp.ood_phase(proof.ood_pow_witness) {
        Ok(z) => z,
        Err(e) => return Err(ReplayError::Transcript(format!("{e:?}"))),
    };
    // The opening argument is not replayed here; the bracket is released unfinished.
    tp.abort();

    let mut instances = Vec::with_capacity(n);
    for (i, air) in airs.iter().enumerate() {
        let ov = proof
            .opened_values
            .instances
            .get(i)
            .ok_or(ReplayError::Shape)?;
        let base = &ov.base_opened_values;
        let width = BaseAir::<Val>::width(air);
        if base.trace_local.len() != width {
            return Err(ReplayError::Shape);
        }
        let trace_next = match &base.trace_next {
            Some(v) if v.len() == width => v.clone(),
            Some(_) => return Err(ReplayError::Shape),
            None => vec![K::ZERO; width],
        };
        let preprocessed_local = base
            .preprocessed
            .as_ref()
            .map(|p| p.local.clone())
            .unwrap_or_default();
        let quotient_chunks = base
            .quotient_chunks
            .iter()
            .map(|c| match c.as_slice() {
                [a, b] => Ok([*a, *b]),
                _ => Err(ReplayError::Shape),
            })
            .collect::<Result<Vec<_>, _>>()?;
        instances.push(InstanceOpening {
            trace_local: base.trace_local.clone(),
            trace_next,
            preprocessed_local,
            permutation_local: recompose(&ov.permutation_local)?,
            permutation_next: recompose(&ov.permutation_next)?,
            terminal: proof
                .lookup_terminals
                .get(i)
                .and_then(|t| t.as_ref())
                .map(|t| t.0)
                .unwrap_or(K::ZERO),
            quotient_chunks,
            lookup_challenges: challenges.get(i).cloned().unwrap_or_default(),
        });
    }
    Ok(ShardOpening {
        zeta,
        alpha,
        degree_bits: proof.degree_bits.clone(),
        instances,
    })
}
