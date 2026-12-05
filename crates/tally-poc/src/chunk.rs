//! Chunk proofs and the chain check. Proving checks the relation natively first; verifying
//! rebuilds the tables and public values from the chunk's public side, never from the proof.

use circuit::blind::{RingValues, ring_hides};
use circuit::config::{Config, ConfigError, LOG_BLOWUP, ProverConfig, PublicConfig};
use circuit::stark::{self, StarkError};
use circuit::tables::keccak::{KeccakTable, fill_keccak};
use p3_batch_stark::{BatchProof, CommonData, ProverData};
use p3_field::PrimeCharacteristicRing;
use p3_matrix::dense::RowMajorMatrix;

use crate::Val;
use crate::air::{TallyAir, fill_tally, public_values};
use crate::native::{
    ChunkEnd, ChunkPublic, ChunkWitness, RelationError, TallyContext, check_chunk, chunk_inputs,
};
use crate::table::{TallyTable, fill_ring};

/// `0x43` for P8, `0x44` for P16: never a ballot proof's version byte.
pub const TALLY_PROOF_VERSION: u8 = 0x40 | LOG_BLOWUP as u8;
pub const MAX_TALLY_PROOF_BYTES: usize = 64 << 20;
/// Proofs drawn before giving up on a base-field LogUp `beta` (circuit STATEMENT.md §BLIND).
const PROVE_ATTEMPTS: usize = 3;

#[derive(Debug, thiserror::Error)]
pub enum TallyError {
    #[error(transparent)]
    Relation(#[from] RelationError),
    #[error(transparent)]
    Stark(#[from] StarkError),
    #[error(transparent)]
    Config(#[from] ConfigError),
    #[error("proof encoding: {0}")]
    Postcard(postcard::Error),
    #[error("proof bytes: {0}")]
    Wire(&'static str),
    #[error("lookup challenge in the base field: the blind ring would not hide the terminals")]
    BaseFieldChallenge,
    #[error("chain: {0}")]
    Chain(&'static str),
}

/// The tables, heights and public values of one chunk, from its public side alone.
pub struct Statement {
    pub tables: Vec<TallyTable>,
    pub heights: Vec<usize>,
    pub pvs: Vec<Vec<Val>>,
}

impl Statement {
    pub fn new(p: &ChunkPublic) -> Result<Self, TallyError> {
        let tally = TallyAir::new(p)?;
        let keccak = KeccakTable::with_perms(tally.perms()).map_err(|_| RelationError::Shape)?;
        let tables = vec![TallyTable::Tally(tally), TallyTable::Keccak(keccak)];
        let heights = tables.iter().map(TallyTable::height).collect();
        Ok(Self {
            tables,
            heights,
            pvs: vec![public_values(p), vec![]],
        })
    }

    pub fn tally(&self) -> &TallyAir {
        match &self.tables[0] {
            TallyTable::Tally(a) => a,
            TallyTable::Keccak(_) => unreachable!("instance 0 is T_tally"),
        }
    }

    /// Full-width traces of both tables (ring columns zero) for the permutation inputs.
    pub fn traces(&self, inputs: &[[u64; 25]]) -> Vec<RowMajorMatrix<Val>> {
        let ring = circuit::blind::RING_MAIN;
        vec![
            fill_tally(self.tally(), inputs, ring),
            fill_keccak(inputs, self.heights[1]),
        ]
    }

    /// Preprocessed commitment of this chunk, public config only.
    pub fn setup(&self) -> Result<ProverData<Config>, TallyError> {
        Ok(stark::setup(
            &PublicConfig::new(),
            &self.tables,
            &self.heights,
        )?)
    }

    /// Proves `traces` with fresh ring pairs and salts; no native check, the STARK alone
    /// decides. A proof whose LogUp `beta` lies in `F_p` is discarded (§BLIND).
    pub fn prove(
        &self,
        pd: &ProverData<Config>,
        traces: &mut [RowMajorMatrix<Val>],
    ) -> Result<BatchProof<Config>, TallyError> {
        for _ in 0..PROVE_ATTEMPTS {
            fill_ring(
                &self.tables,
                traces,
                &RingValues::from_os(self.tables.len())?,
            );
            let cfg = ProverConfig::from_os()?;
            let proof = stark::prove(&cfg, pd, &self.tables, traces, &self.pvs)?;
            if ring_hides(&self.tables, &self.pvs, &proof, &pd.common) {
                return Ok(proof);
            }
        }
        Err(TallyError::BaseFieldChallenge)
    }

    pub fn verify(
        &self,
        common: &CommonData<Config>,
        proof: &BatchProof<Config>,
    ) -> Result<(), TallyError> {
        stark::verify(
            &PublicConfig::new(),
            common,
            &self.tables,
            &self.heights,
            proof,
            &self.pvs,
        )?;
        if !ring_hides(&self.tables, &self.pvs, proof, common) {
            return Err(TallyError::BaseFieldChallenge);
        }
        Ok(())
    }
}

/// Proves one chunk after checking its relation natively; the traces are wiped afterwards.
pub fn prove_chunk(p: &ChunkPublic, w: &ChunkWitness) -> Result<Vec<u8>, TallyError> {
    check_chunk(p, w)?;
    let st = Statement::new(p)?;
    let pd = st.setup()?;
    let mut traces = st.traces(&chunk_inputs(p, w));
    let proof = st.prove(&pd, &mut traces);
    for t in &mut traces {
        t.values.fill(Val::ZERO);
    }
    encode(&proof?)
}

/// Verifies untrusted proof bytes for a chunk whose public side the verifier holds.
pub fn verify_chunk(p: &ChunkPublic, bytes: &[u8]) -> Result<(), TallyError> {
    let proof = decode(bytes)?;
    let st = Statement::new(p)?;
    let vd = st.setup()?;
    st.verify(&vd.common, &proof)
}

/// What warden `i` publishes per chunk: the entries it covers, its end and its proof.
#[derive(Clone, Debug)]
pub struct ChunkClaim {
    pub first: usize,
    pub count: usize,
    pub end: ChunkEnd,
    pub proof: Vec<u8>,
}

impl ChunkClaim {
    pub fn of(p: &ChunkPublic, proof: Vec<u8>) -> Self {
        Self {
            first: p.first,
            count: p.ballots.len(),
            end: p.end.clone(),
            proof,
        }
    }
}

/// Verifies warden `i`'s whole count and returns its revealed sum. Every chunk's public side
/// comes from `ctx`: its entries from the verifier's counted set, which the claims must tile in
/// order, and its `C_k` from the previous claim; only the last chunk reveals.
pub fn verify_tally(ctx: &TallyContext, claims: &[ChunkClaim]) -> Result<Vec<u64>, TallyError> {
    ctx.check()?;
    if claims.len() != ctx.chunks as usize {
        return Err(TallyError::Chain(
            "claim count is not the announced chunk count",
        ));
    }
    let t = ctx.t();
    let (mut next, mut c_in, mut sum) = (0usize, None, None);
    for (k, c) in (0u32..).zip(claims) {
        let range = c.first..c.first.saturating_add(c.count);
        if c.first != next || c.count == 0 || range.end > ctx.entries.len() {
            return Err(TallyError::Chain(
                "chunks do not tile the counted set in order",
            ));
        }
        let p = ChunkPublic {
            warden: ctx.warden,
            lanes: ctx.lanes,
            t,
            k,
            chunks: ctx.chunks,
            first: c.first,
            ballots: ctx.entries[range.clone()].to_vec(),
            c_in,
            end: c.end.clone(),
        };
        p.check().map_err(|e| match e {
            RelationError::Shape => TallyError::Chain("only the last chunk reveals"),
            e => e.into(),
        })?;
        verify_chunk(&p, &c.proof)?;
        match &c.end {
            ChunkEnd::Commit(x) => c_in = Some(*x),
            ChunkEnd::Reveal(s) => sum = Some(s.clone()),
        }
        next = range.end;
    }
    if next != ctx.entries.len() {
        return Err(TallyError::Chain("chunks do not cover the counted set"));
    }
    sum.ok_or(TallyError::Chain("no chunk reveals"))
}

pub fn encode(p: &BatchProof<Config>) -> Result<Vec<u8>, TallyError> {
    let mut out = vec![TALLY_PROOF_VERSION];
    out.extend_from_slice(&postcard::to_allocvec(p).map_err(TallyError::Postcard)?);
    if out.len() > MAX_TALLY_PROOF_BYTES {
        return Err(TallyError::Wire("over the size cap"));
    }
    Ok(out)
}

/// Strict decoding: size cap first, then the version byte, no trailing bytes.
pub fn decode(bytes: &[u8]) -> Result<BatchProof<Config>, TallyError> {
    if bytes.len() > MAX_TALLY_PROOF_BYTES {
        return Err(TallyError::Wire("over the size cap"));
    }
    match bytes.split_first() {
        Some((&TALLY_PROOF_VERSION, body)) => {
            let (proof, rest) = postcard::take_from_bytes(body).map_err(TallyError::Postcard)?;
            if !rest.is_empty() {
                return Err(TallyError::Wire("trailing bytes"));
            }
            Ok(proof)
        }
        Some(_) => Err(TallyError::Wire("unsupported version")),
        None => Err(TallyError::Wire("empty")),
    }
}
