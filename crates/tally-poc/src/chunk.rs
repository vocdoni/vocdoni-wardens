//! The tally protocol (`TallyProver`, `TallyVerifier`: one opaque proof per warden) and the chunk
//! proofs under it. The verifier derives the chunking, every chunk's public side and its tables
//! from its own data, never from the proof.

use std::panic::{AssertUnwindSafe, catch_unwind};

use circuit::blind::{RingValues, ring_hides_with};
use circuit::config::{Config, ConfigError, LOG_BLOWUP, Profile, ProverConfig, PublicConfig};
use circuit::stark::{self, StarkError};
use circuit::tables::keccak::{KeccakTable, fill_keccak};
use circuit::wire::Exact;
use p3_batch_stark::{BatchProof, CommonData, ProverData};
use p3_field::PrimeCharacteristicRing;
use p3_keccak_air::NUM_ROUNDS;
use p3_matrix::dense::RowMajorMatrix;
use zeroize::{Zeroize, Zeroizing};

use crate::Val;
use crate::air::{TallyAir, fill_tally, public_values};
use crate::native::{
    BallotPublic, ChunkEnd, ChunkPublic, ChunkWitness, MAX_LANES, RelationError, canonical,
    check_chunk, chunk_count, chunk_inputs, context_t, plan,
};
use crate::table::{TallyTable, fill_ring};

/// Ballots a chunk holds when a middle chunk's `cap + 2` permutations fill `2^log_height` rows.
pub const fn capacity(log_height: u32) -> usize {
    (1usize << log_height) / NUM_ROUNDS - 2
}

/// T_keccak height of a full chunk: the largest whose LDE stays under 20 GB at P16.
pub const CHUNK_LOG_HEIGHT: u32 = 14;
/// The protocol's chunk capacity, 680; every chunk but the last holds exactly this many.
pub const CHUNK_CAPACITY: usize = capacity(CHUNK_LOG_HEIGHT);
/// Batch PoW of the tally profile, the fewest bits that keep a full chunk at 100 conjectured bits
/// (`security::tests`); the ballot circuit keeps its own `BATCH_POW_BITS`.
pub const TALLY_BATCH_POW_BITS: usize = if LOG_BLOWUP == 3 { 3 } else { 4 };
/// Relation v1's profile: the ballot's with `TALLY_BATCH_POW_BITS`.
pub const TALLY_PROFILE: Profile = Profile::with_batch_pow(TALLY_BATCH_POW_BITS).checked();
/// `0x53` for P8, `0x54` for P16: never a ballot proof's version byte.
pub const TALLY_PROOF_VERSION: u8 = 0x50 | LOG_BLOWUP as u8;
/// A full chunk's proof is about 0.8 MB at P16 and 1.1 MB at P8 (README §Measurements).
pub const MAX_CHUNK_PROOF_BYTES: usize = 2 << 20;
/// Per-chunk framing in the blob: the optional `C_{k+1}` and two length prefixes.
const CHUNK_FRAMING: usize = 64;
/// Proofs drawn before giving up on a base-field LogUp `beta` (circuit STATEMENT.md §BLIND).
const PROVE_ATTEMPTS: usize = 3;

#[derive(Debug, thiserror::Error)]
pub enum TallyError {
    #[error(transparent)]
    Relation(#[from] RelationError),
    #[error(transparent)]
    RelationV2(#[from] crate::v2::native::RelationError),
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
    #[error("the verifier panicked")]
    Panic,
}

pub fn public_config() -> PublicConfig {
    PublicConfig::with(&TALLY_PROFILE)
}

/// The election side of a tally: `eid` and the lane count `L`.
#[derive(Clone, Debug)]
pub struct TallyParams {
    pub eid: [u8; 32],
    pub lanes: usize,
    cap: usize,
}

impl TallyParams {
    pub fn new(eid: [u8; 32], lanes: usize) -> Self {
        Self {
            eid,
            lanes,
            cap: CHUNK_CAPACITY,
        }
    }

    /// A smaller chunk capacity, so tests prove multi-chunk tallies in milliseconds.
    #[cfg(test)]
    pub(crate) fn with_capacity(eid: [u8; 32], lanes: usize, cap: usize) -> Self {
        Self { eid, lanes, cap }
    }

    /// Ballots per chunk: `CHUNK_CAPACITY` outside tests.
    pub fn cap(&self) -> usize {
        self.cap
    }

    /// Checks the public inputs both sides share and returns the derived chunk count.
    fn check(&self, warden: u8, entries: &[BallotPublic], sum: &[u64]) -> Result<u32, TallyError> {
        if warden == 0 || !(1..=MAX_LANES).contains(&self.lanes) || entries.is_empty() {
            return Err(RelationError::Shape.into());
        }
        if !canonical(sum, self.lanes) || !entries.iter().all(|b| canonical(&b.e, self.lanes)) {
            return Err(RelationError::Encoding.into());
        }
        Ok(chunk_count(entries.len(), self.cap).ok_or(RelationError::Shape)?)
    }
}

/// Warden `i`'s prover: one proof blob for its whole counted set. Relation v1 is test-only: no
/// chunk cap and the ballot's profile, so no composed bound holds for a whole tally (README).
#[deprecated(note = "relation v1 is test-only; use tally_poc::v2")]
pub struct TallyProver {
    params: TallyParams,
}

#[allow(deprecated)]
impl TallyProver {
    pub fn new(params: TallyParams) -> Self {
        Self { params }
    }

    /// Proves that `sum` is the sum of warden `warden`'s shares of `entries` (the counted set in
    /// log order, `digest` its authenticated digest), whose stream keys are `keys`.
    pub fn prove(
        &self,
        warden: u8,
        digest: &[u8; 32],
        entries: &[BallotPublic],
        keys: &[[u8; 32]],
        sum: &[u64],
    ) -> Result<Vec<u8>, TallyError> {
        let m = self.params.check(warden, entries, sum)?;
        let mut salts = Zeroizing::new(vec![[0u8; 32]; m as usize - 1]);
        for s in salts.iter_mut() {
            getrandom::fill(s).map_err(ConfigError::Entropy)?;
        }
        self.prove_with_salts(warden, digest, entries, keys, sum, &salts)
    }

    /// `prove` with the boundary salts given, for reproducible tests and tampered chains.
    pub(crate) fn prove_with_salts(
        &self,
        warden: u8,
        digest: &[u8; 32],
        entries: &[BallotPublic],
        keys: &[[u8; 32]],
        sum: &[u64],
        salts: &[[u8; 32]],
    ) -> Result<Vec<u8>, TallyError> {
        self.params.check(warden, entries, sum)?;
        let p = &self.params;
        let chunks = plan(&p.eid, warden, p.lanes, digest, entries, keys, p.cap, salts)?;
        if chunks.last().map(|(c, _)| &c.end) != Some(&ChunkEnd::Reveal(sum.to_vec())) {
            return Err(RelationError::Reveal.into());
        }
        let mut blob = Vec::with_capacity(chunks.len());
        for (c, w) in &chunks {
            let c_out = match c.end {
                ChunkEnd::Commit(x) => Some(x),
                ChunkEnd::Reveal(_) => None,
            };
            blob.push((c_out, prove_chunk(c, w, p.cap)?));
        }
        encode_blob(&blob)
    }
}

/// Anyone's verifier of warden proofs. Test-only, as `TallyProver`.
#[deprecated(note = "relation v1 is test-only; use tally_poc::v2")]
pub struct TallyVerifier {
    params: TallyParams,
}

#[allow(deprecated)]
impl TallyVerifier {
    pub fn new(params: TallyParams) -> Self {
        Self { params }
    }

    /// Verifies untrusted `proof` bytes for warden `warden`'s `sum` over `entries`; never panics.
    pub fn verify(
        &self,
        warden: u8,
        digest: &[u8; 32],
        entries: &[BallotPublic],
        sum: &[u64],
        proof: &[u8],
    ) -> Result<(), TallyError> {
        catch_unwind(AssertUnwindSafe(|| {
            self.verify_inner(warden, digest, entries, sum, proof)
        }))
        .unwrap_or(Err(TallyError::Panic))
    }

    fn verify_inner(
        &self,
        warden: u8,
        digest: &[u8; 32],
        entries: &[BallotPublic],
        sum: &[u64],
        proof: &[u8],
    ) -> Result<(), TallyError> {
        let p = &self.params;
        let m = self.params.check(warden, entries, sum)?;
        let blob = decode_blob(proof, m as usize)?;
        if blob.len() != m as usize {
            return Err(TallyError::Chain("chunk proofs are not the derived count"));
        }
        let t = context_t(&p.eid, warden, digest, m);
        let mut c_in = None;
        for ((k, part), (c_out, bytes)) in (0u32..).zip(entries.chunks(p.cap)).zip(&blob) {
            let end = match (c_out, k + 1 == m) {
                (Some(c), false) => ChunkEnd::Commit(*c),
                (None, true) => ChunkEnd::Reveal(sum.to_vec()),
                _ => return Err(TallyError::Chain("only the last chunk reveals")),
            };
            let chunk = ChunkPublic {
                warden,
                lanes: p.lanes,
                t,
                k,
                chunks: m,
                ballots: part.to_vec(),
                c_in,
                end,
            };
            verify_chunk(&chunk, bytes, p.cap)?;
            c_in = *c_out;
        }
        Ok(())
    }
}

/// One chunk in the blob: `C_{k+1}` unless last, and the chunk's proof bytes.
pub(crate) type BlobChunk = (Option<[u8; 32]>, Vec<u8>);

/// `TALLY_PROOF_VERSION || postcard([BlobChunk])`.
pub(crate) fn encode_blob(chunks: &[BlobChunk]) -> Result<Vec<u8>, TallyError> {
    encode_blob_as(TALLY_PROOF_VERSION, chunks)
}

pub(crate) fn decode_blob(bytes: &[u8], m: usize) -> Result<Vec<BlobChunk>, TallyError> {
    decode_blob_as(TALLY_PROOF_VERSION, bytes, m)
}

/// `version || postcard([BlobChunk])`.
pub(crate) fn encode_blob_as(version: u8, chunks: &[BlobChunk]) -> Result<Vec<u8>, TallyError> {
    let mut out = vec![version];
    out.extend_from_slice(&postcard::to_allocvec(chunks).map_err(TallyError::Postcard)?);
    Ok(out)
}

/// Strict decoding of a blob of `m` chunks: size cap first, then the version, no trailing bytes,
/// and the body must be the blob's own encoding.
pub(crate) fn decode_blob_as(
    version: u8,
    bytes: &[u8],
    m: usize,
) -> Result<Vec<BlobChunk>, TallyError> {
    let cap = m
        .checked_mul(MAX_CHUNK_PROOF_BYTES + CHUNK_FRAMING)
        .and_then(|x| x.checked_add(16))
        .ok_or(TallyError::Wire("over the size cap"))?;
    if bytes.len() > cap {
        return Err(TallyError::Wire("over the size cap"));
    }
    match bytes.split_first() {
        Some((&v, body)) if v == version => {
            let (blob, rest) = postcard::take_from_bytes(body).map_err(TallyError::Postcard)?;
            if !rest.is_empty() {
                return Err(TallyError::Wire("trailing bytes"));
            }
            let blob: Vec<BlobChunk> = blob;
            if postcard::serialize_with_flavor(&blob, Exact::new(body)) != Ok(true) {
                return Err(TallyError::Wire("non-canonical encoding"));
            }
            Ok(blob)
        }
        Some(_) => Err(TallyError::Wire("unsupported version")),
        None => Err(TallyError::Wire("empty")),
    }
}

/// The tables, heights and public values of one chunk, from its public side alone.
pub struct Statement {
    pub tables: Vec<TallyTable>,
    pub heights: Vec<usize>,
    pub pvs: Vec<Vec<Val>>,
}

impl Statement {
    /// Refuses a chunk of more than `cap` ballots.
    pub fn new(p: &ChunkPublic, cap: usize) -> Result<Self, TallyError> {
        if p.ballots.len() > cap {
            return Err(RelationError::Shape.into());
        }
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
            _ => unreachable!("instance 0 is T_tally"),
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
        setup_tables(&TALLY_PROFILE, &self.tables, &self.heights)
    }

    /// Proves `traces` with fresh ring pairs and salts; no native check, the STARK alone
    /// decides. A proof whose LogUp `beta` lies in `F_p` is discarded (§BLIND).
    pub fn prove(
        &self,
        pd: &ProverData<Config>,
        traces: &mut [RowMajorMatrix<Val>],
    ) -> Result<BatchProof<Config>, TallyError> {
        prove_tables(&TALLY_PROFILE, &self.tables, &self.pvs, pd, traces)
    }

    pub fn verify(
        &self,
        common: &CommonData<Config>,
        proof: &BatchProof<Config>,
    ) -> Result<(), TallyError> {
        verify_tables(
            &TALLY_PROFILE,
            &self.tables,
            &self.heights,
            &self.pvs,
            common,
            proof,
        )
    }
}

/// Preprocessed commitment of a chunk's tables (relation v1 or v2), public config only.
pub(crate) fn setup_tables(
    profile: &Profile,
    tables: &[TallyTable],
    heights: &[usize],
) -> Result<ProverData<Config>, TallyError> {
    Ok(stark::setup(&PublicConfig::with(profile), tables, heights)?)
}

pub(crate) fn prove_tables(
    profile: &Profile,
    tables: &[TallyTable],
    pvs: &[Vec<Val>],
    pd: &ProverData<Config>,
    traces: &mut [RowMajorMatrix<Val>],
) -> Result<BatchProof<Config>, TallyError> {
    let public = PublicConfig::with(profile);
    for _ in 0..PROVE_ATTEMPTS {
        fill_ring(tables, traces, &RingValues::from_os(tables.len())?);
        let proof = stark::prove(
            &ProverConfig::from_os_with(profile)?,
            pd,
            tables,
            traces,
            pvs,
        )?;
        if ring_hides_with(&public, tables, pvs, &proof, &pd.common) {
            return Ok(proof);
        }
    }
    Err(TallyError::BaseFieldChallenge)
}

pub(crate) fn verify_tables(
    profile: &Profile,
    tables: &[TallyTable],
    heights: &[usize],
    pvs: &[Vec<Val>],
    common: &CommonData<Config>,
    proof: &BatchProof<Config>,
) -> Result<(), TallyError> {
    let public = PublicConfig::with(profile);
    stark::verify(&public, common, tables, heights, proof, pvs)?;
    if !ring_hides_with(&public, tables, pvs, proof, common) {
        return Err(TallyError::BaseFieldChallenge);
    }
    Ok(())
}

/// One chunk's proof after checking its relation natively; inputs and traces are wiped after.
pub(crate) fn prove_chunk(
    p: &ChunkPublic,
    w: &ChunkWitness,
    cap: usize,
) -> Result<Vec<u8>, TallyError> {
    check_chunk(p, w)?;
    let st = Statement::new(p, cap)?;
    let pd = st.setup()?;
    let mut inputs = chunk_inputs(p, w);
    let mut traces = st.traces(&inputs);
    inputs.zeroize();
    let proof = st.prove(&pd, &mut traces);
    for t in &mut traces {
        t.values.fill(Val::ZERO);
    }
    encode_chunk(&proof?)
}

/// One chunk's proof bytes against its public side, as `TallyVerifier` derives it; internal,
/// since only the verifier's derivation makes the public side trustworthy.
pub(crate) fn verify_chunk(p: &ChunkPublic, bytes: &[u8], cap: usize) -> Result<(), TallyError> {
    let proof = decode_chunk(bytes)?;
    let st = Statement::new(p, cap)?;
    let vd = st.setup()?;
    st.verify(&vd.common, &proof)
}

pub fn encode_chunk(p: &BatchProof<Config>) -> Result<Vec<u8>, TallyError> {
    let out = postcard::to_allocvec(p).map_err(TallyError::Postcard)?;
    if out.len() > MAX_CHUNK_PROOF_BYTES {
        return Err(TallyError::Wire("chunk proof over the size cap"));
    }
    Ok(out)
}

/// Strict decoding of one chunk proof: size cap first, no trailing bytes, its own encoding.
pub fn decode_chunk(bytes: &[u8]) -> Result<BatchProof<Config>, TallyError> {
    if bytes.len() > MAX_CHUNK_PROOF_BYTES {
        return Err(TallyError::Wire("chunk proof over the size cap"));
    }
    let (proof, rest) = postcard::take_from_bytes(bytes).map_err(TallyError::Postcard)?;
    if !rest.is_empty() {
        return Err(TallyError::Wire("trailing bytes"));
    }
    let proof: BatchProof<Config> = proof;
    if postcard::serialize_with_flavor(&proof, Exact::new(bytes)) != Ok(true) {
        return Err(TallyError::Wire("non-canonical encoding"));
    }
    Ok(proof)
}
