//! The v2 tally protocol (`TallyProver`, `TallyVerifier`: one opaque proof per warden) and its
//! chunk proofs. The verifier derives the counted entries, the chunking, every chunk's public
//! side and its tables from its own data, never from the proof.

use std::panic::{AssertUnwindSafe, catch_unwind};

use circuit::config::{Config, ConfigError, LOG_BLOWUP, Profile, PublicConfig};
use circuit::tables::keccak::{KeccakTable, fill_keccak};
use p3_batch_stark::{BatchProof, CommonData, ProverData};
use p3_field::PrimeCharacteristicRing;
use p3_keccak_air::NUM_ROUNDS;
use p3_matrix::dense::RowMajorMatrix;
use zeroize::{Zeroize, Zeroizing};

use super::air::{TallyAir, fill_tally, public_values};
use super::native::{
    ChunkPublic, ChunkWitness, RelationError, TallyPublic, TallySecrets, check_chunk, chunk_inputs,
    context_t, plan,
};
use crate::Val;
use crate::chunk::{
    BlobChunk, CHUNK_LOG_HEIGHT, TallyError, decode_blob_as, decode_chunk, encode_blob_as,
    encode_chunk, prove_tables, setup_tables, verify_tables,
};
use crate::native::{ChunkEnd, MAX_LANES, canonical};
use crate::table::TallyTable;

/// Permutations a full chunk's T_keccak holds, `2^14 / 24 = 682`.
pub const CHUNK_PERMS: usize = (1 << CHUNK_LOG_HEIGHT) / NUM_ROUNDS;
/// Entries plus pad blocks of a chunk: `682 − 3`, the rest being `C_k`, the tag and `C_{k+1}`.
pub const CHUNK_BUDGET: usize = CHUNK_PERMS - 3;
/// Entries of a full chunk of consecutive positions: 603 entries and 76 pad blocks.
pub const FULL_CHUNK_ENTRIES: usize = 603;
/// `0x5D` for P8, `0x5E` for P16: never a v1 tally (`0x53`, `0x54`), ballot or complaint version,
/// nor the retired `0x5B`/`0x5C` profile.
pub const TALLY_PROOF_VERSION: u8 = 0x5A + LOG_BLOWUP as u8;
/// The most chunks a tally may have: any log of `2^20` entries, whatever its exclusions (at
/// least 339 entries a chunk), plus the zero chunk. The verifier refuses more.
pub const MAX_CHUNKS: usize = 1 << 12;
/// The v2 profile: every site raised so a tally of up to `MAX_CHUNKS` chunks keeps 100 bits
/// (README §Soundness, `security::composed_security_bits`).
pub const TALLY_V2_PROFILE: Profile = if LOG_BLOWUP == 3 {
    Profile {
        queries: 34,
        batch_pow: 18,
        query_pow: 15,
        commit_pow: 5,
        lookup_pow: 12,
        ood_pow: 6,
    }
} else {
    Profile {
        queries: 25,
        batch_pow: 19,
        query_pow: 17,
        commit_pow: 6,
        lookup_pow: 12,
        ood_pow: 6,
    }
}
.checked();

const _: () = assert!((1usize << 20).div_ceil(CHUNK_BUDGET / 2) < MAX_CHUNKS);

/// The v2 public config.
pub fn public_config() -> PublicConfig {
    PublicConfig::with(&TALLY_V2_PROFILE)
}

const _: () = assert!(FULL_CHUNK_ENTRIES + FULL_CHUNK_ENTRIES.div_ceil(8) == CHUNK_BUDGET);

/// The election side of a tally: `eid`, the lane count `L`, the committee size `ν` (dealers are
/// `1..=ν`) and the threshold `θ`, the fewest zero entries (one per dealer) a tally takes.
#[derive(Clone, Debug)]
pub struct TallyParams {
    pub eid: [u8; 32],
    pub lanes: usize,
    pub nu: usize,
    pub theta: usize,
    cap: usize,
}

impl TallyParams {
    pub fn new(eid: [u8; 32], lanes: usize, nu: usize, theta: usize) -> Self {
        Self {
            eid,
            lanes,
            nu,
            theta,
            cap: CHUNK_BUDGET,
        }
    }

    /// A smaller chunk budget, so tests prove multi-chunk tallies in milliseconds.
    #[cfg(test)]
    pub(crate) fn with_capacity(
        eid: [u8; 32],
        lanes: usize,
        nu: usize,
        theta: usize,
        cap: usize,
    ) -> Self {
        Self {
            eid,
            lanes,
            nu,
            theta,
            cap,
        }
    }

    /// Permutations per chunk for entries and pad blocks: `CHUNK_BUDGET` outside tests.
    pub fn cap(&self) -> usize {
        self.cap
    }

    /// Checks the public inputs both sides share and returns every chunk's items.
    fn chunks(&self, p: &TallyPublic) -> Result<Vec<Vec<super::native::Item>>, TallyError> {
        if !(1..=MAX_LANES).contains(&self.lanes) {
            return Err(RelationError::Shape.into());
        }
        if !canonical(p.sum, self.lanes) {
            return Err(RelationError::Encoding.into());
        }
        p.check_dealers(&self.eid, self.nu, self.theta)?;
        let items = p.chunk_items(self.lanes, self.cap)?;
        if items.len() > MAX_CHUNKS {
            return Err(RelationError::Shape.into());
        }
        Ok(items)
    }
}

/// Warden `i`'s prover: one proof blob for its whole tally.
pub struct TallyProver {
    params: TallyParams,
}

impl TallyProver {
    pub fn new(params: TallyParams) -> Self {
        Self { params }
    }

    /// Proves that `p.sum` is warden `p.warden`'s flagged sum over the counted entries plus its
    /// zero-entry shares, under the keys `s`.
    pub fn prove(&self, p: &TallyPublic, s: &TallySecrets) -> Result<Vec<u8>, TallyError> {
        let m = self.params.chunks(p)?.len();
        let mut salts = Zeroizing::new(vec![[0u8; 32]; m - 1]);
        for x in salts.iter_mut() {
            getrandom::fill(x).map_err(ConfigError::Entropy)?;
        }
        self.prove_with_salts(p, s, &salts)
    }

    /// `prove` with the boundary salts given, for reproducible tests and tampered chains.
    pub(crate) fn prove_with_salts(
        &self,
        p: &TallyPublic,
        s: &TallySecrets,
        salts: &[[u8; 32]],
    ) -> Result<Vec<u8>, TallyError> {
        self.params.chunks(p)?;
        let tp = &self.params;
        let chunks = plan(&tp.eid, tp.lanes, p, s, tp.cap, salts)?;
        if chunks.last().map(|(c, _)| &c.end) != Some(&ChunkEnd::Reveal(p.sum.to_vec())) {
            return Err(RelationError::Reveal.into());
        }
        let mut blob = Vec::with_capacity(chunks.len());
        for (c, w) in &chunks {
            let c_out = match c.end {
                ChunkEnd::Commit(x) => Some(x),
                ChunkEnd::Reveal(_) => None,
            };
            blob.push((c_out, prove_chunk(c, w, tp.cap)?));
        }
        encode_blob(&blob)
    }
}

/// Anyone's verifier of warden proofs.
pub struct TallyVerifier {
    params: TallyParams,
}

impl TallyVerifier {
    pub fn new(params: TallyParams) -> Self {
        Self { params }
    }

    /// Verifies untrusted `proof` bytes for warden `p.warden`'s `p.sum`; never panics.
    pub fn verify(&self, p: &TallyPublic, proof: &[u8]) -> Result<(), TallyError> {
        catch_unwind(AssertUnwindSafe(|| self.verify_inner(p, proof)))
            .unwrap_or(Err(TallyError::Panic))
    }

    fn verify_inner(&self, p: &TallyPublic, proof: &[u8]) -> Result<(), TallyError> {
        let tp = &self.params;
        let parts = tp.chunks(p)?;
        let m = parts.len();
        let blob = decode_blob(proof, m)?;
        if blob.len() != m {
            return Err(TallyError::Chain("chunk proofs are not the derived count"));
        }
        let chunks = m as u32;
        let t = context_t(&tp.eid, p.warden, &p.freeze, chunks);
        let mut c_in = None;
        for ((k, items), (c_out, bytes)) in (0u32..).zip(parts).zip(&blob) {
            let end = match (c_out, k + 1 == chunks) {
                (Some(c), false) => ChunkEnd::Commit(*c),
                (None, true) => ChunkEnd::Reveal(p.sum.to_vec()),
                _ => return Err(TallyError::Chain("only the last chunk reveals")),
            };
            let chunk = ChunkPublic {
                warden: p.warden,
                lanes: tp.lanes,
                t,
                hf: p.hf,
                k,
                chunks,
                items,
                c_in,
                end,
            };
            verify_chunk(&chunk, bytes, tp.cap)?;
            c_in = *c_out;
        }
        Ok(())
    }
}

pub(crate) fn encode_blob(chunks: &[BlobChunk]) -> Result<Vec<u8>, TallyError> {
    encode_blob_as(TALLY_PROOF_VERSION, chunks)
}

pub(crate) fn decode_blob(bytes: &[u8], m: usize) -> Result<Vec<BlobChunk>, TallyError> {
    decode_blob_as(TALLY_PROOF_VERSION, bytes, m)
}

/// The tables, heights and public values of one chunk, from its public side alone.
pub struct Statement {
    pub tables: Vec<TallyTable>,
    pub heights: Vec<usize>,
    pub pvs: Vec<Vec<Val>>,
}

impl Statement {
    /// Refuses a chunk whose entries and pad blocks exceed `cap` permutations.
    pub fn new(p: &ChunkPublic, cap: usize) -> Result<Self, TallyError> {
        let tally = TallyAir::new(p)?;
        if p.cost() > cap {
            return Err(RelationError::Shape.into());
        }
        let keccak = KeccakTable::with_perms(tally.perms()).map_err(|_| RelationError::Shape)?;
        let tables = vec![TallyTable::TallyV2(tally), TallyTable::Keccak(keccak)];
        let heights = tables.iter().map(TallyTable::height).collect();
        Ok(Self {
            tables,
            heights,
            pvs: vec![public_values(p), vec![]],
        })
    }

    pub fn tally(&self) -> &TallyAir {
        match &self.tables[0] {
            TallyTable::TallyV2(a) => a,
            _ => unreachable!("instance 0 is T_tally v2"),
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

    pub fn setup(&self) -> Result<ProverData<Config>, TallyError> {
        setup_tables(&TALLY_V2_PROFILE, &self.tables, &self.heights)
    }

    pub fn prove(
        &self,
        pd: &ProverData<Config>,
        traces: &mut [RowMajorMatrix<Val>],
    ) -> Result<BatchProof<Config>, TallyError> {
        prove_tables(&TALLY_V2_PROFILE, &self.tables, &self.pvs, pd, traces)
    }

    pub fn verify(
        &self,
        common: &CommonData<Config>,
        proof: &BatchProof<Config>,
    ) -> Result<(), TallyError> {
        let (t, h) = (&self.tables, &self.heights);
        verify_tables(&TALLY_V2_PROFILE, t, h, &self.pvs, common, proof)
    }

    /// Conjectured and proven bits under the v2 profile.
    pub fn bits(&self) -> crate::security::Bits {
        crate::security::profile_bits(&self.tables, &self.heights, &TALLY_V2_PROFILE)
    }

    /// The chunk's error in bits under the v2 profile, all its terms summed.
    pub fn chunk_bits(&self) -> f64 {
        crate::security::chunk_bits(&self.tables, &self.heights, &TALLY_V2_PROFILE)
    }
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

/// One chunk's proof bytes against its public side, as `TallyVerifier` derives it.
pub(crate) fn verify_chunk(p: &ChunkPublic, bytes: &[u8], cap: usize) -> Result<(), TallyError> {
    let proof = decode_chunk(bytes)?;
    let st = Statement::new(p, cap)?;
    let vd = st.setup()?;
    st.verify(&vd.common, &proof)
}
