//! The selection protocol (README §Protocol): `prove_selection` (the hub) and `verify_selection`
//! (anyone). Round 1 commits every chunk's private data (`D_x`); the LogUp challenges come from
//! all of them; round 2 proves the chunks in order, chained by salted boundary commitments `C_x`.
//! The verifier derives the chunking, every chunk's public side and its tables from its own data.

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;

use circuit::blind::{RING_MAIN, RingValues, ring_hides_with};
use circuit::config::{
    Challenge, Config, ConfigError, LOG_BLOWUP, Profile, ProverConfig, PublicConfig,
};
use circuit::stark::{self, StarkError};
use circuit::tables::keccak::{KeccakTable, fill_keccak};
use p3_batch_stark::{BatchProof, CommonData, ProverData};
use p3_field::{PrimeCharacteristicRing, PrimeField64};
use p3_matrix::dense::RowMajorMatrix;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use crate::Val;
use crate::census::{CensusAir, RangeAir, fill_census, fill_range};
use crate::hash::{HashAir, HashValues, Row, entry_contrib, fill_hash};
use crate::logup::Challenges;
use crate::native::{
    HDR, KIND_CHAIN, KIND_COMMIT, RelationError, Selection, SelectionPublic, SelectionWitness,
    check_witness, digest_of, flag_poly, handle_input, pad_input, padded_state, permute, tag_input,
    words,
};
use crate::plan::{BLOCK_LIMBS, Caps, ChunkPublic, Range, blocks, ranges};
use crate::sort::{SortAir, SortRow, fill_sort, sort_contrib};
use crate::table::{SelTable, fill_ring};

/// The selection profile: every site raised so a whole proof of up to `MAX_CHUNKS` chunks keeps
/// 100 bits (README §Soundness, `security::composed_security_bits`).
pub const SELECTION_PROFILE: Profile = if LOG_BLOWUP == 3 {
    Profile {
        queries: 34,
        batch_pow: 15,
        query_pow: 12,
        commit_pow: 2,
        lookup_pow: 11,
        ood_pow: 3,
    }
} else {
    Profile {
        queries: 24,
        batch_pow: 16,
        query_pow: 18,
        commit_pow: 3,
        lookup_pow: 11,
        ood_pow: 3,
    }
}
.checked();
/// `0x85` for P8, `0x86` for P16: never a ballot, tally (`0x5x`), complaint (`0x6x`) or zero
/// (`0x7x`) version, nor the retired `0x83`/`0x84` statement with public positions.
pub const SELECTION_PROOF_VERSION: u8 = 0x82 + LOG_BLOWUP as u8;
/// A full chunk's proof is about 1 MB (README §Measurements).
pub const MAX_CHUNK_PROOF_BYTES: usize = 3 << 20;
/// Per-chunk framing in the blob: `D_x`, the optional `C_{x+1}` and length prefixes.
const CHUNK_FRAMING: usize = 96;
/// Proofs drawn before giving up on a base-field LogUp `beta` (circuit STATEMENT.md §BLIND).
const PROVE_ATTEMPTS: usize = 3;

#[derive(Debug, thiserror::Error)]
pub enum SelectionError {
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
    #[error("a global LogUp denominator is zero; prove again with fresh salts")]
    Denominator,
    #[error("chain: {0}")]
    Chain(&'static str),
    #[error("n_selected is below min_selected")]
    MinSelected,
    #[error("the verifier panicked")]
    Panic,
}

pub fn public_config() -> PublicConfig {
    PublicConfig::with(&SELECTION_PROFILE)
}

/// One chunk in the blob: `D_x`, `C_{x+1}` unless last, and the chunk's proof bytes.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct BlobChunk {
    pub d: [u8; 32],
    pub c_out: Option<[u8; 32]>,
    pub proof: Vec<u8>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct Blob {
    pub n_selected: u64,
    pub chunks: Vec<BlobChunk>,
}

/// `T = H("selection-challenge", statement digest || version || c_e || c_t || m || D_0 || … ||
/// D_{m−1})`, the capacities and `m` as u32 LE.
pub fn challenge_seed(digest: &[u8; 32], caps: Caps, ds: &[[u8; 32]]) -> [u8; 32] {
    let u32le = |x: usize| (x as u32).to_le_bytes();
    let (ce, ct, m) = (u32le(caps.entries), u32le(caps.census), u32le(ds.len()));
    let mut parts: Vec<&[u8]> = vec![digest, &[SELECTION_PROOF_VERSION], &ce, &ct, &m];
    parts.extend(ds.iter().map(|d| &d[..]));
    wardens_crypto::h("selection-challenge", &parts)
}

/// The tables, heights and public values of one chunk, from its public side alone.
pub struct Statement {
    pub chunk: Arc<ChunkPublic>,
    pub tables: Vec<SelTable>,
    pub heights: Vec<usize>,
    pub pvs: Vec<Vec<Val>>,
}

impl Statement {
    pub fn new(c: ChunkPublic) -> Result<Self, SelectionError> {
        if !c.well_formed() {
            return Err(RelationError::Shape.into());
        }
        let c = Arc::new(c);
        let keccak = KeccakTable::with_perms(c.perms()).map_err(|_| RelationError::Shape)?;
        let hash = HashAir::new(c.clone());
        let pvs = vec![hash.public_values(), c.ch.pvs(), c.ch.pvs(), vec![], vec![]];
        let tables = vec![
            SelTable::Hash(hash),
            SelTable::Sort(SortAir { c: c.clone() }),
            SelTable::Census(CensusAir { c: c.clone() }),
            SelTable::Range(RangeAir),
            SelTable::Keccak(keccak),
        ];
        let heights = tables.iter().map(SelTable::height).collect();
        Ok(Self {
            chunk: c,
            tables,
            heights,
            pvs,
        })
    }

    pub fn hash(&self) -> &HashAir {
        match &self.tables[0] {
            SelTable::Hash(a) => a,
            _ => unreachable!("instance 0 is T_hash"),
        }
    }

    pub fn sort(&self) -> &SortAir {
        match &self.tables[1] {
            SelTable::Sort(a) => a,
            _ => unreachable!("instance 1 is T_sort"),
        }
    }

    pub fn census(&self) -> &CensusAir {
        match &self.tables[2] {
            SelTable::Census(a) => a,
            _ => unreachable!("instance 2 is T_census"),
        }
    }

    /// Preprocessed commitment, public config only.
    pub fn setup(&self) -> Result<ProverData<Config>, SelectionError> {
        Ok(stark::setup(&public_config(), &self.tables, &self.heights)?)
    }

    /// Proves `traces` with ring pairs and salts hedged with `mix`; no native check, the STARK
    /// alone decides. A proof whose LogUp `beta` lies in `F_p` is discarded (§BLIND).
    pub fn prove(
        &self,
        pd: &ProverData<Config>,
        traces: &mut [RowMajorMatrix<Val>],
        mix: &[u8; 32],
    ) -> Result<BatchProof<Config>, SelectionError> {
        for _ in 0..PROVE_ATTEMPTS {
            let rho = RingValues::hedged(self.tables.len(), mix)?;
            fill_ring(&self.tables, traces, &rho);
            let cfg = ProverConfig::hedged_with(&SELECTION_PROFILE, mix)?;
            let proof = stark::prove(&cfg, pd, &self.tables, traces, &self.pvs)?;
            if ring_hides_with(
                &public_config(),
                &self.tables,
                &self.pvs,
                &proof,
                &pd.common,
            ) {
                return Ok(proof);
            }
        }
        Err(SelectionError::BaseFieldChallenge)
    }

    pub fn verify(
        &self,
        common: &CommonData<Config>,
        proof: &BatchProof<Config>,
    ) -> Result<(), SelectionError> {
        stark::verify(
            &public_config(),
            common,
            &self.tables,
            &self.heights,
            proof,
            &self.pvs,
        )?;
        if !ring_hides_with(&public_config(), &self.tables, &self.pvs, proof, common) {
            return Err(SelectionError::BaseFieldChallenge);
        }
        Ok(())
    }
}

/// Every value the prover's traces are filled from. Honest from `honest`; tests edit it to build
/// cheating proofs without the native checks.
#[derive(Clone)]
pub(crate) struct Assignment {
    /// The eid the handle blocks absorb.
    pub eid: [u8; 32],
    pub vids: Vec<[u8; 32]>,
    pub rhos: Vec<[u8; 32]>,
    /// The entry side's `seq`, committed with the entry's bits.
    pub seqs: Vec<u32>,
    pub dummy: Vec<bool>,
    pub bit: Vec<bool>,
    /// `F_k`'s coefficients `1..θ` per entry.
    pub coefs: Vec<Vec<u64>>,
    pub sorted: Vec<SortRow>,
    /// First-difference position overrides, per sorted row.
    pub pos: Vec<Option<usize>>,
    /// Multiplicity per table row.
    pub mult: Vec<u64>,
    pub tag_keys: Vec<[u8; 32]>,
    pub pad_keys: Vec<[u8; 32]>,
    /// Added to every pad block index the pad rows absorb.
    pub pad_shift: u64,
    pub d_salts: Vec<[u8; 32]>,
    /// The salt of boundary `y` at `y − 1`.
    pub c_salts: Vec<[u8; 32]>,
    /// `(chunk, position, limb)`: a committed data limb replaced.
    pub commit_tweak: Option<(usize, usize, u16)>,
    /// Chunk whose second commit block does not chain from the first.
    pub break_chain: Option<usize>,
    /// `(chunk, v)`: the first T_census padding row gets `m = 1` and inverse `v`.
    pub census_fix: Option<(usize, Challenge)>,
    /// `(boundary y, row)`: `C_y` carries `row` as chunk `y`'s first sorted row.
    pub fake_first: Option<(usize, SortRow)>,
    /// `(boundary y, δ)`: `C_y` carries the running sum plus `δ`.
    pub acc_shift: Option<(usize, Challenge)>,
    /// `(boundary y, δ)`: `C_y` carries the running count plus `δ`.
    pub cnt_shift: Option<(usize, u64)>,
    /// Edits chunk `x`'s full-width traces after the honest fill.
    pub edit: Option<TraceEdit>,
    pub n_selected: u64,
}

/// A test's edit of chunk `x`'s traces, in instance order.
pub(crate) type TraceEdit =
    Arc<dyn Fn(usize, &Statement, &mut [RowMajorMatrix<Val>]) + Send + Sync>;

impl Drop for Assignment {
    fn drop(&mut self) {
        self.vids.zeroize();
        self.rhos.zeroize();
        self.seqs.zeroize();
        self.dummy.zeroize();
        self.bit.zeroize();
        self.coefs.zeroize();
        self.mult.zeroize();
        self.tag_keys.zeroize();
        self.pad_keys.zeroize();
        self.d_salts.zeroize();
        self.c_salts.zeroize();
        for r in &mut self.sorted {
            r.vid.zeroize();
            r.seq.zeroize();
            r.dummy.zeroize();
            r.bit.zeroize();
        }
    }
}

/// How many entries look up each table row, as the enabled groups send them.
pub(crate) fn multiplicities(
    table: &[([u8; 32], bool)],
    vids: &[[u8; 32]],
    dummy: &[bool],
) -> Vec<u64> {
    let mut m = vec![0u64; table.len()];
    if !crate::groups::on(crate::hash::H_CEN) {
        return m;
    }
    for (v, &d) in vids.iter().zip(dummy) {
        if let Ok(i) = table.binary_search_by(|(id, f)| (f, id).cmp(&(&d, v))) {
            m[i] += 1;
        }
    }
    m
}

impl Assignment {
    pub fn honest(p: &SelectionPublic, w: &SelectionWitness, s: &Selection, salts: Salts) -> Self {
        let vids: Vec<[u8; 32]> = w.openings.iter().map(|o| o.voter_id).collect();
        let coefs = (0..p.n())
            .map(|k| flag_poly(&w.coef_seed, k as u64, p.theta(), s.b[k])[1..].to_vec())
            .collect();
        let sorted = s
            .order
            .iter()
            .map(|&k| SortRow {
                vid: vids[k],
                seq: w.seqs[k],
                dummy: s.dummy[k],
                bit: s.b[k],
            })
            .collect();
        Self {
            eid: p.eid,
            rhos: w.openings.iter().map(|o| o.rho).collect(),
            seqs: w.seqs.clone(),
            mult: multiplicities(&p.table(), &vids, &s.dummy),
            vids,
            dummy: s.dummy.clone(),
            bit: s.b.clone(),
            coefs,
            sorted,
            pos: vec![None; p.n()],
            tag_keys: w.flag_keys.clone(),
            pad_keys: w.flag_keys.clone(),
            pad_shift: 0,
            d_salts: salts.0,
            c_salts: salts.1,
            commit_tweak: None,
            break_chain: None,
            census_fix: None,
            fake_first: None,
            acc_shift: None,
            cnt_shift: None,
            edit: None,
            n_selected: s.n_selected,
        }
    }

    /// The round-1 data limbs of chunk `x`: entries (`dummy + 2b`, `seq`), sorted rows,
    /// multiplicities.
    pub(crate) fn data(&self, x: usize, r: &Range) -> Vec<u16> {
        let mut d: Vec<u16> = (r.e0..r.e1)
            .flat_map(|k| {
                let bits = u16::from(self.dummy[k]) + 2 * u16::from(self.bit[k]);
                [bits, self.seqs[k] as u16, (self.seqs[k] >> 16) as u16]
            })
            .collect();
        for row in &self.sorted[r.e0..r.e1] {
            d.extend(row.limbs());
        }
        for &m in &self.mult[r.c0..r.c1] {
            d.extend([m as u16, (m >> 16) as u16]);
        }
        if let Some((cx, pos, v)) = self.commit_tweak
            && cx == x
        {
            d[pos] = v;
        }
        d
    }

    /// Chunk `x`'s commit block inputs; the last one's digest is `D_x`.
    fn commit_inputs(&self, x: usize, r: &Range) -> Vec<[u64; 25]> {
        let mut data = self.data(x, r);
        let n = blocks(r.e1 - r.e0, r.c1 - r.c0);
        let mut prev = self.d_salts[x];
        let mut out = Vec::with_capacity(n);
        for b in 0..n {
            if b == 1 && self.break_chain == Some(x) {
                prev = prev.map(|v| !v);
            }
            let mut m = Zeroizing::new([0u8; 132]);
            m[..4].copy_from_slice(&[HDR[0], HDR[1], KIND_COMMIT, 0]);
            m[4..36].copy_from_slice(&prev);
            for s in 0..BLOCK_LIMBS {
                let l = data.get(BLOCK_LIMBS * b + s).copied().unwrap_or(0);
                m[36 + 2 * s..38 + 2 * s].copy_from_slice(&l.to_le_bytes());
            }
            let input = padded_state(&*m);
            prev = digest_of(&permute(&input));
            out.push(input);
        }
        data.zeroize();
        out
    }

    /// The first sorted row of chunk `y` (at `r`), carried by `C_y`.
    fn first_row(&self, y: usize, r: &Range) -> Option<SortRow> {
        match self.fake_first {
            Some((fy, row)) if fy == y => Some(row),
            _ => (r.e0 < r.e1).then(|| self.sorted[r.e0]),
        }
    }
}

/// `76 02 0E 00 || T || y || acc || cnt || first row's voter id || seq || salt`, 132 bytes.
fn chain_input(
    t: &[u8; 32],
    y: usize,
    acc: Challenge,
    cnt: u64,
    first: Option<SortRow>,
    salt: &[u8; 32],
) -> [u64; 25] {
    let mut m = Zeroizing::new([0u8; 132]);
    m[..4].copy_from_slice(&[HDR[0], HDR[1], KIND_CHAIN, 0]);
    m[4..36].copy_from_slice(t);
    m[36..40].copy_from_slice(&(y as u32).to_le_bytes());
    for (q, c) in crate::logup::coords(acc).iter().enumerate() {
        m[40 + 8 * q..48 + 8 * q].copy_from_slice(&c.as_canonical_u64().to_le_bytes());
    }
    m[56..64].copy_from_slice(&cnt.to_le_bytes());
    if let Some(f) = first {
        m[64..96].copy_from_slice(&f.vid);
        m[96..100].copy_from_slice(&f.seq.to_le_bytes());
    }
    m[100..132].copy_from_slice(salt);
    padded_state(&*m)
}

/// The hedge of the prover's randomness: its secrets and the statement.
fn hedge_mix(p: &SelectionPublic, w: &SelectionWitness) -> Zeroizing<[u8; 32]> {
    let digest = p.digest();
    let seqs = Zeroizing::new(
        w.seqs
            .iter()
            .flat_map(|s| s.to_le_bytes())
            .collect::<Vec<u8>>(),
    );
    let mut parts: Vec<&[u8]> = vec![&digest, &w.coef_seed, &seqs];
    parts.extend(w.flag_keys.iter().map(|k| &k[..]));
    parts.extend(
        w.openings
            .iter()
            .flat_map(|o| [&o.voter_id[..], &o.rho[..]]),
    );
    Zeroizing::new(wardens_crypto::h_secret("selection-hedge", &parts))
}

/// `BLAKE3(os || mix || label || i)`: a salt that stays secret if either source is sound.
fn hedged_salt(mix: &[u8; 32], label: u8, i: usize) -> Result<[u8; 32], ConfigError> {
    let mut os = Zeroizing::new([0u8; 32]);
    getrandom::fill(&mut *os).map_err(ConfigError::Entropy)?;
    let i = (i as u64).to_le_bytes();
    Ok(wardens_crypto::h_secret(
        "selection-salt",
        &[&*os, mix, &[label], &i],
    ))
}

/// `D_x` salts, one per chunk, and `C_y` salts, one per inner boundary.
pub(crate) type Salts = (Vec<[u8; 32]>, Vec<[u8; 32]>);

pub(crate) fn hedged_salts(mix: &[u8; 32], chunks: usize) -> Result<Salts, ConfigError> {
    let d = (0..chunks)
        .map(|x| hedged_salt(mix, 0, x))
        .collect::<Result<_, _>>()?;
    let c = (1..chunks)
        .map(|y| hedged_salt(mix, 1, y))
        .collect::<Result<_, _>>()?;
    Ok((d, c))
}

/// Round 1 done for an assignment, and round 2's running state: chunk `x` is built after
/// chunk `x − 1`, whose sums open `C_x`.
pub(crate) struct Prover<'a> {
    p: &'a SelectionPublic,
    a: &'a Assignment,
    table: Vec<([u8; 32], bool)>,
    excl: Vec<bool>,
    rs: Vec<Range>,
    commits: Vec<Vec<[u64; 25]>>,
    pub ds: Vec<[u8; 32]>,
    pub t: [u8; 32],
    ch: Challenges,
    acc: Challenge,
    cnt: u64,
    c_in: Option<[u8; 32]>,
}

/// One chunk's statement, its full-width traces (ring columns zero) and `C_{x+1}`.
pub(crate) type BuiltChunk = (Statement, Traces, Option<[u8; 32]>);

/// A chunk's traces, zero-filled when dropped, on error paths too.
pub(crate) struct Traces(pub Vec<RowMajorMatrix<Val>>);

impl core::ops::Deref for Traces {
    type Target = Vec<RowMajorMatrix<Val>>;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl core::ops::DerefMut for Traces {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl Drop for Traces {
    fn drop(&mut self) {
        for t in &mut self.0 {
            t.values.fill(Val::ZERO);
        }
    }
}

impl Drop for Prover<'_> {
    fn drop(&mut self) {
        self.commits.zeroize();
        self.cnt.zeroize();
    }
}

impl<'a> Prover<'a> {
    /// Round 1: every chunk's commit blocks, `D_x`, and the challenges from all of them.
    pub fn new(p: &'a SelectionPublic, caps: Caps, a: &'a Assignment) -> Self {
        let table = p.table();
        let rs = ranges(p.n(), table.len(), caps);
        let commits: Vec<Vec<[u64; 25]>> = (rs.iter().enumerate())
            .map(|(x, r)| a.commit_inputs(x, r))
            .collect();
        let ds: Vec<[u8; 32]> = (commits.iter())
            .map(|c| digest_of(&permute(c.last().expect("one block at least"))))
            .collect();
        let t = challenge_seed(&p.digest(), caps, &ds);
        Self {
            p,
            a,
            excl: p.excluded_bits(),
            table,
            rs,
            commits,
            ds,
            t,
            ch: Challenges::derive(&t),
            acc: Challenge::ZERO,
            cnt: 0,
            c_in: None,
        }
    }

    pub fn chunks(&self) -> usize {
        self.rs.len()
    }

    /// Round 2 for chunk `x`, the next in order.
    pub fn chunk(&mut self, x: usize) -> Result<BuiltChunk, SelectionError> {
        let (p, a, ch, t) = (self.p, self.a, self.ch, self.t);
        let (rs, table) = (&self.rs, &self.table);
        let r = &rs[x];
        let last = x + 1 == rs.len();
        let rows = &a.sorted[r.e0..r.e1];
        let succ = r.e1 > r.e0 && r.e1 < p.n();
        let look = succ.then(|| a.first_row(x + 1, &rs[x + 1])).flatten();
        // The chunk's own contributions, natively, to open `C_{x+1}` before the traces exist.
        let mut tsort = Challenge::ZERO;
        for row in rows {
            tsort += sort_contrib(&ch, row).ok_or(SelectionError::Denominator)?;
        }
        let fix = a.census_fix.filter(|f| f.0 == x).map(|f| f.1);
        let mut tcen = match fix {
            Some(v) if crate::groups::on(crate::census::C_CEN) => -v,
            _ => Challenge::ZERO,
        };
        for ((id, f), &mr) in table[r.c0..r.c1].iter().zip(&a.mult[r.c0..r.c1]) {
            tcen += crate::census::census_contrib(&ch, id, *f, mr)
                .ok_or(SelectionError::Denominator)?;
        }
        let (acc_in, cnt_in) = (self.acc, self.cnt);
        self.acc += tsort + tcen;
        for k in r.e0..r.e1 {
            let (v, _, _) = entry_contrib(&ch, &words(&a.vids[k]), a.seqs[k], a.dummy[k], a.bit[k])
                .ok_or(SelectionError::Denominator)?;
            self.acc += v;
            self.cnt += u64::from(a.bit[k] && !self.excl[k]);
        }
        if let Some((y, d)) = a.acc_shift
            && y == x + 1
        {
            self.acc += d;
        }
        if let Some((y, d)) = a.cnt_shift
            && y == x + 1
        {
            self.cnt += d;
        }
        let mut c_out_input = (!last).then(|| {
            let first = a.first_row(x + 1, &rs[x + 1]);
            chain_input(&t, x + 1, self.acc, self.cnt, first, &a.c_salts[x])
        });
        let c_out = c_out_input.map(|i| digest_of(&permute(&i)));
        let n_sel = last.then_some(a.n_selected);
        let (c_in, d) = (self.c_in, self.ds[x]);
        let cp = ChunkPublic::new(
            p,
            r,
            x,
            rs.len(),
            table,
            &self.excl,
            t,
            d,
            c_in,
            c_out,
            n_sel,
        );
        self.c_in = c_out;
        let st = Statement::new(cp)?;
        let hash = st.hash();
        let inputs: Vec<Option<[u64; 25]>> = (hash.rows().iter())
            .map(|row| {
                row.map(|row| match row {
                    Row::ChainIn => {
                        let first = a.first_row(x, r);
                        chain_input(&t, x, acc_in, cnt_in, first, &a.c_salts[x - 1])
                    }
                    Row::Handle(v) => {
                        let k = r.e0 + v;
                        let h = Zeroizing::new(handle_input(&a.eid, &a.vids[k], &a.rhos[k]));
                        padded_state(&h[..])
                    }
                    Row::Tag(i) => {
                        let m = Zeroizing::new(tag_input(i, &a.tag_keys[usize::from(i) - 1]));
                        padded_state(&m[..])
                    }
                    Row::Pad(i, j) => {
                        let key = &a.pad_keys[usize::from(i) - 1];
                        let m = Zeroizing::new(pad_input(i, key, j + a.pad_shift));
                        padded_state(&m[..])
                    }
                    Row::Commit(b) => self.commits[x][b],
                    Row::ChainOut => c_out_input.expect("not last"),
                })
            })
            .collect();
        let hv = HashValues {
            inputs,
            dummy: a.dummy[r.e0..r.e1].to_vec(),
            bit: a.bit[r.e0..r.e1].to_vec(),
            seqs: a.seqs[r.e0..r.e1].to_vec(),
            coefs: a.coefs[r.e0..r.e1].to_vec(),
            tsort,
            tcen,
        };
        let (sort, _, bytes) = fill_sort(st.sort(), rows, look, &a.pos[r.e0..r.e1], RING_MAIN);
        let (census, _) = fill_census(st.census(), &a.mult[r.c0..r.c1], fix, RING_MAIN);
        let mut perm_inputs: Vec<[u64; 25]> = hv.inputs.iter().flatten().copied().collect();
        let mut traces = Traces(vec![
            fill_hash(hash, &hv, RING_MAIN),
            sort,
            census,
            fill_range(&bytes, RING_MAIN),
            fill_keccak(&perm_inputs, st.heights[4]),
        ]);
        perm_inputs.zeroize();
        c_out_input.zeroize();
        drop(hv);
        if let Some(edit) = &a.edit {
            edit(x, &st, &mut traces);
        }
        Ok((st, traces, c_out))
    }
}

/// Proves `a` against `p` with chunk capacities `caps`, no native check: round 1 commits every
/// chunk, round 2 proves them in order. Traces are wiped after each chunk.
pub(crate) fn prove_assignment(
    p: &SelectionPublic,
    caps: Caps,
    a: &Assignment,
    mix: &[u8; 32],
) -> Result<Vec<u8>, SelectionError> {
    let mut pr = Prover::new(p, caps, a);
    let mut chunks = Vec::with_capacity(pr.chunks());
    for x in 0..pr.chunks() {
        let (st, mut traces, c_out) = pr.chunk(x)?;
        let d = pr.ds[x];
        let pd = st.setup()?;
        let chunk_mix = Zeroizing::new(wardens_crypto::h_secret(
            "selection-chunk-hedge",
            &[mix, &(x as u64).to_le_bytes(), &d],
        ));
        let proof = st.prove(&pd, &mut traces, &chunk_mix);
        drop(traces);
        chunks.push(BlobChunk {
            d,
            c_out,
            proof: encode_chunk(&proof?)?,
        });
    }
    encode_blob(&Blob {
        n_selected: a.n_selected,
        chunks,
    })
}

/// The hub's selection proof: checks the whole relation natively, proves it in chunks and
/// verifies the blob before returning it, so a witness or circuit bug surfaces at the hub.
pub fn prove_selection(
    p: &SelectionPublic,
    w: &SelectionWitness,
) -> Result<Vec<u8>, SelectionError> {
    prove_with_caps(p, w, Caps::protocol(p.nu()))
}

pub(crate) fn prove_with_caps(
    p: &SelectionPublic,
    w: &SelectionWitness,
    caps: Caps,
) -> Result<Vec<u8>, SelectionError> {
    let s = check_witness(p, w)?;
    let mix = hedge_mix(p, w);
    let m = ranges(p.n(), p.census.len() + p.dummies.len(), caps).len();
    let a = Assignment::honest(p, w, &s, hedged_salts(&mix, m)?);
    let blob = prove_assignment(p, caps, &a, &mix)?;
    verify_with_caps(p, caps, &blob)?;
    Ok(blob)
}

/// Verifies untrusted selection-proof bytes against the public side and returns `n_selected`;
/// never panics.
pub fn verify_selection(p: &SelectionPublic, proof: &[u8]) -> Result<u64, SelectionError> {
    catch_unwind(AssertUnwindSafe(|| {
        p.check()?;
        verify_with_caps(p, Caps::protocol(p.nu()), proof)
    }))
    .unwrap_or(Err(SelectionError::Panic))
}

pub(crate) fn verify_with_caps(
    p: &SelectionPublic,
    caps: Caps,
    proof: &[u8],
) -> Result<u64, SelectionError> {
    p.check()?;
    let table = p.table();
    let excl = p.excluded_bits();
    let rs = ranges(p.n(), table.len(), caps);
    let m = rs.len();
    let blob = decode_blob(proof, m)?;
    if blob.chunks.len() != m {
        return Err(SelectionError::Chain(
            "chunk proofs are not the derived count",
        ));
    }
    if (blob.chunks.iter().enumerate()).any(|(x, c)| c.c_out.is_some() != (x + 1 < m)) {
        return Err(SelectionError::Chain(
            "only the last chunk has no outgoing boundary",
        ));
    }
    let n_sel = blob.n_selected;
    if n_sel > p.n() as u64 {
        return Err(SelectionError::Wire("n_selected above the entry count"));
    }
    let ds: Vec<[u8; 32]> = blob.chunks.iter().map(|c| c.d).collect();
    let t = challenge_seed(&p.digest(), caps, &ds);
    let mut c_in = None;
    for (x, (r, c)) in rs.iter().zip(&blob.chunks).enumerate() {
        let n = (x + 1 == m).then_some(n_sel);
        let cp = ChunkPublic::new(p, r, x, m, &table, &excl, t, c.d, c_in, c.c_out, n);
        let st = Statement::new(cp)?;
        let proof = decode_chunk(&c.proof)?;
        let vd = st.setup()?;
        st.verify(&vd.common, &proof)?;
        c_in = c.c_out;
    }
    if n_sel < p.min_selected {
        return Err(SelectionError::MinSelected);
    }
    Ok(n_sel)
}

/// `SELECTION_PROOF_VERSION || postcard(Blob)`.
pub(crate) fn encode_blob(b: &Blob) -> Result<Vec<u8>, SelectionError> {
    let mut out = vec![SELECTION_PROOF_VERSION];
    out.extend_from_slice(&postcard::to_allocvec(b).map_err(SelectionError::Postcard)?);
    Ok(out)
}

/// Strict decoding of a blob of `m` chunks: size cap first, then the version, no trailing bytes,
/// and the body must be the blob's own encoding.
pub(crate) fn decode_blob(bytes: &[u8], m: usize) -> Result<Blob, SelectionError> {
    let cap = m
        .checked_mul(MAX_CHUNK_PROOF_BYTES + CHUNK_FRAMING)
        .and_then(|x| x.checked_add(32))
        .ok_or(SelectionError::Wire("over the size cap"))?;
    if bytes.len() > cap {
        return Err(SelectionError::Wire("over the size cap"));
    }
    match bytes.split_first() {
        Some((&SELECTION_PROOF_VERSION, body)) => {
            let (blob, rest) = postcard::take_from_bytes(body).map_err(SelectionError::Postcard)?;
            if !rest.is_empty() {
                return Err(SelectionError::Wire("trailing bytes"));
            }
            canonical(&blob, body)?;
            Ok(blob)
        }
        Some(_) => Err(SelectionError::Wire("unsupported version")),
        None => Err(SelectionError::Wire("empty")),
    }
}

pub fn encode_chunk(p: &BatchProof<Config>) -> Result<Vec<u8>, SelectionError> {
    let out = postcard::to_allocvec(p).map_err(SelectionError::Postcard)?;
    if out.len() > MAX_CHUNK_PROOF_BYTES {
        return Err(SelectionError::Wire("chunk proof over the size cap"));
    }
    Ok(out)
}

/// Strict decoding of one chunk proof: size cap first, no trailing bytes, its own encoding.
pub fn decode_chunk(bytes: &[u8]) -> Result<BatchProof<Config>, SelectionError> {
    if bytes.len() > MAX_CHUNK_PROOF_BYTES {
        return Err(SelectionError::Wire("chunk proof over the size cap"));
    }
    let (proof, rest) = postcard::take_from_bytes(bytes).map_err(SelectionError::Postcard)?;
    if !rest.is_empty() {
        return Err(SelectionError::Wire("trailing bytes"));
    }
    canonical(&proof, bytes)?;
    Ok(proof)
}

/// `bytes` re-encode from `value` exactly, so each value has one accepted byte string.
fn canonical<T: Serialize>(value: &T, bytes: &[u8]) -> Result<(), SelectionError> {
    match postcard::serialize_with_flavor(value, circuit::wire::Exact::new(bytes)) {
        Ok(true) => Ok(()),
        _ => Err(SelectionError::Wire("non-canonical encoding")),
    }
}
