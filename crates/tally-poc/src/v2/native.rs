//! Native reference of tally relation v2 (README §Relation v2): flagged shares of the counted
//! log entries, unflagged zero-package shares, the pad stream and the flag-key tag. The prover
//! checks every chunk here before building traces; tests cross-check it against Python vectors.

use core::ops::Range;

use ballot::keccak_ref::shake256;
use p3_field::{PrimeCharacteristicRing, PrimeField64};
use wardens_crypto::ballot_ctx;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::Val;
use crate::native::{
    BallotPublic, ChunkEnd, HDR_FORMAT, HDR0, MAX_LANES, P, add, canonical, commit, open,
    padded_state, share, stream_input, tally_input,
};

/// Header kinds of the flag pads (`76 02 0A i`), the flag-key tag (`76 02 0B i`) and the zero
/// crate's dealer handle (`76 02 0C 00`).
pub const KIND_PAD: u8 = 0x0A;
pub const KIND_FLAG_TAG: u8 = 0x0B;
pub const KIND_DEALER: u8 = 0x0C;
/// Pads per pad block: 16-byte chunks of the first 128 squeeze bytes.
pub const PADS_PER_BLOCK: u32 = 8;
/// `76 02 0A i || Kf || j as u64 LE`.
pub const PAD_LEN: usize = 44;
/// `76 02 0B i || Kf`.
pub const TAG_LEN: usize = 36;
const CONTEXT_TAG: &[u8] = b"vocdoni-wardens tally-context v2";

/// One logged ballot entry as warden `i` tallies it: the public record and `f~_{k,i}`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LogEntry {
    pub ballot: BallotPublic,
    /// The masked flag `f~_{k,i} = F_k(i) + pad_i(k)`, canonical.
    pub flag: u64,
}

/// A valid zero package as warden `i` tallies it: the warden's `(ctx, e, h)` and, when the caller
/// has them, its dealer `d` and package nonce. The wardens traits pass `(ctx, e, h)` only, as their
/// callers check each zero package's dealer handle and signature themselves.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ZeroEntry {
    pub dealer: Option<(u8, [u8; 32])>,
    pub ballot: BallotPublic,
}

impl ZeroEntry {
    /// Whether `ctx` is dealer `d`'s, `ballot_ctx(eid, t_d, nonce)`, as the zero package's.
    pub fn is_dealers(&self, eid: &[u8; 32], dealer: u8, nonce: &[u8; 32]) -> bool {
        let t = dealer_handle(eid, dealer);
        dealer != 0 && self.ballot.ctx == ballot_ctx(eid, &t, nonce)
    }
}

/// `t_d = SHAKE256(76 02 0C 00 || eid || d)[0..32]`, the zero crate's dealer handle.
pub fn dealer_handle(eid: &[u8; 32], dealer: u8) -> [u8; 32] {
    let mut m = [0u8; 37];
    m[..4].copy_from_slice(&header(KIND_DEALER, 0));
    m[4..36].copy_from_slice(eid);
    m[36] = dealer;
    let mut t = [0u8; 32];
    shake256(&m, &mut t);
    t
}

/// One row item of a chunk.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Item {
    /// The counted log entry at 0-based position `pos`, weighted by `flag − pad_i(pos)`.
    Log {
        pos: u32,
        ballot: BallotPublic,
        flag: u64,
    },
    /// A valid zero-package entry, weight 1.
    Zero(BallotPublic),
}

impl Item {
    pub fn ballot(&self) -> &BallotPublic {
        match self {
            Self::Log { ballot, .. } | Self::Zero(ballot) => ballot,
        }
    }
}

/// What a T_tally v2 row does, in row order (README §Relation v2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Row {
    /// Row 0 of chunk 0: no hash, the zero start.
    Start,
    /// Row 0 of a later chunk: opens `C_k`.
    CIn,
    /// The flag-key tag `hf_i`.
    Tag,
    /// Pad block `j`.
    Pad(u32),
    /// Item `v` of the chunk.
    Item(usize),
    /// Opens `C_{k+1}`.
    COut,
    /// Meets the revealed sum; no hash.
    Fin,
}

impl Row {
    pub fn hashes(self) -> bool {
        !matches!(self, Self::Start | Self::Fin)
    }
}

/// One chunk's public side. Chunk `k` of `chunks` holds `items`: counted log entries for every
/// chunk but the last, the zero entries for the last.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChunkPublic {
    pub warden: u8,
    pub lanes: usize,
    /// The counting context `T`.
    pub t: [u8; 32],
    /// The flag-key tag `hf_i`.
    pub hf: [u8; 32],
    pub k: u32,
    pub chunks: u32,
    pub items: Vec<Item>,
    /// `C_k`; absent at `k = 0`.
    pub c_in: Option<[u8; 32]>,
    pub end: ChunkEnd,
}

/// The warden's secrets for one chunk; `keys[v]` opens item `v`.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct ChunkWitness {
    pub kf: [u8; 32],
    pub keys: Vec<[u8; 32]>,
    /// Zero, with `r_in` unused, at `k = 0`.
    pub s_in: Vec<u64>,
    pub r_in: [u8; 32],
    pub s_out: Vec<u64>,
    /// Unused at the last chunk.
    pub r_out: [u8; 32],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum RelationError {
    #[error(
        "warden index 0, lanes outside 1..=6, no zero entries, a log longer than 2^32, a chunk \
         over its budget or of the wrong kind, or a start or end that does not match the index"
    )]
    Shape,
    #[error("a value has the wrong length or is not a canonical field element")]
    Encoding,
    #[error("the exclusion list is not strictly increasing positions of the log")]
    Excluded,
    #[error(
        "zero entries not in theta..=nu, a ctx or dealer twice, a dealer outside 1..=nu, or a ctx \
         not its dealer's"
    )]
    Dealers,
    #[error("item {0}: h does not match the key")]
    H(usize),
    #[error("Kf does not match the flag-key tag hf")]
    Hf,
    #[error("the first chunk does not start at the zero subtotal")]
    ZeroStart,
    #[error("c_in does not open to s_in, r_in")]
    CIn,
    #[error("s_out is not s_in plus the chunk's weighted shares")]
    Sum,
    #[error("c_out does not open to s_out, r_out")]
    COut,
    #[error("the revealed sum is not s_out")]
    Reveal,
}

pub const fn header(kind: u8, warden: u8) -> [u8; 4] {
    [HDR0, HDR_FORMAT, kind, warden]
}

/// `76 02 0A i || Kf || j as u64 LE`: one block, 44 bytes.
pub fn pad_input(warden: u8, kf: &[u8; 32], block: u32) -> [u8; PAD_LEN] {
    let mut m = [0u8; PAD_LEN];
    m[..4].copy_from_slice(&header(KIND_PAD, warden));
    m[4..36].copy_from_slice(kf);
    m[36..].copy_from_slice(&u64::from(block).to_le_bytes());
    m
}

/// The eight pads of block `j`: chunk `c` is squeeze bytes `[16c, 16c + 16)` as a u128 LE mod p.
pub fn pad_block(warden: u8, kf: &[u8; 32], block: u32) -> [u64; 8] {
    let mut m = pad_input(warden, kf, block);
    let mut x = [0u8; 128];
    shake256(&m, &mut x);
    let pads = core::array::from_fn(|c| {
        let mut b = [0u8; 16];
        b.copy_from_slice(&x[16 * c..16 * c + 16]);
        (u128::from_le_bytes(b) % u128::from(P)) as u64
    });
    m.zeroize();
    x.zeroize();
    pads
}

/// `pad_i(k)`: chunk `k mod 8` of block `k div 8`.
pub fn pad(warden: u8, kf: &[u8; 32], pos: u32) -> u64 {
    pad_block(warden, kf, pos / PADS_PER_BLOCK)[(pos % PADS_PER_BLOCK) as usize]
}

/// `76 02 0B i || Kf`: one block, 36 bytes.
pub fn tag_input(warden: u8, kf: &[u8; 32]) -> [u8; TAG_LEN] {
    let mut m = [0u8; TAG_LEN];
    m[..4].copy_from_slice(&header(KIND_FLAG_TAG, warden));
    m[4..].copy_from_slice(kf);
    m
}

/// `hf_i = SHAKE256(76 02 0B i || Kf_i)[0..32]`.
pub fn flag_tag(warden: u8, kf: &[u8; 32]) -> [u8; 32] {
    let mut m = tag_input(warden, kf);
    let mut t = [0u8; 32];
    shake256(&m, &mut t);
    m.zeroize();
    t
}

/// `f~ = f + pad_i(k)`, what the selection proof publishes for share `f`.
pub fn masked_flag(warden: u8, kf: &[u8; 32], pos: u32, f: u64) -> u64 {
    (Val::from_u64(f) + Val::from_u64(pad(warden, kf, pos))).as_canonical_u64()
}

/// `T = SHAKE256(tag || eid || i || freeze digest || chunks u32 LE)[0..32]`.
pub fn context_t(eid: &[u8; 32], warden: u8, freeze: &[u8; 32], chunks: u32) -> [u8; 32] {
    let mut m = CONTEXT_TAG.to_vec();
    m.extend_from_slice(eid);
    m.push(warden);
    m.extend_from_slice(freeze);
    m.extend_from_slice(&chunks.to_le_bytes());
    let mut t = [0u8; 32];
    shake256(&m, &mut t);
    t
}

/// The public inputs of warden `i`'s tally, built by the verifier from the frozen log.
#[derive(Clone, Copy, Debug)]
pub struct TallyPublic<'a> {
    pub warden: u8,
    /// The freeze digest `T` binds.
    pub freeze: [u8; 32],
    pub hf: [u8; 32],
    /// Every logged ballot entry, position `k` at index `k`.
    pub log: &'a [LogEntry],
    /// The exclusion set `X`, strictly increasing positions.
    pub excluded: &'a [u32],
    /// The valid zero entries in the freeze's order.
    pub zeros: &'a [ZeroEntry],
    pub sum: &'a [u64],
}

/// The warden's secrets: `Kf_i`, one `K` per counted entry in log order, one per zero entry.
#[derive(Clone, Copy)]
pub struct TallySecrets<'a> {
    pub kf: &'a [u8; 32],
    pub keys: &'a [[u8; 32]],
    pub zero_keys: &'a [[u8; 32]],
}

impl TallyPublic<'_> {
    /// `theta..=nu` zero entries with distinct `ctx`, and any dealer given distinct, in `1..=nu`
    /// and owning its `ctx` (spec RC1: one honest dealer among them makes the masks uniform).
    pub fn check_dealers(
        &self,
        eid: &[u8; 32],
        nu: usize,
        theta: usize,
    ) -> Result<(), RelationError> {
        let mut ctxs: Vec<&[u8; 32]> = self.zeros.iter().map(|z| &z.ballot.ctx).collect();
        ctxs.sort_unstable();
        let mut dealers: Vec<u8> = self
            .zeros
            .iter()
            .filter_map(|z| Some(z.dealer?.0))
            .collect();
        dealers.sort_unstable();
        let ok = theta >= 1
            && (theta..=nu).contains(&self.zeros.len())
            && ctxs.windows(2).all(|w| w[0] < w[1])
            && dealers.windows(2).all(|w| w[0] < w[1])
            && dealers.iter().all(|&d| (1..=nu).contains(&usize::from(d)))
            && (self.zeros.iter()).all(|z| z.dealer.is_none_or(|(d, n)| z.is_dealers(eid, d, &n)));
        ok.then_some(()).ok_or(RelationError::Dealers)
    }

    /// The counted entries `(k, entry)` in log order: the log minus `X`.
    pub fn counted(&self) -> Result<Vec<(u32, &LogEntry)>, RelationError> {
        if u32::try_from(self.log.len()).is_err() {
            return Err(RelationError::Shape);
        }
        let increasing = self.excluded.windows(2).all(|w| w[0] < w[1]);
        let inside = self
            .excluded
            .last()
            .is_none_or(|&x| (x as usize) < self.log.len());
        if !increasing || !inside {
            return Err(RelationError::Excluded);
        }
        let mut x = self.excluded.iter().peekable();
        let mut out = Vec::with_capacity(self.log.len() - self.excluded.len());
        for (k, e) in (0u32..).zip(self.log) {
            if x.next_if_eq(&&k).is_none() {
                out.push((k, e));
            }
        }
        Ok(out)
    }

    /// Every chunk's items: counted entries packed greedily under `cap`, then the zero entries.
    pub fn chunk_items(&self, lanes: usize, cap: usize) -> Result<Vec<Vec<Item>>, RelationError> {
        if self.warden == 0 || !(1..=MAX_LANES).contains(&lanes) {
            return Err(RelationError::Shape);
        }
        if cap < 2 || self.zeros.is_empty() || self.zeros.len() > cap {
            return Err(RelationError::Shape);
        }
        let counted = self.counted()?;
        let flags_ok = counted
            .iter()
            .all(|(_, e)| e.flag < P && canonical(&e.ballot.e, lanes));
        if !flags_ok || !self.zeros.iter().all(|z| canonical(&z.ballot.e, lanes)) {
            return Err(RelationError::Encoding);
        }
        let positions: Vec<u32> = counted.iter().map(|&(k, _)| k).collect();
        let mut chunks: Vec<Vec<Item>> = log_ranges(&positions, cap)
            .into_iter()
            .map(|r| {
                (counted[r].iter())
                    .map(|&(pos, e)| Item::Log {
                        pos,
                        ballot: e.ballot.clone(),
                        flag: e.flag,
                    })
                    .collect()
            })
            .collect();
        chunks.push(
            self.zeros
                .iter()
                .map(|z| Item::Zero(z.ballot.clone()))
                .collect(),
        );
        Ok(chunks)
    }
}

/// Ranges of `positions` (strictly increasing) per log chunk: a chunk takes entries while its
/// entries plus the pad blocks they open fit in `cap` permutations.
pub fn log_ranges(positions: &[u32], cap: usize) -> Vec<Range<usize>> {
    let mut out = Vec::new();
    let (mut start, mut cost, mut block) = (0, 0, None);
    for (v, &pos) in positions.iter().enumerate() {
        let j = pos / PADS_PER_BLOCK;
        let add = 1 + usize::from(block != Some(j));
        if cost + add > cap && v > start {
            out.push(start..v);
            (start, cost) = (v, 2);
        } else {
            cost += add;
        }
        block = Some(j);
    }
    if start < positions.len() {
        out.push(start..positions.len());
    }
    out
}

impl ChunkPublic {
    /// Shape and encodings of the public side alone; the verifier runs this.
    pub fn check(&self) -> Result<(), RelationError> {
        let zero_chunk = self.items.iter().all(|it| matches!(it, Item::Zero(_)));
        let log_chunk = self.items.iter().all(|it| matches!(it, Item::Log { .. }));
        let positions: Vec<u32> = (self.items.iter())
            .filter_map(|it| match it {
                Item::Log { pos, .. } => Some(*pos),
                Item::Zero(_) => None,
            })
            .collect();
        let shape = self.warden != 0
            && (1..=MAX_LANES).contains(&self.lanes)
            && !self.items.is_empty()
            && self.k < self.chunks
            && self.c_in.is_some() == (self.k > 0)
            && self.is_final() == (self.k + 1 == self.chunks)
            && if self.is_final() {
                zero_chunk
            } else {
                log_chunk
            }
            && positions.windows(2).all(|w| w[0] < w[1]);
        if !shape {
            return Err(RelationError::Shape);
        }
        let ok = (self.items.iter()).all(|it| {
            canonical(&it.ballot().e, self.lanes)
                && match it {
                    Item::Log { flag, .. } => *flag < P,
                    Item::Zero(_) => true,
                }
        }) && match &self.end {
            ChunkEnd::Commit(_) => true,
            ChunkEnd::Reveal(s) => canonical(s, self.lanes),
        };
        ok.then_some(()).ok_or(RelationError::Encoding)
    }

    pub fn is_final(&self) -> bool {
        matches!(self.end, ChunkEnd::Reveal(_))
    }

    /// Row layout: the start, the tag, each pad block before its first entry, the end.
    pub fn rows(&self) -> Vec<Row> {
        let mut rows = Vec::with_capacity(self.items.len() + self.items.len() / 8 + 4);
        rows.push(if self.c_in.is_some() {
            Row::CIn
        } else {
            Row::Start
        });
        rows.push(Row::Tag);
        let mut block = None;
        for (v, it) in self.items.iter().enumerate() {
            if let Item::Log { pos, .. } = it {
                let j = pos / PADS_PER_BLOCK;
                if block != Some(j) {
                    rows.push(Row::Pad(j));
                    block = Some(j);
                }
            }
            rows.push(Row::Item(v));
        }
        rows.push(if self.is_final() { Row::Fin } else { Row::COut });
        rows
    }

    /// Permutations the chunk budget counts: items and pad blocks.
    pub fn cost(&self) -> usize {
        (self.rows().iter())
            .filter(|r| matches!(r, Row::Pad(_) | Row::Item(_)))
            .count()
    }
}

/// The weight of item `it`: `f~ − pad_i(k)` for a log entry, 1 for a zero entry.
pub fn weight(warden: u8, kf: &[u8; 32], it: &Item) -> u64 {
    match it {
        Item::Log { pos, flag, .. } => {
            (Val::from_u64(*flag) - Val::from_u64(pad(warden, kf, *pos))).as_canonical_u64()
        }
        Item::Zero(_) => 1,
    }
}

/// `Σ_v w_v·(e_v − mask_v)` over `items` lane by lane, or the first item whose `h` fails.
fn weighted_sum(
    warden: u8,
    lanes: usize,
    kf: &[u8; 32],
    items: &[Item],
    keys: &[[u8; 32]],
) -> Result<Zeroizing<Vec<u64>>, RelationError> {
    let mut sum = vec![0u64; lanes];
    for (v, (it, key)) in items.iter().zip(keys).enumerate() {
        let b = it.ballot();
        let (h, masks) = open(warden, key, &b.ctx, lanes);
        let masks = Zeroizing::new(masks);
        if h != b.h {
            sum.zeroize();
            return Err(RelationError::H(v));
        }
        let f = Val::from_u64(weight(warden, kf, it));
        let s: Zeroizing<Vec<u64>> = Zeroizing::new(
            (b.e.iter().zip(masks.iter()))
                .map(|(&e, &m)| (f * Val::from_u64(share(e, m))).as_canonical_u64())
                .collect(),
        );
        let next = add(&sum, &s);
        sum.zeroize();
        sum = next;
    }
    Ok(Zeroizing::new(sum))
}

/// The chunk relation: every `h_v` opens under `K_v`, `hf` under `Kf`; the start is 0 at `k = 0`
/// and opens `C_k` otherwise; `S_out = S_in + Σ_v w_v·(e_v − mask_v)` opens `C_{k+1}` or is
/// revealed.
pub fn check_chunk(p: &ChunkPublic, w: &ChunkWitness) -> Result<(), RelationError> {
    p.check()?;
    let l = p.lanes;
    if w.keys.len() != p.items.len() || !canonical(&w.s_in, l) || !canonical(&w.s_out, l) {
        return Err(RelationError::Encoding);
    }
    if flag_tag(p.warden, &w.kf) != p.hf {
        return Err(RelationError::Hf);
    }
    let sum = Zeroizing::new(add(
        &w.s_in,
        &weighted_sum(p.warden, l, &w.kf, &p.items, &w.keys)?,
    ));
    match p.c_in {
        None if w.s_in.iter().any(|&x| x != 0) => return Err(RelationError::ZeroStart),
        Some(c) if commit(p.warden, &p.t, p.k, &w.s_in, &w.r_in) != c => {
            return Err(RelationError::CIn);
        }
        _ => {}
    }
    if *sum != w.s_out {
        return Err(RelationError::Sum);
    }
    match &p.end {
        ChunkEnd::Commit(c) if commit(p.warden, &p.t, p.k + 1, &w.s_out, &w.r_out) != *c => {
            Err(RelationError::COut)
        }
        ChunkEnd::Reveal(s) if *s != w.s_out => Err(RelationError::Reveal),
        _ => Ok(()),
    }
}

/// The Keccak-f inputs of a chunk in row order (`ChunkPublic::rows`, hash rows only).
pub fn chunk_inputs(p: &ChunkPublic, w: &ChunkWitness) -> Vec<[u64; 25]> {
    let wipe = |mut m: Vec<u8>| {
        let st = padded_state(&m);
        m.zeroize();
        st
    };
    let rows = p.rows();
    let mut inputs = Vec::with_capacity(rows.len());
    for row in rows {
        let block = match row {
            Row::Start | Row::Fin => continue,
            Row::CIn => tally_input(p.warden, &p.t, p.k, &w.s_in, &w.r_in),
            Row::COut => tally_input(p.warden, &p.t, p.k + 1, &w.s_out, &w.r_out),
            Row::Tag => tag_input(p.warden, &w.kf).to_vec(),
            Row::Pad(j) => pad_input(p.warden, &w.kf, j).to_vec(),
            Row::Item(v) => stream_input(p.warden, &w.keys[v], &p.items[v].ballot().ctx).to_vec(),
        };
        inputs.push(wipe(block));
    }
    inputs
}

/// Warden `i`'s true sum over the whole tally: the counted entries weighted, the zero entries.
pub fn tally_sum(
    lanes: usize,
    p: &TallyPublic,
    s: &TallySecrets,
) -> Result<Vec<u64>, RelationError> {
    let chunks = p.chunk_items(lanes, usize::MAX)?;
    let items: Vec<Item> = chunks.into_iter().flatten().collect();
    let keys: Zeroizing<Vec<[u8; 32]>> =
        Zeroizing::new(s.keys.iter().chain(s.zero_keys).copied().collect());
    if keys.len() != items.len() {
        return Err(RelationError::Shape);
    }
    Ok(weighted_sum(p.warden, lanes, s.kf, &items, &keys)?.to_vec())
}

/// Every chunk's public side and witness under capacity `cap`; `salts[k − 1]` is `r_k` for each
/// inner boundary.
pub fn plan(
    eid: &[u8; 32],
    lanes: usize,
    p: &TallyPublic,
    s: &TallySecrets,
    cap: usize,
    salts: &[[u8; 32]],
) -> Result<Vec<(ChunkPublic, ChunkWitness)>, RelationError> {
    let parts = p.chunk_items(lanes, cap)?;
    if s.keys.len() + s.zero_keys.len() != parts.iter().map(Vec::len).sum::<usize>() {
        return Err(RelationError::Shape);
    }
    if flag_tag(p.warden, s.kf) != p.hf {
        return Err(RelationError::Hf);
    }
    let chunks = u32::try_from(parts.len()).map_err(|_| RelationError::Shape)?;
    if salts.len() + 1 != parts.len() {
        return Err(RelationError::Encoding);
    }
    let t = context_t(eid, p.warden, &p.freeze, chunks);
    let mut keys = s.keys.iter().chain(s.zero_keys).copied();
    let (mut s_in, mut r_in, mut c_in) = (vec![0u64; lanes], [0u8; 32], None);
    let mut out = Vec::with_capacity(parts.len());
    for (k, items) in (0u32..).zip(parts) {
        let ks: Vec<[u8; 32]> = keys.by_ref().take(items.len()).collect();
        let s_out = add(&s_in, &weighted_sum(p.warden, lanes, s.kf, &items, &ks)?);
        let last = k + 1 == chunks;
        let r_out = if last { [0; 32] } else { salts[k as usize] };
        let end = if last {
            ChunkEnd::Reveal(s_out.clone())
        } else {
            ChunkEnd::Commit(commit(p.warden, &t, k + 1, &s_out, &r_out))
        };
        let public = ChunkPublic {
            warden: p.warden,
            lanes,
            t,
            hf: p.hf,
            k,
            chunks,
            items,
            c_in,
            end,
        };
        if let ChunkEnd::Commit(c) = &public.end {
            c_in = Some(*c);
        }
        out.push((
            public,
            ChunkWitness {
                kf: *s.kf,
                keys: ks,
                s_in: core::mem::replace(&mut s_in, s_out.clone()),
                r_in: core::mem::replace(&mut r_in, r_out),
                s_out,
                r_out,
            },
        ));
    }
    s_in.zeroize();
    r_in.zeroize();
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::native::make_ballot;

    fn hex32(s: &str) -> [u8; 32] {
        let v: Vec<u8> = (0..32)
            .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
            .collect();
        v.try_into().unwrap()
    }

    /// Output of `scripts/kat_v2.py` (Python `hashlib.shake_256`, no shared code).
    #[rustfmt::skip]
    mod kat {
        pub(super) const PAD_BLOCKS: [(u8, &str, u32, [u64; 8], &str); 3] = [
            (3, "5c3b4e5599ab18dfea04454f7c0d45bd72b59330680470d0c5562e5277033cbb", 0, [14763105403220440365, 17497193631621610968, 8210961585434715655, 274178038574048846, 4961196597377403872, 12079684781550224515, 12766172749628682415, 15502454907645782380], "97db19a16a5bac652367371a721a23289d94888371d256707469b224b74aa603"),
            (16, "81f809a1ef6eacc0190a6e81e372ffe4bd6e7fff19f9e9e82ee03fea13edae48", 1, [7684450045605149753, 10883498207149297255, 12009061134805387952, 13231492251753141204, 10342066415006504315, 8581340861397407412, 16155750447383729451, 17964717581675988537], "d9940fceb8bdeb58c27965084d7647e13e935e946c713b312e2d6cb8fc0df158"),
            (1, "a0c6ad7bc0873fe58523b562ec48b163f6c4759d820876b9aa6f57a1f3f853a0", 19088743, [9094159484222129687, 14676238351139587323, 7703800480971228698, 8263088003372533997, 1064590182170173091, 2421097376346359586, 2155627416880567375, 10616374482278706455], "f6d6b736e656d09ccbe39de287ee43ec355cb2207941d7d75207b7a12150c2d9"),
        ];
        pub(super) const CONTEXT: (&str, u8, &str, u32, &str) = ("7e6fe0d474c90d1fc31131a4aceb0ce72739b8b03b39c1e2ea6d583ed56ccd42", 7, "e4b9873ebba5f3ca1e0cfe7d7d5f27a0b022997e79fcdd501bd6897dec6df658", 5, "0356dac5db3619e74d3ed145a35dc21c2cf9e19c5e941a1ac9498388848ffc2c");
        pub(super) const TALLY_KF: &str = "6f2963680d6a69730cdc952f55aeab372e0b4256213a6143b4cc9df41014d613";
        /// `(K, ctx, h, e, f~)` per log entry.
        pub(super) const TALLY_LOG: [(&str, &str, &str, [u64; 2], u64); 10] = [
            ("d5ead6fdd3d16630aad4f07f5e49486337a42e58fb4eef0deaabb814c003b134", "57a24cf21999b3fd84b53cea4f1313e68394f0d78187c17322fe39d3a0162617",
             "68ebff7124863a9b6e20880ffdb180cefa37beea09e38e4cf2a0eadb4be0f137", [5822842234888677357, 13699706090364023297], 2071186812464328747),
            ("be2974546978e3739e6d6da85c4be9f334ce32df2b9fd4b6ff1b55c0d57e9d44", "b6d44cbebe5ecbaf699fa507c2c268d7748dea144e89de07a767f18cb686176d",
             "f6b35844b405b7754d050bec08e361eb0ec6a89f16d7e2d2f17363596097ee81", [1494328710610942725, 7038322807841794705], 14182085868811574751),
            ("7c36b0a9dedde119c75165957c6c9c187e65df1ee5db87c4c58ad503ad88cbe3", "e5f4a81e15f1cf5a8be63b8b9eb4a9a4b18da704796d165a696235091aad1af3",
             "c15f736c8a6b092001c74465bb246ca7e2f2058c7870d5395dcfaa540a8a4d37", [16217736862787934312, 18000089946194196173], 677691692310599281),
            ("d9ef8196557c9da69806fb5d777f4e5ad6d5c18593039e0ff62f9fdf003b0198", "13247070b7f09dae0d6f2b226dc7960302c22063821a43a58a32f5949d99cca5",
             "6dcf16141fc506ef4d0a1e3807eb1e012e5c937518fe212d043dcb72f4de019a", [3210971984897055871, 14525907544289607970], 5031310726041112708),
            ("f5404d68a86b01ee138f6d135cb9952fc6f804f5ab4104a8d4a5fb06e4e1b197", "0270845b1a72d0a20119d1a77e00d1eea447e425b90f27fb1f2c5d37fd9c1fca",
             "d3e13053cb19f1abccfec6bb08823f9adbf426640ba7fbcc7b98be7c2d79a8a9", [1090684304641347722, 1648500971642305514], 1172686831727590307),
            ("043e30951bc4eac6c587191be09ec64110933b6c5e633e695462333318561e55", "3bd762032605cf396b3559be65dc3719502c5a3a8720085fd4ea470ece0dd4f4",
             "f5f3b746409cbd2534c1a758afeb3f36c057fbc51b53b5e1bb411e6f718bb1c9", [7932494091006861731, 560790461814225929], 7865164789826672089),
            ("f3166bdf439d0b1da048ef0d3ad2459c77c99ba779b9f5e32cf2bc42559b58c6", "4a6066e905765408b2b07a9cd3896dad429cffa559ee256c9a0ac70ed17f07f8",
             "507b57fb07fe9c774c44f2a04e629fc75a61f08c1092619133e03aa962f20407", [9322022674357009836, 1992241530082836755], 6781013231375194067),
            ("78ed7d2bf2a8c4af4a3d3652a89fe8b9f46addb8bc8e7cb69106a6467900f5e6", "fa144e07e0f1cc9cccf6942843c83c5e2c85f5f8cb8804b1f590b0f6b7750625",
             "d2a108d0323b94b0c9a14ef4803388291f6ebff63aef4631430cdb496b66264f", [10987985691804178365, 13563092096751740323], 3083003149806779048),
            ("2ef94a67f93c79a6fe2710bb5f2907658c1f96d8cc6bae6bf8c8e180119897e1", "28d689e709a9ca69ac53742476f48da82affe60b13f921916da90bd81a6b0124",
             "5e428c937469b331a49480f9b55e9da593cc7c03585ca2a0f0df7671f346bc3f", [4027765721593733195, 15749134628549217848], 10902045308694639375),
            ("1a4d5bcb1c7d0500b0f6566d599bf7a5492d0fded14c7bed41a682815d6bec92", "505ed98e250d9bb30e223eda697130d0a91677482d7194994e75ce234bac9ad2",
             "437f9821c3bec60899cc31c980b42beb822b29565e49d9b113f934c45750fd87", [2564137168693520148, 16971505425497101446], 11358940104510756610),
        ];
        pub(super) const TALLY_ZEROS: [(&str, &str, &str, [u64; 2]); 2] = [
            ("817b3adca74789bb63515ca890694c099f1abc51ea0660db0c167c7442919e2e", "8c36f9918ef89d7958df4c740f5ce814897c73b398ce938c1afc15a16fec1c25",
             "0c5d0df7dc7fc2f0befcb98f546dbd30d11b1ab8a6ff531c1bfe5a23f4490416", [16501297607978557090, 8778133044908880686]),
            ("7cb54ca7ac812ea946ae095a733615074fac2e6601abe6a236f2d896cec8e906", "9dfc6224385f4e03c270a15d6aef2666c4d06a1e4b073ddeff38e679abefc171",
             "502dfeaed6ecfec7285c5152068cd1c09a3a5f50cc95751972e3abfef4d6edca", [9306834496888011120, 17487931000093378927]),
        ];
        pub(super) const TALLY_SUM: [u64; 2] = [54983, 47033];
        pub(super) const DEALER_HANDLES: [(&str, u8, &str); 3] = [
            ("26999eae7379ae1899259847f603d2cbcf130f065aa9eb9ba95f9d70b869b3da", 1, "11f60da9a813f727d5296be287a4bed768d25c2e2d75fa3acde322b2ba4af902"),
            ("47f04560c7c2e04e83cd6bcc51149b3fd3d37baf576ba02b025271d2fddf2473", 7, "2e748b6d3d70c2e57ff46041801da66913f3c001e600cc7c1173c5458de3a2a1"),
            ("cdf22777ab80cb9f8552f91a108882bef297da29ec8ecf6862e7d7b2ae3d099d", 16, "3acc454a76d21a10af4bd7705cd45713e3538bea1493750da509267f97600a7c"),
        ];
    }

    #[test]
    fn python_kats() {
        use kat::*;
        for (i, kf, j, pads, hf) in kat::PAD_BLOCKS {
            let kf = hex32(kf);
            assert_eq!(pad_block(i, &kf, j), pads, "block {j} of warden {i}");
            assert_eq!(flag_tag(i, &kf), hex32(hf), "hf of warden {i}");
            for c in 0..8u32 {
                let pos = j.wrapping_mul(8).wrapping_add(c);
                if pos / 8 == j {
                    assert_eq!(pad(i, &kf, pos), pads[c as usize], "pad of entry {pos}");
                }
            }
        }
        // crates/zero/scripts/kat.py, the zero crate's handle vectors.
        for (eid, d, t) in DEALER_HANDLES {
            assert_eq!(dealer_handle(&hex32(eid), d), hex32(t), "dealer {d}");
        }
        let (eid, i, freeze, m, t) = CONTEXT;
        assert_eq!(context_t(&hex32(eid), i, &hex32(freeze), m), hex32(t));

        let lanes = 2;
        let kf = hex32(TALLY_KF);
        let log: Vec<LogEntry> = (TALLY_LOG.iter())
            .map(|(_, ctx, h, e, flag)| LogEntry {
                ballot: BallotPublic {
                    ctx: hex32(ctx),
                    e: e.to_vec(),
                    h: hex32(h),
                },
                flag: *flag,
            })
            .collect();
        // `tally_sum` does not check the dealers (`TallyParams` does), so any dealer serves here.
        let zeros: Vec<ZeroEntry> = (1u8..)
            .zip(TALLY_ZEROS.iter())
            .map(|(dealer, (_, ctx, h, e))| ZeroEntry {
                dealer: Some((dealer, [0; 32])),
                ballot: BallotPublic {
                    ctx: hex32(ctx),
                    e: e.to_vec(),
                    h: hex32(h),
                },
            })
            .collect();
        let keys: Vec<[u8; 32]> = (TALLY_LOG.iter().enumerate())
            .filter(|(k, _)| *k != 3)
            .map(|(_, b)| hex32(b.0))
            .collect();
        let zero_keys: Vec<[u8; 32]> = TALLY_ZEROS.iter().map(|z| hex32(z.0)).collect();
        let p = TallyPublic {
            warden: 5,
            freeze: [0; 32],
            hf: flag_tag(5, &kf),
            log: &log,
            excluded: &[3],
            zeros: &zeros,
            sum: &TALLY_SUM,
        };
        let s = TallySecrets {
            kf: &kf,
            keys: &keys,
            zero_keys: &zero_keys,
        };
        assert_eq!(tally_sum(lanes, &p, &s).unwrap(), TALLY_SUM);
        // The same tally in chunks of 4 permutations: every chunk's relation holds.
        let salts: Vec<[u8; 32]> = (0..8u8).map(|x| [x; 32]).collect();
        let m = p.chunk_items(lanes, 4).unwrap().len();
        let chunks = plan(&[9; 32], lanes, &p, &s, 4, &salts[..m - 1]).unwrap();
        assert!(chunks.len() > 2);
        for (c, w) in &chunks {
            check_chunk(c, w).unwrap();
            assert!(c.cost() <= 4);
        }
        assert_eq!(
            chunks.last().unwrap().0.end,
            ChunkEnd::Reveal(TALLY_SUM.to_vec())
        );
    }

    #[test]
    fn log_ranges_pack_entries_and_blocks() {
        // Entries 0..20 under 6 permutations: block 0 and entries 0..5, then block 0 again,
        // entries 5..8, block 1 and entry 8, ...
        let pos: Vec<u32> = (0..20).collect();
        let r = log_ranges(&pos, 6);
        assert_eq!(r, [0..5, 5..9, 9..14, 14..18, 18..20]);
        for x in &r {
            let blocks = (pos[x.start] / 8..=pos[x.end - 1] / 8).count();
            assert!(x.len() + blocks <= 6, "{x:?}");
        }
        // Sparse positions open a block each.
        let sparse = [0u32, 9, 17, 25, 26, 33];
        assert_eq!(log_ranges(&sparse, 4), [0..2, 2..4, 4..6]);
        assert!(log_ranges(&[], 4).is_empty());
        // The full chunk: 603 entries plus 76 blocks fill 679 permutations.
        let pos: Vec<u32> = (0..2000).collect();
        assert_eq!(log_ranges(&pos, 679)[0], 0..603);
    }

    #[test]
    fn counted_skips_exclusions_and_checks_them() {
        let e = LogEntry {
            ballot: make_ballot(1, [1; 32], [2; 32], &[3]).public,
            flag: 1,
        };
        let log = vec![e; 5];
        let p = |excluded: &'static [u32]| TallyPublic {
            warden: 1,
            freeze: [0; 32],
            hf: [0; 32],
            log: &log,
            excluded,
            zeros: &[],
            sum: &[],
        };
        let ks = |x: &'static [u32]| -> Vec<u32> {
            p(x).counted().unwrap().iter().map(|&(k, _)| k).collect()
        };
        assert_eq!(ks(&[]), [0, 1, 2, 3, 4]);
        assert_eq!(ks(&[0, 3]), [1, 2, 4]);
        for bad in [&[3u32, 1][..], &[2, 2], &[5]] {
            let q = TallyPublic {
                excluded: bad,
                ..p(&[])
            };
            assert_eq!(q.counted().err(), Some(RelationError::Excluded), "{bad:?}");
        }
    }
}
