//! Native reference of the v3 warden stream and of the chunk relation (README §Statement). The
//! prover checks a chunk here before building traces; tests cross-check it against Python vectors.

use ballot::keccak_ref::{RATE_SHAKE256, keccak_f1600, shake256};
use p3_field::{PrimeCharacteristicRing, PrimeField64};
use wardens_crypto::{SHAKE_KIND_STREAM, shake_header};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::Val;

/// Goldilocks modulus.
pub const P: u64 = Val::ORDER_U64;
/// One squeeze block holds `h` and six 16-byte mask fields.
pub const MAX_LANES: usize = 6;
/// Header `76 02 kind i`, taken from `wardens_crypto::shake_header`: format 2 (package v3), kind 4
/// the ballot stream, kind 5 a boundary.
pub const HDR0: u8 = shake_header(0)[0];
pub const HDR_FORMAT: u8 = shake_header(0)[1];
pub const KIND_STREAM: u8 = SHAKE_KIND_STREAM;
pub const KIND_TALLY: u8 = 0x05;
/// Bytes of a stream input: header, `K`, `ctx`.
pub const STREAM_LEN: usize = 68;
const SET_TAG: &[u8] = b"vocdoni-wardens tally-set v1";
const CONTEXT_TAG: &[u8] = b"vocdoni-wardens tally-context v1";
const SHAKE_PAD: u8 = 0x1F;

/// The public record of one counted ballot, built by the verifier from the authenticated log.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BallotPublic {
    pub ctx: [u8; 32],
    /// `e_{v,l}` for `l < L`, canonical.
    pub e: Vec<u64>,
    pub h: [u8; 32],
}

/// What a chunk proves at its end: a commitment to the subtotal, or the final sum itself.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ChunkEnd {
    Commit([u8; 32]),
    Reveal(Vec<u64>),
}

/// One chunk's public side: chunk `k` of `chunks` covers `ballots`, entries `[k·c, (k+1)·c)` of
/// the counted set, and proves boundaries `k` and `k + 1`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChunkPublic {
    pub warden: u8,
    pub lanes: usize,
    /// The counting context `T`.
    pub t: [u8; 32],
    pub k: u32,
    pub chunks: u32,
    pub ballots: Vec<BallotPublic>,
    /// `C_k`; absent at `k = 0`, whose subtotal is the constant 0.
    pub c_in: Option<[u8; 32]>,
    pub end: ChunkEnd,
}

/// The warden's secrets for one chunk.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct ChunkWitness {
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
        "warden index 0, lanes outside 1..=6, no ballots, more ballots than a chunk holds, or \
         a start or end that does not match the chunk index"
    )]
    Shape,
    #[error("a value has the wrong length or is not a canonical field element")]
    Encoding,
    #[error("ballot {0}: h does not match the key")]
    H(usize),
    #[error("the first chunk does not start at the zero subtotal")]
    ZeroStart,
    #[error("c_in does not open to s_in, r_in")]
    CIn,
    #[error("s_out is not s_in plus the chunk's shares")]
    Sum,
    #[error("c_out does not open to s_out, r_out")]
    COut,
    #[error("the revealed sum is not s_out")]
    Reveal,
}

/// `76 02 05 i`: kind 5 is tally-only, so wardens v3 has no header for it; it shares the stream
/// header's prefix and differs only in the kind byte.
pub const fn tally_header(warden: u8) -> [u8; 4] {
    [HDR0, HDR_FORMAT, KIND_TALLY, warden]
}

/// The padded rate block absorbing `msg` (at most 134 bytes) as a fresh-state Keccak input.
pub fn padded_state(msg: &[u8]) -> [u64; 25] {
    debug_assert!(msg.len() < RATE_SHAKE256 - 1);
    let mut block = [0u8; RATE_SHAKE256];
    block[..msg.len()].copy_from_slice(msg);
    block[msg.len()] ^= SHAKE_PAD;
    block[RATE_SHAKE256 - 1] ^= 0x80;
    let mut state = [0u64; 25];
    for (lane, bytes) in state.iter_mut().zip(block.as_chunks::<8>().0) {
        *lane = u64::from_le_bytes(*bytes);
    }
    block.zeroize();
    state
}

pub fn stream_input(warden: u8, key: &[u8; 32], ctx: &[u8; 32]) -> [u8; STREAM_LEN] {
    let mut m = [0u8; STREAM_LEN];
    m[..4].copy_from_slice(&shake_header(warden));
    m[4..36].copy_from_slice(key);
    m[36..].copy_from_slice(ctx);
    m
}

/// `76 02 05 i || T || boundary (u32 LE) || s as u64 LE || r`: `72 + 8L` bytes, one block.
pub fn tally_input(warden: u8, t: &[u8; 32], boundary: u32, s: &[u64], r: &[u8; 32]) -> Vec<u8> {
    let mut m = tally_header(warden).to_vec();
    m.extend_from_slice(t);
    m.extend_from_slice(&boundary.to_le_bytes());
    for x in s {
        m.extend_from_slice(&x.to_le_bytes());
    }
    m.extend_from_slice(r);
    m
}

/// Field `f` of a squeeze: bytes `[32 + 16f, 48 + 16f)` as a u128 LE, reduced mod p.
pub fn mask_of(squeeze: &[u8], f: usize) -> u64 {
    let mut b = [0u8; 16];
    b.copy_from_slice(&squeeze[32 + 16 * f..48 + 16 * f]);
    (u128::from_le_bytes(b) % u128::from(P)) as u64
}

/// `(h, masks)` of warden `i`'s stream for one ballot, straight from the SHAKE256 sponge.
pub fn open(warden: u8, key: &[u8; 32], ctx: &[u8; 32], lanes: usize) -> ([u8; 32], Vec<u64>) {
    let mut x = vec![0u8; 32 + 16 * lanes];
    shake256(&stream_input(warden, key, ctx), &mut x);
    let mut h = [0u8; 32];
    h.copy_from_slice(&x[..32]);
    let masks = (0..lanes).map(|f| mask_of(&x, f)).collect();
    x.zeroize();
    (h, masks)
}

/// `C_k = SHAKE256(tally_input)[0..32]`, the commitment to boundary `k`'s subtotal.
pub fn commit(warden: u8, t: &[u8; 32], boundary: u32, s: &[u64], r: &[u8; 32]) -> [u8; 32] {
    let mut c = [0u8; 32];
    let mut m = tally_input(warden, t, boundary, s, r);
    shake256(&m, &mut c);
    m.zeroize();
    c
}

/// Digest of the counted set in log order.
pub fn set_digest(lanes: usize, entries: &[BallotPublic]) -> [u8; 32] {
    let mut m = SET_TAG.to_vec();
    m.push(lanes as u8);
    m.extend_from_slice(&(entries.len() as u64).to_le_bytes());
    for b in entries {
        m.extend_from_slice(&b.ctx);
        for e in &b.e {
            m.extend_from_slice(&e.to_le_bytes());
        }
        m.extend_from_slice(&b.h);
    }
    let mut d = [0u8; 32];
    shake256(&m, &mut d);
    d
}

/// `T = SHAKE256(tag || eid || i || counted-set digest || chunks u32 LE)[0..32]`.
pub fn context_t(eid: &[u8; 32], warden: u8, digest: &[u8; 32], chunks: u32) -> [u8; 32] {
    let mut m = CONTEXT_TAG.to_vec();
    m.extend_from_slice(eid);
    m.push(warden);
    m.extend_from_slice(digest);
    m.extend_from_slice(&chunks.to_le_bytes());
    let mut t = [0u8; 32];
    shake256(&m, &mut t);
    t
}

/// The chunk count the verifier derives: `⌈n / cap⌉`.
pub fn chunk_count(n: usize, cap: usize) -> Option<u32> {
    u32::try_from(n.div_ceil(cap.max(1))).ok()
}

pub fn share(e: u64, mask: u64) -> u64 {
    (Val::from_u64(e) - Val::from_u64(mask)).as_canonical_u64()
}

/// `a + b` lane by lane in `F_p`.
pub fn add(a: &[u64], b: &[u64]) -> Vec<u64> {
    a.iter()
        .zip(b)
        .map(|(&x, &y)| (Val::from_u64(x) + Val::from_u64(y)).as_canonical_u64())
        .collect()
}

/// LE u32 words of 32 bytes, the unit in which the AIR compares digests.
pub fn words(b: &[u8; 32]) -> [u32; 8] {
    core::array::from_fn(|w| {
        u32::from_le_bytes([b[4 * w], b[4 * w + 1], b[4 * w + 2], b[4 * w + 3]])
    })
}

pub fn canonical(v: &[u64], lanes: usize) -> bool {
    v.len() == lanes && v.iter().all(|&x| x < P)
}

impl ChunkPublic {
    /// Shape and encodings of the public side alone; the verifier runs this.
    pub fn check(&self) -> Result<(), RelationError> {
        let shape = self.warden != 0
            && (1..=MAX_LANES).contains(&self.lanes)
            && !self.ballots.is_empty()
            && self.k < self.chunks
            && self.c_in.is_some() == (self.k > 0)
            && self.is_final() == (self.k + 1 == self.chunks);
        if !shape {
            return Err(RelationError::Shape);
        }
        let ok = self.ballots.iter().all(|b| canonical(&b.e, self.lanes))
            && match &self.end {
                ChunkEnd::Commit(_) => true,
                ChunkEnd::Reveal(s) => canonical(s, self.lanes),
            };
        ok.then_some(()).ok_or(RelationError::Encoding)
    }

    pub fn is_final(&self) -> bool {
        matches!(self.end, ChunkEnd::Reveal(_))
    }
}

/// The chunk relation: every `h_v` opens under `K_v`; the start is 0 at `k = 0` and opens `C_k`
/// otherwise; the end is `S_out = S_in + Σ_v (e_v − mask_v)`, opening `C_{k+1}` or revealed.
pub fn check_chunk(p: &ChunkPublic, w: &ChunkWitness) -> Result<(), RelationError> {
    p.check()?;
    let l = p.lanes;
    if w.keys.len() != p.ballots.len() || !canonical(&w.s_in, l) || !canonical(&w.s_out, l) {
        return Err(RelationError::Encoding);
    }
    let mut sum = w.s_in.clone();
    for (v, (b, k)) in p.ballots.iter().zip(&w.keys).enumerate() {
        let (h, masks) = open(p.warden, k, &b.ctx, l);
        if h != b.h {
            return Err(RelationError::H(v));
        }
        let s: Vec<u64> = b.e.iter().zip(&masks).map(|(&e, &m)| share(e, m)).collect();
        sum = add(&sum, &s);
    }
    match p.c_in {
        None if w.s_in.iter().any(|&x| x != 0) => return Err(RelationError::ZeroStart),
        Some(c) if commit(p.warden, &p.t, p.k, &w.s_in, &w.r_in) != c => {
            return Err(RelationError::CIn);
        }
        _ => {}
    }
    if sum != w.s_out {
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

/// The Keccak-f inputs of a chunk in permutation order: `C_k`'s block unless `k = 0`, one stream
/// block per ballot, then `C_{k+1}`'s block unless the chunk is the last.
pub fn chunk_inputs(p: &ChunkPublic, w: &ChunkWitness) -> Vec<[u64; 25]> {
    let boundary = |b: u32, s: &[u64], r: &[u8; 32]| {
        let mut m = tally_input(p.warden, &p.t, b, s, r);
        let st = padded_state(&m);
        m.zeroize();
        st
    };
    let mut inputs = Vec::with_capacity(p.ballots.len() + 2);
    if p.c_in.is_some() {
        inputs.push(boundary(p.k, &w.s_in, &w.r_in));
    }
    for (b, k) in p.ballots.iter().zip(&w.keys) {
        let mut s = stream_input(p.warden, k, &b.ctx);
        inputs.push(padded_state(&s));
        s.zeroize();
    }
    if !p.is_final() {
        inputs.push(boundary(p.k + 1, &w.s_out, &w.r_out));
    }
    inputs
}

pub fn permute(input: &[u64; 25]) -> [u64; 25] {
    let mut s = *input;
    keccak_f1600(&mut s);
    s
}

/// One ballot as warden `i` holds it after decapsulation: the public record and its `K`.
#[derive(Clone)]
pub struct Counted {
    pub public: BallotPublic,
    pub key: [u8; 32],
}

/// A ballot whose shares for warden `i` are `shares`: `e = s + mask` under `key`.
pub fn make_ballot(warden: u8, key: [u8; 32], ctx: [u8; 32], shares: &[u64]) -> Counted {
    let (h, masks) = open(warden, &key, &ctx, shares.len());
    let e = shares
        .iter()
        .zip(&masks)
        .map(|(&s, &m)| (Val::from_u64(s) + Val::from_u64(m)).as_canonical_u64())
        .collect();
    Counted {
        public: BallotPublic { ctx, e, h },
        key,
    }
}

/// `n` ballots with random keys and contexts and shares below `2^20`, as votes would be.
pub fn random_ballots(
    rng: &mut impl rand::Rng,
    warden: u8,
    lanes: usize,
    n: usize,
) -> Vec<Counted> {
    (0..n)
        .map(|_| {
            let (mut key, mut ctx) = ([0u8; 32], [0u8; 32]);
            rng.fill_bytes(&mut key);
            rng.fill_bytes(&mut ctx);
            let shares: Vec<u64> = (0..lanes).map(|_| rng.next_u64() >> 44).collect();
            make_ballot(warden, key, ctx, &shares)
        })
        .collect()
}

/// Every chunk's public side and witness for the counted set `entries` with keys `keys`, in
/// chunks of `cap` (the last one shorter); `salts[k − 1]` is `r_k` for each inner boundary.
#[allow(clippy::too_many_arguments)]
pub fn plan(
    eid: &[u8; 32],
    warden: u8,
    lanes: usize,
    digest: &[u8; 32],
    entries: &[BallotPublic],
    keys: &[[u8; 32]],
    cap: usize,
    salts: &[[u8; 32]],
) -> Result<Vec<(ChunkPublic, ChunkWitness)>, RelationError> {
    let chunks = chunk_count(entries.len(), cap).ok_or(RelationError::Shape)?;
    if entries.is_empty() || cap == 0 || keys.len() != entries.len() {
        return Err(RelationError::Shape);
    }
    if salts.len() + 1 != chunks as usize {
        return Err(RelationError::Encoding);
    }
    let t = context_t(eid, warden, digest, chunks);
    let (mut s_in, mut r_in, mut c_in) = (vec![0u64; lanes], [0u8; 32], None);
    let mut out = Vec::with_capacity(chunks as usize);
    for (k, (part, ks)) in (0u32..).zip(entries.chunks(cap).zip(keys.chunks(cap))) {
        let mut s_out = s_in.clone();
        for (b, key) in part.iter().zip(ks) {
            let (_, masks) = open(warden, key, &b.ctx, lanes);
            let s: Vec<u64> = (b.e.iter().zip(&masks))
                .map(|(&e, &m)| share(e, m))
                .collect();
            s_out = add(&s_out, &s);
        }
        let last = k + 1 == chunks;
        let r_out = if last { [0; 32] } else { salts[k as usize] };
        let end = if last {
            ChunkEnd::Reveal(s_out.clone())
        } else {
            ChunkEnd::Commit(commit(warden, &t, k + 1, &s_out, &r_out))
        };
        let public = ChunkPublic {
            warden,
            lanes,
            t,
            k,
            chunks,
            ballots: part.to_vec(),
            c_in,
            end,
        };
        if let ChunkEnd::Commit(c) = &public.end {
            c_in = Some(*c);
        }
        out.push((
            public,
            ChunkWitness {
                keys: ks.to_vec(),
                s_in: core::mem::replace(&mut s_in, s_out.clone()),
                r_in: core::mem::replace(&mut r_in, r_out),
                s_out,
                r_out,
            },
        ));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex32(s: &str) -> [u8; 32] {
        let v: Vec<u8> = (0..32)
            .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
            .collect();
        v.try_into().unwrap()
    }

    struct Kat {
        warden: u8,
        lanes: usize,
        eid: &'static str,
        t: &'static str,
        c_in: &'static str,
        c_out: &'static str,
        s_in: &'static [u64],
        s_out: &'static [u64],
        r_in: &'static str,
        r_out: &'static str,
        /// `(K, ctx, h, e)` per ballot.
        ballots: &'static [(&'static str, &'static str, &'static str, &'static [u64])],
    }

    /// Output of `scripts/kat.py` (Python `hashlib.shake_256`, no shared code): chunk 1 of 3
    /// over a counted set of exactly these ballots.
    #[rustfmt::skip]
    const KATS: [Kat; 3] = [
    Kat { warden: 3, lanes: 1, eid: "26999eae7379ae1899259847f603d2cbcf130f065aa9eb9ba95f9d70b869b3da", t: "b656c32b9bbe714d474a9f7347f7047238091637da1c3fd7bc87797c90b4dccf",
        c_in: "2892fa4396b1d42872ca451e11d3aee277b43e3f3218803c4ae2dc8cf6015f1d",
        c_out: "61f1f0d2eb7af2417e9def62e466ae9a3273b5888e3744fa435ed1ddec214a86",
        s_in: &[11], s_out: &[1009],
        r_in: "360ccfaa8830cd1c662dac40f94c1a6b69ab8c7777ab200d808f2aec326de42d", r_out: "6aff80d8405d1c8ef94d607555495e3ecd5271d4727594a79095022a7cc74c6a",
        ballots: &[
            ("fe85ef21ab0179ffea6c221aba542dc0700b85f3454e047eab701823b1ab9bfd", "7b235240f4b8a9292afaf1792f8058cb005a842b9f19261b2dc260afcc66ca22",
             "499a80baadc453ac4258d7535cb86dadc2806c1b3f3e8d407bcfafef5db90fe5", &[4235625425602756502]),
            ("4e32287cc782dc9711550b1b685e3156d0faa9594520e1a0a4b76c57e6d037c9", "fe4daf55d2d16454595cc37e5b30aef57009e29df0fe76d0baca846ab3b5dc5a",
             "286a915464c14c5e25b7a9495340cfb4e3d0f09791c6771f2d86bc2d212030a8", &[14303075176878196343]),
        ] },
    Kat { warden: 1, lanes: 2, eid: "0c0fdc0038767b600699e6739564b01962c226af27f9b8a0202311e171f0e284", t: "d118eb6a86fd11517424f700f14cbbe43e5598a84c2e239bc735318661e248d0",
        c_in: "56bad2def7abf1dc76ba5933cb2f10a9ff8188989c38c7cc8b6593381834a245",
        c_out: "a3377658fe10fe0ef1bcebb2bdb442949b6e252e6476a9dd911390a436c28696",
        s_in: &[11, 18], s_out: &[3012, 3078],
        r_in: "1398051733622dc1c4f9073d988b155c0f9780eb14034bfd948ee0d931bacd3d", r_out: "ed1a1d228c60490d20deb2a1d7c321173fbd73cbc3ac95747e3e5e473bb0b625",
        ballots: &[
            ("3fd406c5b52f64bb47c587f1b60a64f37e51cf5dd3da5cc719d2369d1ca35e5f", "ee0632395232e265b8b88eadd589b94ef2da3e9275e3ce837b3952429395aadb",
             "5512fe4ca4fef6a03b9caebb16c8658e0d3ee3de7608c97db3086e0c22fa14fa", &[12132639200261698206, 2328773826761820108]),
            ("fa5e7814487ff87aac3607fb6d1a02b35764ec5c9c4a85c5b7e40fd3d0eba419", "0bdb61416fb3c12cf636257d34dea55da5387d7c3e34607bba51972d7021327d",
             "5ee6e58fc043586754411b12092ce710545159574a30dbedc658d00aa946e035", &[3545944831644899773, 9095164313070872640]),
            ("c7c97cf5551062987ee198914c3ad00af1f92341cd5831a7b3d26b9af364aa8e", "8a4163e9f54c75dafa4105ab76a8768df3d57940546d6b2d6af9b0f1879c804a",
             "5c6e851de1ba7979230490d94dfac038b44be95b4aa8caf0d332a988d0e1a030", &[11533969180113205078, 17013859647977096746]),
        ] },
    Kat { warden: 16, lanes: 6, eid: "40b2271b92ee3efd3336d612d2b6b8fc8ddd63151ced3c116fef013b46beee81", t: "338fbf036d3791f0c834e400c55d8a1a09784437aae9491a1307edb3182e3331",
        c_in: "703d80bdd97fecdfe6f2c5b812d2b3a96cdb1f9992195a6b53c1569dec3d949f",
        c_out: "d97a0ec5ee58d69b0fae6051e0b959014af3772dc3a8a9c3f4bf4ac5c751f161",
        s_in: &[11, 18, 25, 32, 39, 46], s_out: &[3012, 3078, 3136, 3194, 3252, 3310],
        r_in: "4646e9ada6e9b0a8c0312ecc9ad41e12a507632e8f1e8f89eb5ce86feb9e946c", r_out: "e73680d514270ad2d218e3069c9f457b375709b2adfcfe09bffa16c11431a5ef",
        ballots: &[
            ("6b01f30058977520e0e7d428c9af29e3cce7e6ad3f55b471a66c8d6272bee7c8", "7d52d682b9ac0bb4f71c2cac7c5a42ae5bc3aa78bfc24786d8f37a1ca585ad82",
             "2727b4496fdb1c8ec2c6d4605fb146a806a0f496714826fe55e93bdbba364ab3", &[15336591324921494035, 16584017555521703402, 15778994021794238320, 12726306602045914043, 10826714392123748638, 6808657678454858437]),
            ("2ff58b095c75ace0d513a9106a0c4eeddca90c4b1556a0ef928a9b24d5111e6d", "10caa223ec3ab36254ad9a03393cec3a5b5497d9a01d636140bfbf8180374a0f",
             "2cd8a27366490e96f6026cac4574b3e53370a699e419d2f4314d8a42ac77b714", &[9615392419785782481, 6038271121154981722, 2889952485317936412, 12224863195208945243, 13501449291951471009, 9613713216703023278]),
            ("59f9310af3e68cfca0a066d2d4cac8a657cb81a3b777f2070b900bffec309ff8", "374bb739cbdb637a6304608c7431cc1a0bc2692c84c921d4841ae73a9f2f06ab",
             "0510bf51a3f5158cb773790743fc8634011aae9f1a7822523152f35bfc61e52a", &[14839411951171793356, 4283722481447712831, 17339032502150164755, 4263348396132713348, 5831904960804841540, 3300606242169195536]),
        ] },
    ];

    /// The KAT's chunk and the `T` this crate derives for it.
    fn kat_chunk(k: &Kat) -> ([u8; 32], ChunkPublic, ChunkWitness) {
        let ballots: Vec<BallotPublic> = (k.ballots.iter())
            .map(|(_, ctx, h, e)| BallotPublic {
                ctx: hex32(ctx),
                e: e.to_vec(),
                h: hex32(h),
            })
            .collect();
        let t = context_t(&hex32(k.eid), k.warden, &set_digest(k.lanes, &ballots), 3);
        let p = ChunkPublic {
            warden: k.warden,
            lanes: k.lanes,
            t: hex32(k.t),
            k: 1,
            chunks: 3,
            ballots,
            c_in: Some(hex32(k.c_in)),
            end: ChunkEnd::Commit(hex32(k.c_out)),
        };
        let w = ChunkWitness {
            keys: k.ballots.iter().map(|b| hex32(b.0)).collect(),
            s_in: k.s_in.to_vec(),
            r_in: hex32(k.r_in),
            s_out: k.s_out.to_vec(),
            r_out: hex32(k.r_out),
        };
        (t, p, w)
    }

    #[test]
    fn python_kats() {
        for k in &KATS {
            let (t, p, w) = kat_chunk(k);
            assert_eq!(t, p.t);
            check_chunk(&p, &w).unwrap();
            for (v, (b, key)) in p.ballots.iter().zip(&w.keys).enumerate() {
                assert_eq!(open(k.warden, key, &b.ctx, k.lanes).0, b.h, "ballot {v}");
            }
        }
    }

    /// The permutation schedule the AIR proves gives the same bytes as the sponge.
    #[test]
    fn single_permutation_matches_the_sponge() {
        for k in &KATS {
            let (_, p, w) = kat_chunk(k);
            let inputs = chunk_inputs(&p, &w);
            assert_eq!(inputs.len(), p.ballots.len() + 2);
            let squeeze = |input: &[u64; 25]| -> Vec<u8> {
                permute(input)[..17]
                    .iter()
                    .flat_map(|l| l.to_le_bytes())
                    .collect()
            };
            for (v, b) in p.ballots.iter().enumerate() {
                let bytes = squeeze(&inputs[1 + v]);
                assert_eq!(bytes[..32], b.h);
                let (_, masks) = open(p.warden, &w.keys[v], &b.ctx, p.lanes);
                for (f, m) in masks.iter().enumerate() {
                    assert_eq!(mask_of(&bytes, f), *m);
                }
            }
            let ChunkEnd::Commit(c_out) = p.end else {
                unreachable!()
            };
            let c_in = p.c_in.unwrap();
            for (input, c) in [(&inputs[0], c_in), (&inputs[inputs.len() - 1], c_out)] {
                assert_eq!(squeeze(input)[..32], c);
            }
        }
    }

    /// `open` and the input block the AIR proves agree with the wardens v3 stream and with the
    /// ballot circuit's `shake_ref` for random keys and contexts.
    #[test]
    fn stream_matches_wardens_and_ballot() {
        use ballot::shake_ref::{
            MAX_SHAKE_LANES, SHAKE_PREFIX_LEN, ShakePerm, commitment, mask_lane, rate_block,
        };
        use rand::rngs::StdRng;
        use rand::{RngExt, SeedableRng};
        use wardens_crypto::{SharedKey, warden_stream};

        assert_eq!((STREAM_LEN, MAX_LANES), (SHAKE_PREFIX_LEN, MAX_SHAKE_LANES));
        let mut rng = StdRng::seed_from_u64(0x7a11_5eed);
        for warden in [1u8, 5, 16] {
            for lanes in [1usize, 2, 6] {
                for _ in 0..8 {
                    let (key, ctx): ([u8; 32], [u8; 32]) = (rng.random(), rng.random());
                    let (h, masks) = open(warden, &key, &ctx, lanes);
                    let (wh, wm) = warden_stream(&SharedKey::from_bytes(key), &ctx, warden, lanes);
                    let wm: Vec<u64> = wm.iter().map(|m| m.value()).collect();
                    assert_eq!((h, &masks), (wh, &wm), "wardens: i={warden} L={lanes}");

                    let input = padded_state(&stream_input(warden, &key, &ctx));
                    let perm = ShakePerm::of_block(warden, &rate_block(warden, &key, &ctx));
                    assert_eq!(input, perm.input, "ballot input: i={warden} L={lanes}");
                    assert_eq!(permute(&input), perm.output);
                    assert_eq!(commitment(&perm.output), h);
                    for (l, m) in masks.iter().enumerate() {
                        assert_eq!(mask_lane(&perm.output, l), Some(*m), "ballot mask {l}");
                    }
                }
            }
        }
    }

    #[test]
    fn relation_rejects_each_tamper() {
        let (_, p, w) = kat_chunk(&KATS[1]);
        type Edit = fn(&mut ChunkPublic, &mut ChunkWitness);
        let cases: [(Edit, RelationError); 12] = [
            (|_, w| w.keys[1][0] ^= 1, RelationError::H(1)),
            (
                |p, _| p.ballots[2].ctx = p.ballots[0].ctx,
                RelationError::H(2),
            ),
            (|p, _| p.warden = 2, RelationError::H(0)),
            (|p, _| p.ballots[0].e[1] ^= 1, RelationError::Sum),
            (
                |p, w| {
                    p.ballots.remove(1);
                    w.keys.remove(1);
                },
                RelationError::Sum,
            ),
            (|_, w| w.r_in[0] ^= 1, RelationError::CIn),
            (|p, _| p.t[0] ^= 1, RelationError::CIn),
            (|p, _| p.k = 0, RelationError::Shape),
            (
                |p, _| {
                    p.k = 0;
                    p.c_in = None;
                },
                RelationError::ZeroStart,
            ),
            (|_, w| w.r_out[3] ^= 1, RelationError::COut),
            (|p, _| p.ballots[0].e[0] = P, RelationError::Encoding),
            (|p, _| p.lanes = 7, RelationError::Shape),
        ];
        for (i, (edit, want)) in cases.into_iter().enumerate() {
            let (mut p, mut w) = (p.clone(), w.clone());
            edit(&mut p, &mut w);
            assert_eq!(check_chunk(&p, &w), Err(want), "case {i}");
        }
    }

    #[test]
    fn plan_sums_shares_across_chunks() {
        let lanes = 2;
        let ballots: Vec<Counted> = (0..7u8)
            .map(|v| make_ballot(5, [v; 32], [v ^ 0x5A; 32], &[u64::from(v), P - 1]))
            .collect();
        let entries: Vec<BallotPublic> = ballots.iter().map(|b| b.public.clone()).collect();
        let keys: Vec<[u8; 32]> = ballots.iter().map(|b| b.key).collect();
        let d = set_digest(lanes, &entries);
        assert_eq!(
            plan(&[1; 32], 5, lanes, &d, &entries, &keys, 3, &[[1; 32]]).err(),
            Some(RelationError::Encoding),
            "one salt per inner boundary"
        );
        let chunks = plan(
            &[1; 32],
            5,
            lanes,
            &d,
            &entries,
            &keys,
            3,
            &[[1; 32], [2; 32]],
        )
        .unwrap();
        assert_eq!(chunks.len(), 3);
        assert_eq!(chunks[0].0.c_in, None);
        for (k, (p, w)) in chunks.iter().enumerate() {
            assert_eq!(p.t, context_t(&[1; 32], 5, &d, 3));
            assert_eq!(p.ballots[..], entries[3 * k..(3 * k + 3).min(7)]);
            check_chunk(p, w).unwrap();
            if k > 0 {
                assert_eq!(ChunkEnd::Commit(p.c_in.unwrap()), chunks[k - 1].0.end);
            }
        }
        assert_eq!(chunks[2].0.end, ChunkEnd::Reveal(vec![21, P - 7]));
    }

    /// `T` changes with each of its inputs, and the set digest with the entries and their order.
    #[test]
    fn context_binds_every_field() {
        let entries: Vec<BallotPublic> = (0..3u8)
            .map(|v| make_ballot(2, [v; 32], [v; 32], &[1]).public)
            .collect();
        let d = set_digest(1, &entries);
        let t = context_t(&[1; 32], 2, &d, 3);
        for other in [
            context_t(&[2; 32], 2, &d, 3),
            context_t(&[1; 32], 3, &d, 3),
            context_t(&[1; 32], 2, &[0; 32], 3),
            context_t(&[1; 32], 2, &d, 2),
        ] {
            assert_ne!(other, t);
        }
        let mut swapped = entries.clone();
        swapped.swap(0, 1);
        let mut changed = entries.clone();
        changed[2].e[0] ^= 1;
        assert_ne!(set_digest(1, &swapped), d);
        assert_ne!(set_digest(1, &changed), d);
        assert_ne!(set_digest(2, &entries), d);
    }
}
