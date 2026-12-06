//! Native reference of the selection statement (README §Statement): the byte formats of handles,
//! flag-key tags and pads, the public-input checks, the selection rule and the hub's flags. The
//! prover checks the relation here before building traces; tests cross-check it against Python.

use ballot::keccak_ref::{RATE_SHAKE256, keccak_f1600, shake256};
use p3_field::{PrimeCharacteristicRing, PrimeField64};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::Val;

/// Goldilocks modulus.
pub const P: u64 = Val::ORDER_U64;
/// `76 02`: "v", format 2, the first two bytes of every wardens SHAKE input.
pub const HDR: [u8; 2] = [0x76, 0x02];
pub const KIND_HANDLE: u8 = 0x07;
pub const KIND_PAD: u8 = 0x0A;
pub const KIND_TAG: u8 = 0x0B;
/// Selection-internal kinds, reserved in the spec: boundary commitments between chunks and the
/// round-1 data commitments (README §Chunks).
pub const KIND_CHAIN: u8 = 0x0E;
pub const KIND_COMMIT: u8 = 0x0F;
/// Pads per SHAKE256 squeeze block: 8 chunks of 16 bytes.
pub const PADS_PER_BLOCK: usize = 8;
/// As in the ballot circuit.
pub const MAX_WARDENS: usize = 16;
/// Hard cap on logged entries until the cross-chunk design is audited (spec ruling RC2).
pub const MAX_ENTRIES: usize = 1 << 16;
/// Census plus dummy list.
pub const MAX_CENSUS: usize = 1 << 20;
const SHAKE_PAD: u8 = 0x1F;

/// The padded rate block absorbing `msg` (at most 134 bytes) as a fresh-state Keccak input.
pub fn padded_state(msg: &[u8]) -> [u64; 25] {
    assert!(msg.len() < RATE_SHAKE256 - 1, "one-block message");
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

pub fn permute(input: &[u64; 25]) -> [u64; 25] {
    let mut s = *input;
    keccak_f1600(&mut s);
    s
}

/// The first 32 squeezed bytes of a single-block sponge, from its output state.
pub fn digest_of(out: &[u64; 25]) -> [u8; 32] {
    let mut d = [0u8; 32];
    for (c, lane) in d.as_chunks_mut::<8>().0.iter_mut().zip(out) {
        c.copy_from_slice(&lane.to_le_bytes());
    }
    d
}

/// 16 squeezed bytes as a u128 LE reduced mod p.
pub fn reduce16(b: &[u8]) -> u64 {
    let mut x = [0u8; 16];
    x.copy_from_slice(&b[..16]);
    (u128::from_le_bytes(x) % u128::from(P)) as u64
}

/// LE u32 words of 32 bytes: the unit the AIR compares and sorts voter ids in.
pub fn words(b: &[u8; 32]) -> [u32; 8] {
    core::array::from_fn(|w| {
        u32::from_le_bytes([b[4 * w], b[4 * w + 1], b[4 * w + 2], b[4 * w + 3]])
    })
}

/// `76 02 07 00 || eid || voter_id || rho`, 100 bytes.
pub fn handle_input(eid: &[u8; 32], voter_id: &[u8; 32], rho: &[u8; 32]) -> [u8; 100] {
    let mut m = [0u8; 100];
    m[..4].copy_from_slice(&[HDR[0], HDR[1], KIND_HANDLE, 0]);
    m[4..36].copy_from_slice(eid);
    m[36..68].copy_from_slice(voter_id);
    m[68..].copy_from_slice(rho);
    m
}

/// `t = SHAKE256(76 02 07 00 || eid || voter_id || rho)[0..32]`.
pub fn handle(eid: &[u8; 32], voter_id: &[u8; 32], rho: &[u8; 32]) -> [u8; 32] {
    let mut m = handle_input(eid, voter_id, rho);
    let mut t = [0u8; 32];
    shake256(&m, &mut t);
    m.zeroize();
    t
}

/// `76 02 0B i || Kf_i`, 36 bytes.
pub fn tag_input(warden: u8, key: &[u8; 32]) -> [u8; 36] {
    let mut m = [0u8; 36];
    m[..4].copy_from_slice(&[HDR[0], HDR[1], KIND_TAG, warden]);
    m[4..].copy_from_slice(key);
    m
}

/// `hf_i = SHAKE256(76 02 0B i || Kf_i)[0..32]`.
pub fn flag_tag(warden: u8, key: &[u8; 32]) -> [u8; 32] {
    let mut m = tag_input(warden, key);
    let mut t = [0u8; 32];
    shake256(&m, &mut t);
    m.zeroize();
    t
}

/// `76 02 0A i || Kf_i || j as u64 LE`, 44 bytes.
pub fn pad_input(warden: u8, key: &[u8; 32], j: u64) -> [u8; 44] {
    let mut m = [0u8; 44];
    m[..4].copy_from_slice(&[HDR[0], HDR[1], KIND_PAD, warden]);
    m[4..36].copy_from_slice(key);
    m[36..].copy_from_slice(&j.to_le_bytes());
    m
}

/// `P_{i,j} = SHAKE256(76 02 0A i || Kf_i || j u64 LE)[0..128]` as eight pads: chunk `c` is
/// `pad_i(8j + c)`.
pub fn pad_block(warden: u8, key: &[u8; 32], j: u64) -> [u64; PADS_PER_BLOCK] {
    let mut m = pad_input(warden, key, j);
    let mut x = [0u8; 128];
    shake256(&m, &mut x);
    let pads = core::array::from_fn(|c| reduce16(&x[16 * c..]));
    m.zeroize();
    x.zeroize();
    pads
}

/// `pad_i(k)`: chunk `k mod 8` of `P_{i, k div 8}`.
pub fn pad(warden: u8, key: &[u8; 32], k: u64) -> u64 {
    pad_block(warden, key, k / PADS_PER_BLOCK as u64)[(k % PADS_PER_BLOCK as u64) as usize]
}

/// Coefficient `c >= 1` of `F_k`, from the hub's seed (spec ruling RM1). Hub-internal: no verifier
/// sees it, so any PRF does; this one is BLAKE3 reduced mod p.
pub fn flag_coefficient(seed: &[u8; 32], k: u64, c: u8) -> u64 {
    let x = wardens_crypto::h_secret(
        "selection-flag-coefficient",
        &[seed, &k.to_le_bytes(), &[c]],
    );
    reduce16(&x)
}

/// `F_k`'s `theta` coefficients: `b_k`, then the seeded ones.
pub fn flag_poly(seed: &[u8; 32], k: u64, theta: usize, b: bool) -> Vec<u64> {
    let mut f = vec![u64::from(b)];
    f.extend((1..theta).map(|c| flag_coefficient(seed, k, c as u8)));
    f
}

/// `F(x)` in `F_p`.
pub fn eval_poly(coeffs: &[u64], x: u64) -> Val {
    let x = Val::from_u64(x);
    coeffs
        .iter()
        .rev()
        .fold(Val::ZERO, |acc, &c| acc * x + Val::from_u64(c))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum RelationError {
    #[error(
        "nu outside 1..=16, theta outside 1..=nu, too many entries or census rows, or a list of \
         the wrong length"
    )]
    Shape,
    #[error("a flag is not a canonical field element")]
    Encoding,
    #[error("exclusions not ascending in range, or census and dummy lists not sorted and disjoint")]
    Lists,
    #[error("entry {0}: the opening does not hash to the handle")]
    Opening(usize),
    #[error("entry {0}: the voter id is in neither the census nor the dummy list")]
    NotEnrolled(usize),
    #[error("entry {0}: another entry of its voter has the same intake sequence number")]
    Seq(usize),
    #[error("warden {0}: the flag key does not match its tag")]
    Tag(usize),
    #[error("entry {0}: a published flag is not F_k(i) + pad_i(k)")]
    Flag(usize),
    #[error("n_selected is below min_selected")]
    MinSelected,
}

/// Everything the verifier takes: the log, the lists, the wardens' tags and the published flags.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SelectionPublic {
    pub eid: [u8; 32],
    /// `t_k` for `k = 0..N`, in log order.
    pub handles: Vec<[u8; 32]>,
    /// The exclusion set `X`, ascending entry indices.
    pub excluded: Vec<u32>,
    /// Real voter ids, strictly ascending.
    pub census: Vec<[u8; 32]>,
    /// Dummy voter ids, strictly ascending, disjoint from the census.
    pub dummies: Vec<[u8; 32]>,
    pub nu: u8,
    pub theta: u8,
    /// `hf_i` for `i = 1..=nu`.
    pub flag_tags: Vec<[u8; 32]>,
    /// `f~_{k,i}` at `k·nu + i − 1`.
    pub flags: Vec<u64>,
    pub min_selected: u64,
}

impl SelectionPublic {
    pub fn n(&self) -> usize {
        self.handles.len()
    }

    pub fn nu(&self) -> usize {
        usize::from(self.nu)
    }

    pub fn theta(&self) -> usize {
        usize::from(self.theta)
    }

    /// The exclusion bit of every entry; `check` first.
    pub fn excluded_bits(&self) -> Vec<bool> {
        let mut x = vec![false; self.n()];
        for &k in &self.excluded {
            x[k as usize] = true;
        }
        x
    }

    /// The lookup table: census rows (flag 0) then dummy rows (flag 1).
    pub fn table(&self) -> Vec<([u8; 32], bool)> {
        let c = self.census.iter().map(|v| (*v, false));
        c.chain(self.dummies.iter().map(|v| (*v, true))).collect()
    }

    /// Shapes and encodings of the public side alone; the verifier runs this first.
    pub fn check(&self) -> Result<(), RelationError> {
        let n = self.n();
        let shape = (1..=MAX_WARDENS).contains(&self.nu())
            && (1..=self.nu()).contains(&self.theta())
            && self.flag_tags.len() == self.nu()
            && n <= MAX_ENTRIES
            && Some(self.flags.len()) == n.checked_mul(self.nu())
            && self.census.len() + self.dummies.len() <= MAX_CENSUS;
        if !shape {
            return Err(RelationError::Shape);
        }
        if self.flags.iter().any(|&f| f >= P) {
            return Err(RelationError::Encoding);
        }
        let ascending = |v: &[[u8; 32]]| v.windows(2).all(|w| w[0] < w[1]);
        let lists = self.excluded.windows(2).all(|w| w[0] < w[1])
            && self.excluded.last().is_none_or(|&k| (k as usize) < n)
            && ascending(&self.census)
            && ascending(&self.dummies)
            && disjoint(&self.census, &self.dummies);
        lists.then_some(()).ok_or(RelationError::Lists)
    }

    /// BLAKE3 of every public input of the relation under the `selection-statement` tag;
    /// `min_selected` is a check on the output, not part of it.
    pub fn digest(&self) -> [u8; 32] {
        let n = (self.n() as u64).to_le_bytes();
        let (nc, nd, nx) = (
            (self.census.len() as u64).to_le_bytes(),
            (self.dummies.len() as u64).to_le_bytes(),
            (self.excluded.len() as u64).to_le_bytes(),
        );
        let shape = [self.nu, self.theta];
        let mut parts: Vec<&[u8]> = vec![&self.eid, &n, &shape, &nc, &nd, &nx];
        let excl: Vec<u8> = self.excluded.iter().flat_map(|o| o.to_le_bytes()).collect();
        let flags: Vec<u8> = self.flags.iter().flat_map(|f| f.to_le_bytes()).collect();
        parts.extend(self.handles.iter().map(|h| &h[..]));
        parts.push(&excl);
        parts.extend(self.census.iter().chain(&self.dummies).map(|v| &v[..]));
        parts.extend(self.flag_tags.iter().map(|t| &t[..]));
        parts.push(&flags);
        wardens_crypto::h("selection-statement", &parts)
    }
}

fn disjoint(a: &[[u8; 32]], b: &[[u8; 32]]) -> bool {
    let (mut i, mut j) = (0, 0);
    while i < a.len() && j < b.len() {
        match a[i].cmp(&b[j]) {
            core::cmp::Ordering::Less => i += 1,
            core::cmp::Ordering::Greater => j += 1,
            core::cmp::Ordering::Equal => return false,
        }
    }
    true
}

/// A handle opening, sent to the hub with the envelope and never published.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct Opening {
    pub voter_id: [u8; 32],
    pub rho: [u8; 32],
}

/// The hub's secrets: every opening and intake sequence number in log order, the flag keys `Kf_i`
/// and the coefficient seed.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SelectionWitness {
    pub openings: Vec<Opening>,
    /// `seq_k`, the hub's private intake order of entry `k`; distinct among a voter's entries.
    pub seqs: Vec<u32>,
    pub flag_keys: Vec<[u8; 32]>,
    pub coef_seed: [u8; 32],
}

/// The selection rule's outputs for a log.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Selection {
    pub dummy: Vec<bool>,
    pub last: Vec<bool>,
    /// `b_k = last_k · (1 − dummy_k)`, over the whole log (spec ruling RM1).
    pub b: Vec<bool>,
    /// Entry indices in sorted order, by `(voter_id words, seq)`.
    pub order: Vec<usize>,
    /// `Σ b_k` over the entries not excluded.
    pub n_selected: u64,
}

/// The sort key: the voter id's LE u32 words, word 0 first, then `seq`.
pub fn sort_key(voter_id: &[u8; 32], seq: u32) -> ([u32; 8], u32) {
    (words(voter_id), seq)
}

/// The selection rule for voter ids `vids` and intake numbers `seqs` (one each per entry);
/// `p.check()` first.
pub fn select(
    p: &SelectionPublic,
    vids: &[[u8; 32]],
    seqs: &[u32],
) -> Result<Selection, RelationError> {
    let n = p.n();
    if vids.len() != n || seqs.len() != n {
        return Err(RelationError::Shape);
    }
    let mut dummy = Vec::with_capacity(n);
    for (k, v) in vids.iter().enumerate() {
        match (p.census.binary_search(v), p.dummies.binary_search(v)) {
            (Ok(_), _) => dummy.push(false),
            (_, Ok(_)) => dummy.push(true),
            _ => return Err(RelationError::NotEnrolled(k)),
        }
    }
    let mut order: Vec<usize> = (0..n).collect();
    order.sort_by_key(|&k| sort_key(&vids[k], seqs[k]));
    let key = |k: usize| sort_key(&vids[k], seqs[k]);
    if let Some(w) = order.windows(2).find(|w| key(w[0]) == key(w[1])) {
        return Err(RelationError::Seq(w[1]));
    }
    let mut last = vec![false; n];
    for (r, &k) in order.iter().enumerate() {
        last[k] = order.get(r + 1).is_none_or(|&q| vids[q] != vids[k]);
    }
    let b: Vec<bool> = (0..n).map(|k| last[k] && !dummy[k]).collect();
    let excl = p.excluded_bits();
    let n_selected = (0..n).filter(|&k| b[k] && !excl[k]).count() as u64;
    Ok(Selection {
        dummy,
        last,
        b,
        order,
        n_selected,
    })
}

/// The published flags `f~_{k,i} = F_k(i) + pad_i(k)` for the selection `b`.
pub fn masked_flags(
    nu: usize,
    theta: usize,
    keys: &[[u8; 32]],
    seed: &[u8; 32],
    b: &[bool],
) -> Vec<u64> {
    let mut out = Vec::with_capacity(b.len() * nu);
    let blocks: Vec<Vec<[u64; PADS_PER_BLOCK]>> = (1..=nu)
        .map(|i| {
            (0..b.len().div_ceil(PADS_PER_BLOCK) as u64)
                .map(|j| pad_block(i as u8, &keys[i - 1], j))
                .collect()
        })
        .collect();
    for (k, &bk) in b.iter().enumerate() {
        let mut f = flag_poly(seed, k as u64, theta, bk);
        for (i, warden) in (1..=nu as u64).zip(&blocks) {
            let pad = warden[k / PADS_PER_BLOCK][k % PADS_PER_BLOCK];
            out.push((eval_poly(&f, i) + Val::from_u64(pad)).as_canonical_u64());
        }
        f.zeroize();
    }
    out
}

/// The full relation: openings, enrolment, distinct intake numbers per voter, tags and every
/// flag; returns the selection.
pub fn check_witness(
    p: &SelectionPublic,
    w: &SelectionWitness,
) -> Result<Selection, RelationError> {
    p.check()?;
    if w.openings.len() != p.n() || w.flag_keys.len() != p.nu() {
        return Err(RelationError::Shape);
    }
    for (k, (o, t)) in w.openings.iter().zip(&p.handles).enumerate() {
        if handle(&p.eid, &o.voter_id, &o.rho) != *t {
            return Err(RelationError::Opening(k));
        }
    }
    for (i, (key, tag)) in w.flag_keys.iter().zip(&p.flag_tags).enumerate() {
        if flag_tag(i as u8 + 1, key) != *tag {
            return Err(RelationError::Tag(i + 1));
        }
    }
    let vids: Vec<[u8; 32]> = w.openings.iter().map(|o| o.voter_id).collect();
    let s = select(p, &vids, &w.seqs)?;
    let flags = masked_flags(p.nu(), p.theta(), &w.flag_keys, &w.coef_seed, &s.b);
    let nu = p.nu();
    if let Some(i) = (0..flags.len()).find(|&i| flags[i] != p.flags[i]) {
        return Err(RelationError::Flag(i / nu));
    }
    if s.n_selected < p.min_selected {
        return Err(RelationError::MinSelected);
    }
    Ok(s)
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

    /// Output of `scripts/kat.py` (Python `hashlib.shake_256`, no shared code).
    /// `(eid, voter_id, rho, t)`.
    #[rustfmt::skip]
    const HANDLES: [(&str, &str, &str, &str); 3] = [
    ("776a87aeb2fe59e95d0f2dafc167d84a405e086c6a14d748dffc9d613208d848", "47f8c8d01e64c3967bf06ff3165077c0b2c0c7397b7f995d77e435b5da5f3a05",
     "958d25328a09010834fa3357f3647c45eb8c561cfd31404a9d0ae9f7df5d00f4", "77cb08cd530913cac489692ffe7ebe07a4cb9c3165f88936989413f0c87ebd0f"),
    ("26999eae7379ae1899259847f603d2cbcf130f065aa9eb9ba95f9d70b869b3da", "757d78816dae0dca0fec65539969f577d07a2b9ef5be75387b5b9b9fdae68f2b",
     "9ef737992426607ff51ebddde2e1744a009370f66331167e8c3f2dacace0871a", "aee195430838aa2a6b88bf15816003dd73ff045302d00e187175a619f5326adf"),
    ("0c0fdc0038767b600699e6739564b01962c226af27f9b8a0202311e171f0e284", "9e3b2806d1c9dcb16d8e3938693f0f7e869cb9148c11bcc5f75fa80d664afdb0",
     "e4ea5fb422744fdf4a85d44e9e04eeafd324b3d56d86e492a072ea32d8c3fd69", "1f772fdc0e43ea56652e6f8e4d9a1ec0e6937d0e3775a84c287d43813df5b26a"),
];
    /// `(i, Kf_i, hf_i, j, P_{i,j} as eight reduced u64)`.
    #[rustfmt::skip]
    const PADS: [(u8, &str, &str, u64, [u64; 8]); 3] = [
    (1, "a0c6ad7bc0873fe58523b562ec48b163f6c4759d820876b9aa6f57a1f3f853a0", "f6d6b736e656d09ccbe39de287ee43ec355cb2207941d7d75207b7a12150c2d9", 0,
     [5615057166819603416, 2295921058291753123, 17227489023235026296, 7480332182764238211, 17931045040152946968, 5980764131861000204, 12793163763731251665, 9639941468244404282]),
    (5, "823b748dff9093883bb8a34fe9c5a22ba3874b2fef1c34d42660f579c7914284", "63dba3ef4f1b93575ab7590777df67e7b9dcb312ab7cdf76a227d0830f6b00fd", 3,
     [10527307021887654770, 5304425239908928523, 5557888580423040195, 17708271339191004226, 14131042293212195894, 10758493649169599515, 12953606829424831083, 12941115457581417717]),
    (16, "81f809a1ef6eacc0190a6e81e372ffe4bd6e7fff19f9e9e82ee03fea13edae48", "d9940fceb8bdeb58c27965084d7647e13e935e946c713b312e2d6cb8fc0df158", 70000,
     [7516200214640409217, 2365053413021290501, 15430821856104480825, 11100621040589393930, 4903783330004786255, 5528157933493617461, 3011812382170956983, 2597233714593963299]),
];

    #[test]
    fn python_kats() {
        for (eid, vid, rho, t) in HANDLES {
            assert_eq!(handle(&hex32(eid), &hex32(vid), &hex32(rho)), hex32(t));
        }
        for (i, key, tag, j, pads) in PADS {
            let key = hex32(key);
            assert_eq!(flag_tag(i, &key), hex32(tag), "tag {i}");
            assert_eq!(pad_block(i, &key, j), pads, "block {i}/{j}");
            for (c, &want) in pads.iter().enumerate() {
                assert_eq!(pad(i, &key, 8 * j + c as u64), want);
            }
        }
    }

    /// One permutation of the padded block gives the sponge's bytes, for every format.
    #[test]
    fn single_block_formats_match_the_sponge() {
        let (a, b, c) = ([1u8; 32], [2u8; 32], [3u8; 32]);
        let out = permute(&padded_state(&handle_input(&a, &b, &c)));
        assert_eq!(digest_of(&out), handle(&a, &b, &c));
        let out = permute(&padded_state(&tag_input(5, &a)));
        assert_eq!(digest_of(&out), flag_tag(5, &a));
        let out = permute(&padded_state(&pad_input(5, &a, 9)));
        let bytes: Vec<u8> = out[..16].iter().flat_map(|l| l.to_le_bytes()).collect();
        let want = pad_block(5, &a, 9);
        for (c, w) in want.iter().enumerate() {
            assert_eq!(reduce16(&bytes[16 * c..]), *w);
        }
    }

    fn public(vids: &[[u8; 32]], census: Vec<[u8; 32]>, dummies: Vec<[u8; 32]>) -> SelectionPublic {
        SelectionPublic {
            eid: [9; 32],
            handles: vec![[0; 32]; vids.len()],
            excluded: vec![],
            census,
            dummies,
            nu: 3,
            theta: 2,
            flag_tags: vec![[0; 32]; 3],
            flags: vec![0; 3 * vids.len()],
            min_selected: 0,
        }
    }

    /// Revotes, a dummy and an excluded last entry, which never resurrects an earlier one.
    #[test]
    fn selection_rule() {
        let (a, b, d) = ([1u8; 32], [2u8; 32], [7u8; 32]);
        let vids = [a, b, a, d, b, a];
        let mut p = public(&vids, vec![a, b], vec![d]);
        p.check().unwrap();
        let mut seqs: Vec<u32> = (0..6).map(|k| 10 * k).collect();
        let s = select(&p, &vids, &seqs).unwrap();
        assert_eq!(s.dummy, [false, false, false, true, false, false]);
        assert_eq!(s.last, [false, false, false, true, true, true]);
        assert_eq!(s.b, [false, false, false, false, true, true]);
        assert_eq!(s.n_selected, 2);
        p.excluded = vec![5];
        let s = select(&p, &vids, &seqs).unwrap();
        assert_eq!(s.b, [false, false, false, false, true, true]);
        assert_eq!(s.n_selected, 1);
        // seq, not k, decides which entry is last.
        seqs.swap(2, 5);
        let s = select(&p, &vids, &seqs).unwrap();
        assert_eq!(s.b, [false, false, true, false, true, false]);
        assert_eq!(
            select(&p, &[a, b, a, [3; 32], b, a], &seqs).err(),
            Some(RelationError::NotEnrolled(3))
        );
        // Two entries of voter b share a seq; another voter may reuse it.
        seqs[4] = seqs[1];
        assert_eq!(select(&p, &vids, &seqs).err(), Some(RelationError::Seq(4)));
        seqs[4] = seqs[0];
        select(&p, &vids, &seqs).unwrap();
    }

    #[test]
    fn public_checks() {
        let (a, b) = ([1u8; 32], [2u8; 32]);
        let p = public(&[a, b], vec![a, b], vec![]);
        p.check().unwrap();
        type Edit = fn(&mut SelectionPublic);
        let cases: [(Edit, RelationError); 9] = [
            (|p| p.nu = 0, RelationError::Shape),
            (|p| p.theta = 4, RelationError::Shape),
            (
                |p| p.flag_tags.pop().map(drop).unwrap(),
                RelationError::Shape,
            ),
            (|p| p.flags.push(0), RelationError::Shape),
            (|p| p.flags[1] = P, RelationError::Encoding),
            (|p| p.excluded = vec![2], RelationError::Lists),
            (|p| p.excluded = vec![1, 1], RelationError::Lists),
            (|p| p.census.swap(0, 1), RelationError::Lists),
            (|p| p.dummies = vec![[2; 32]], RelationError::Lists),
        ];
        for (i, (edit, want)) in cases.into_iter().enumerate() {
            let mut q = p.clone();
            edit(&mut q);
            assert_eq!(q.check(), Err(want), "case {i}");
        }
    }
}
