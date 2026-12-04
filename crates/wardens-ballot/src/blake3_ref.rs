//! Normative native BLAKE3 schedule (spec F11): every compression T_tmss sends on the `blake3`
//! bus, with its chaining value, block, counter, block length and flags. Every hashed message is
//! one chunk (chunk counter 0, at most 1024 bytes); unused block bytes are zero.
use core::array;

use wardens_crypto::hash::MASK_LABEL;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

pub const IV: [u32; 8] = [
    0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A, 0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
];
pub const MSG_PERMUTATION: [usize; 16] = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8];

pub const CHUNK_START: u32 = 1;
pub const CHUNK_END: u32 = 2;
pub const ROOT: u32 = 8;
pub const KEYED_HASH: u32 = 16;
pub const DERIVE_KEY_CONTEXT: u32 = 32;
pub const DERIVE_KEY_MATERIAL: u32 = 64;

/// Words on the `blake3` bus: cv 8, block 16, counter lo/hi, block_len, flags, output 16.
pub const BUS_WORDS: usize = 8 + 16 + 4 + 16;
pub const BLOCK_LEN: usize = 64;

/// Derive-key context of `share_commit` (`DOMAIN_PREFIX` + tag `share-commit`).
pub const SHARE_COMMIT_CONTEXT: &str = "vocdoni-wardens v1 share-commit";
/// Derive-key context of `csp::credential_digest` (`DOMAIN_PREFIX` + tag `csp-credential`).
pub const CREDENTIAL_CONTEXT: &str = "vocdoni-wardens v1 csp-credential";

/// `MASK_LABEL (23) || eid || voter_id || nonce || index`.
pub const MASK_MSG_LEN: usize = 120;
/// `eid || voter_id || weight u64 LE`.
pub const DIGEST_MSG_LEN: usize = 72;
// T_tmss places the straddling mask bytes at offsets 23, 55 and 87.
const _: () = assert!(MASK_LABEL.len() == 23);

/// One BLAKE3 compression: the inputs of a `Blake3Air` row. `cv` and `block` can hold `K_i`
/// and shares, so Debug shows only the public fields and drop zeroizes.
#[derive(Clone, Default, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct Compression {
    pub cv: [u32; 8],
    pub block: [u32; 16],
    pub counter: u64,
    pub block_len: u32,
    pub flags: u32,
}

impl core::fmt::Debug for Compression {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Compression")
            .field("counter", &self.counter)
            .field("block_len", &self.block_len)
            .field("flags", &self.flags)
            .finish_non_exhaustive()
    }
}

impl Compression {
    /// The 16-word state before round 1.
    pub fn initial_state(&self) -> [u32; 16] {
        let mut s = [0u32; 16];
        s[..8].copy_from_slice(&self.cv);
        s[8..12].copy_from_slice(&IV[..4]);
        s[12] = self.counter as u32;
        s[13] = (self.counter >> 32) as u32;
        s[14] = self.block_len;
        s[15] = self.flags;
        s
    }

    /// Native compression with the full 16-word output (the extended output the XOF uses).
    pub fn compress(&self) -> [u32; 16] {
        fn g(s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize, x: u32, y: u32) {
            s[a] = s[a].wrapping_add(s[b]).wrapping_add(x);
            s[d] = (s[d] ^ s[a]).rotate_right(16);
            s[c] = s[c].wrapping_add(s[d]);
            s[b] = (s[b] ^ s[c]).rotate_right(12);
            s[a] = s[a].wrapping_add(s[b]).wrapping_add(y);
            s[d] = (s[d] ^ s[a]).rotate_right(8);
            s[c] = s[c].wrapping_add(s[d]);
            s[b] = (s[b] ^ s[c]).rotate_right(7);
        }
        let mut s = self.initial_state();
        let mut m = self.block;
        for round in 0..7 {
            g(&mut s, 0, 4, 8, 12, m[0], m[1]);
            g(&mut s, 1, 5, 9, 13, m[2], m[3]);
            g(&mut s, 2, 6, 10, 14, m[4], m[5]);
            g(&mut s, 3, 7, 11, 15, m[6], m[7]);
            g(&mut s, 0, 5, 10, 15, m[8], m[9]);
            g(&mut s, 1, 6, 11, 12, m[10], m[11]);
            g(&mut s, 2, 7, 8, 13, m[12], m[13]);
            g(&mut s, 3, 4, 9, 14, m[14], m[15]);
            if round < 6 {
                m = array::from_fn(|i| m[MSG_PERMUTATION[i]]);
            }
        }
        let out = array::from_fn(|i| {
            if i < 8 {
                s[i] ^ s[i + 8]
            } else {
                s[i] ^ self.cv[i - 8]
            }
        });
        s.zeroize();
        m.zeroize();
        out
    }

    /// The tuple this compression sends on the `blake3` bus, in `Blake3Air` column order.
    pub fn bus_words(&self) -> [u32; BUS_WORDS] {
        let out = self.compress();
        let mut w = [0u32; BUS_WORDS];
        w[..8].copy_from_slice(&self.cv);
        w[8..24].copy_from_slice(&self.block);
        w[24] = self.counter as u32;
        w[25] = (self.counter >> 32) as u32;
        w[26] = self.block_len;
        w[27] = self.flags;
        w[28..].copy_from_slice(&out);
        w
    }
}

/// Which hash a scheduled compression belongs to. `MaskOut(t)` is XOF output block `t`;
/// `Com(b)` and `Dig(b)` are message block `b`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HashKind {
    MaskB0,
    MaskOut(u8),
    Com(u8),
    Dig(u8),
}

/// A compression of the schedule; `warden` is the 1-based index `i`, `None` for the digest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Scheduled {
    pub warden: Option<u8>,
    pub kind: HashKind,
    pub c: Compression,
}

/// The derive-key context key: BLAKE3 of `context` from `IV` with `DERIVE_KEY_CONTEXT`. One
/// compression (flags 43) for the contexts used here; `context` must fit one chunk.
pub fn context_key(context: &str) -> [u32; 8] {
    one_chunk(IV, context.as_bytes(), DERIVE_KEY_CONTEXT)
        .last()
        .map(|c| first_half(&c.compress()))
        .unwrap_or_default()
}

/// Message length of `share_commit` for `lanes` shares: `97 + 8L + 32`.
pub fn com_msg_len(lanes: usize) -> usize {
    lanes.saturating_mul(8).saturating_add(129)
}

/// Blocks of the commitment message: 3 for `L <= 7`, 4 for `L = 8`.
pub fn ncom_blocks(lanes: usize) -> usize {
    com_msg_len(lanes).div_ceil(BLOCK_LEN)
}

/// Lane `l` of a mask output block (`l` taken mod 4): bytes `16·(l mod 4) .. +16` as u128 LE,
/// to be reduced mod p.
pub fn mask_lane(out: &[u32; 16], l: usize) -> u128 {
    let base = 4 * (l % 4);
    (0..4).fold(0u128, |acc, k| {
        acc | (u128::from(out[base + k]) << (32 * k))
    })
}

/// Every compression T_tmss proves, in its row order: per warden `i = 1..ν` (pairing `keys[i-1]`
/// with `shares[i-1]`, lanes `shares[i-1][l]`) MaskB0, MaskOut(0..ceil(L/4)), Com(0..ncb); then
/// Dig(0), Dig(1) when `weight` is given.
pub fn schedule(
    eid: &[u8; 32],
    vid: &[u8; 32],
    nonce: &[u8; 32],
    keys: &[[u8; 32]],
    shares: &[Vec<u64>],
    weight: Option<u64>,
) -> Vec<Scheduled> {
    let com_key = context_key(SHARE_COMMIT_CONTEXT);
    let mut rows = Vec::new();
    for ((index, key), lanes) in (1..=u8::MAX).zip(keys).zip(shares) {
        let warden = Some(index);
        let mut mask_msg = Zeroizing::new(Vec::with_capacity(MASK_MSG_LEN));
        mask_msg.extend_from_slice(MASK_LABEL);
        mask_msg.extend_from_slice(eid);
        mask_msg.extend_from_slice(vid);
        mask_msg.extend_from_slice(nonce);
        mask_msg.push(index);
        let mut mask = one_chunk(le_words(key), &mask_msg, KEYED_HASH).into_iter();
        if let Some(c) = mask.next() {
            rows.push(Scheduled {
                warden,
                kind: HashKind::MaskB0,
                c,
            });
        }
        // XOF output block t reruns the root compression with counter t.
        if let Some(last) = mask.next() {
            for t in (0..=u8::MAX).take(lanes.len().div_ceil(4)) {
                let mut c = last.clone();
                c.counter = u64::from(t);
                rows.push(Scheduled {
                    warden,
                    kind: HashKind::MaskOut(t),
                    c,
                });
            }
        }

        let mut com_msg = Zeroizing::new(Vec::with_capacity(com_msg_len(lanes.len())));
        com_msg.extend_from_slice(eid);
        com_msg.extend_from_slice(vid);
        com_msg.extend_from_slice(nonce);
        com_msg.push(index);
        for s in lanes {
            com_msg.extend_from_slice(&s.to_le_bytes());
        }
        com_msg.extend_from_slice(key);
        for (b, c) in (0..=u8::MAX).zip(one_chunk(com_key, &com_msg, DERIVE_KEY_MATERIAL)) {
            rows.push(Scheduled {
                warden,
                kind: HashKind::Com(b),
                c,
            });
        }
    }
    if let Some(w) = weight {
        let mut msg = Vec::with_capacity(DIGEST_MSG_LEN);
        msg.extend_from_slice(eid);
        msg.extend_from_slice(vid);
        msg.extend_from_slice(&w.to_le_bytes());
        let key = context_key(CREDENTIAL_CONTEXT);
        for (b, c) in (0..=u8::MAX).zip(one_chunk(key, &msg, DERIVE_KEY_MATERIAL)) {
            rows.push(Scheduled {
                warden: None,
                kind: HashKind::Dig(b),
                c,
            });
        }
    }
    rows
}

/// Compressions of a single-chunk hash of `msg` from key words `cv`: `mode` on every block,
/// CHUNK_START on the first, CHUNK_END | ROOT on the last, counter 0, `cv_next = out[0..8]`.
/// Wrong (not a panic) for messages over one chunk (1024 bytes).
fn one_chunk(cv: [u32; 8], msg: &[u8], mode: u32) -> Vec<Compression> {
    let n = msg.len().div_ceil(BLOCK_LEN).max(1);
    let mut out = Vec::with_capacity(n);
    let mut cv = cv;
    let mut blocks = msg.chunks(BLOCK_LEN);
    for b in 0..n {
        let bytes = blocks.next().unwrap_or_default();
        let mut flags = mode;
        if b == 0 {
            flags |= CHUNK_START;
        }
        if b + 1 == n {
            flags |= CHUNK_END | ROOT;
        }
        let c = Compression {
            cv,
            block: le_words(bytes),
            counter: 0,
            block_len: bytes.len() as u32,
            flags,
        };
        cv = first_half(&c.compress());
        out.push(c);
    }
    cv.zeroize();
    out
}

/// Little-endian words of `bytes`, zero-padded (or truncated) to `N` words.
fn le_words<const N: usize>(bytes: &[u8]) -> [u32; N] {
    let mut w = [0u32; N];
    for (dst, src) in w.iter_mut().zip(bytes.chunks(4)) {
        let mut b = [0u8; 4];
        for (d, s) in b.iter_mut().zip(src) {
            *d = *s;
        }
        *dst = u32::from_le_bytes(b);
    }
    w
}

fn first_half(out: &[u32; 16]) -> [u32; 8] {
    array::from_fn(|i| out[i])
}

#[cfg(test)]
mod tests {
    use rand::rngs::StdRng;
    use rand::{Rng, RngExt, SeedableRng};
    use wardens_crypto::{
        DOMAIN_PREFIX, EncapsKey, Fp, KemDecapsKey, KemSeed, P, SEED_LEN, SharedKey, eval_poly,
        mask_stream,
    };
    use wardens_protocol::ceremony::VerifiedKeySet;
    use wardens_protocol::package::{
        build_package_with_witness, open_share, parse_package, share_commit,
    };
    use wardens_protocol::params::ElectionParams;
    use wardens_protocol::tags::hash::SHARE_COMMIT;

    use super::*;

    fn bytes_of(words: &[u32]) -> Vec<u8> {
        words.iter().flat_map(|w| w.to_le_bytes()).collect()
    }

    fn digest_of(c: &Compression) -> Vec<u8> {
        bytes_of(&c.compress()[..8])
    }

    fn random32(rng: &mut StdRng) -> [u8; 32] {
        let mut b = [0u8; 32];
        rng.fill_bytes(&mut b);
        b
    }

    #[test]
    fn contexts_are_the_wardens_tags() {
        assert_eq!(
            SHARE_COMMIT_CONTEXT,
            format!("{DOMAIN_PREFIX}{SHARE_COMMIT}")
        );
        assert_eq!(
            CREDENTIAL_CONTEXT,
            format!("{DOMAIN_PREFIX}{}", csp::credential::CREDENTIAL_TAG)
        );
    }

    #[test]
    fn context_keys_equal_blake3_derive_key() {
        for ctx in [SHARE_COMMIT_CONTEXT, CREDENTIAL_CONTEXT, "", "x"] {
            let key = context_key(ctx);
            assert_eq!(
                bytes_of(&key),
                blake3::hazmat::hash_derive_key_context(ctx).to_vec()
            );
            let ctx_blocks = one_chunk(IV, ctx.as_bytes(), DERIVE_KEY_CONTEXT);
            assert_eq!(ctx_blocks.len(), 1);
            assert_eq!(ctx_blocks[0].flags, 43);
            assert_eq!(ctx_blocks[0].block_len as usize, ctx.len());
            // A single-block derive-key message is one compression keyed by the context key.
            let msg: Vec<u8> = (0..41u8).collect();
            let c = Compression {
                cv: key,
                block: le_words(&msg),
                counter: 0,
                block_len: 41,
                flags: DERIVE_KEY_MATERIAL | CHUNK_START | CHUNK_END | ROOT,
            };
            let want = blake3::Hasher::new_derive_key(ctx).update(&msg).finalize();
            assert_eq!(digest_of(&c), want.as_bytes().to_vec());
        }
    }

    #[test]
    fn ncom_blocks_matches_message_length() {
        for l in 1..=7 {
            assert_eq!(ncom_blocks(l), 3);
        }
        assert_eq!(ncom_blocks(8), 4);
        assert_eq!(com_msg_len(8), 193);
    }

    /// Checks one schedule against the wardens hashes and the F11 shape; returns the mask lanes
    /// `[i][l]` as field elements.
    fn check_schedule(
        eid: &[u8; 32],
        vid: &[u8; 32],
        nonce: &[u8; 32],
        keys: &[[u8; 32]],
        shares: &[Vec<u64>],
        weight: Option<u64>,
    ) -> Vec<Vec<Fp>> {
        let nu = keys.len();
        let l = shares[0].len();
        let nmask = l.div_ceil(4);
        let ncb = ncom_blocks(l);
        let rows = schedule(eid, vid, nonce, keys, shares, weight);
        let per = 1 + nmask + ncb;
        assert_eq!(rows.len(), nu * per + if weight.is_some() { 2 } else { 0 });
        let mut lanes_out = Vec::new();
        for (i, key) in keys.iter().enumerate() {
            let index = (i + 1) as u8;
            let w = &rows[i * per..(i + 1) * per];
            assert!(w.iter().all(|r| r.warden == Some(index)));

            // Mask: MaskB0 then MaskOut(t), equal to the keyed XOF block by block.
            let b0 = &w[0];
            assert_eq!(b0.kind, HashKind::MaskB0);
            assert_eq!(b0.c.cv, le_words::<8>(key));
            assert_eq!((b0.c.counter, b0.c.block_len, b0.c.flags), (0, 64, 17));
            let mut hasher = blake3::Hasher::new_keyed(key);
            hasher
                .update(MASK_LABEL)
                .update(eid)
                .update(vid)
                .update(nonce);
            hasher.update(&[index]);
            let mut xof = vec![0u8; 64 * nmask];
            hasher.finalize_xof().fill(&mut xof);
            let mut mask_msg = MASK_LABEL.to_vec();
            mask_msg.extend_from_slice(eid);
            mask_msg.extend_from_slice(vid);
            mask_msg.extend_from_slice(nonce);
            mask_msg.push(index);
            assert_eq!(mask_msg.len(), MASK_MSG_LEN);
            assert_eq!(bytes_of(&b0.c.block), mask_msg[..64]);
            let mut tail = mask_msg[64..].to_vec();
            tail.resize(64, 0);
            for t in 0..nmask {
                let r = &w[1 + t];
                assert_eq!(r.kind, HashKind::MaskOut(t as u8));
                assert_eq!(r.c.cv, first_half(&b0.c.compress()));
                assert_eq!(bytes_of(&r.c.block), tail);
                assert_eq!((r.c.counter, r.c.block_len, r.c.flags), (t as u64, 56, 26));
                assert_eq!(bytes_of(&r.c.compress()), xof[64 * t..64 * (t + 1)]);
            }
            let want = mask_stream(&SharedKey::from_bytes(*key), eid, vid, nonce, index, l);
            let got: Vec<Fp> = (0..l)
                .map(|j| Fp::from_u128_reduced(mask_lane(&w[1 + j / 4].c.compress(), j)))
                .collect();
            assert_eq!(got, *want);
            lanes_out.push(got);

            // Commitment: derive-key chain, digest = last block's out[0..8].
            let com = &w[1 + nmask..];
            let total = com_msg_len(l);
            for (b, r) in com.iter().enumerate() {
                assert_eq!(r.kind, HashKind::Com(b as u8));
                let cv = if b == 0 {
                    context_key(SHARE_COMMIT_CONTEXT)
                } else {
                    first_half(&com[b - 1].c.compress())
                };
                assert_eq!(r.c.cv, cv);
                let last = b + 1 == ncb;
                let flags = 64 | if b == 0 { 1 } else { 0 } | if last { 10 } else { 0 };
                let len = if last { total - 64 * (ncb - 1) } else { 64 };
                assert_eq!(
                    (r.c.counter, r.c.block_len, r.c.flags),
                    (0, len as u32, flags)
                );
            }
            let fp_shares: Vec<Fp> = shares[i]
                .iter()
                .map(|&s| Fp::from_canonical(s).unwrap())
                .collect();
            let h = share_commit(
                eid,
                vid,
                nonce,
                index,
                &fp_shares,
                &SharedKey::from_bytes(*key),
            );
            assert_eq!(digest_of(&com[ncb - 1].c), h.to_vec());
        }
        if let Some(wt) = weight {
            let d = &rows[nu * per..];
            assert_eq!(d[0].kind, HashKind::Dig(0));
            assert_eq!(d[1].kind, HashKind::Dig(1));
            assert!(d.iter().all(|r| r.warden.is_none()));
            assert_eq!(d[0].c.cv, context_key(CREDENTIAL_CONTEXT));
            assert_eq!(
                (d[0].c.counter, d[0].c.block_len, d[0].c.flags),
                (0, 64, 65)
            );
            assert_eq!(d[1].c.cv, first_half(&d[0].c.compress()));
            assert_eq!((d[1].c.counter, d[1].c.block_len, d[1].c.flags), (0, 8, 74));
            let want = csp::credential::credential_digest(eid, vid, wt);
            assert_eq!(digest_of(&d[1].c), want.to_vec());
        }
        lanes_out
    }

    #[test]
    fn schedule_matches_wardens_hashes_on_random_witnesses() {
        let mut rng = StdRng::seed_from_u64(0x5eed_b1a3);
        for l in [1usize, 4, 5, 8] {
            for nu in [1usize, 3, 5] {
                let (eid, vid, nonce) =
                    (random32(&mut rng), random32(&mut rng), random32(&mut rng));
                let keys: Vec<[u8; 32]> = (0..nu).map(|_| random32(&mut rng)).collect();
                let shares: Vec<Vec<u64>> = (0..nu)
                    .map(|_| (0..l).map(|_| rng.random_range(0..P)).collect())
                    .collect();
                let weight = rng.random_range(0..=u64::from(u32::MAX));
                check_schedule(&eid, &vid, &nonce, &keys, &shares, Some(weight));
                check_schedule(&eid, &vid, &nonce, &keys, &shares, None);
            }
        }
    }

    #[test]
    fn schedule_reproduces_a_built_package() {
        let mut rng = StdRng::seed_from_u64(0xb0b);
        for (nu, theta, nf) in [(1u8, 1u8, 1u8), (3, 2, 4), (5, 3, 5), (3, 3, 8)] {
            let dks: Vec<KemDecapsKey> = (0..nu)
                .map(|_| {
                    let mut seed = [0u8; SEED_LEN];
                    rng.fill_bytes(&mut seed);
                    KemDecapsKey::from_seed(&KemSeed::from_bytes(&seed))
                })
                .collect();
            let eks: Vec<EncapsKey> = dks.iter().map(KemDecapsKey::encaps_key).collect();
            let params = ElectionParams {
                version: 1,
                election_id: random32(&mut rng),
                organizer_nonce: [0; 32],
                nu,
                theta,
                quorum_q: theta,
                num_fields: nf,
                max_value: 1000,
                start: 0,
                end: 1,
                flags: 0,
                organizer_pk: vec![],
                census_root: [0; 32],
                census_size: 1,
                committee: vec![],
            };
            let keyset = VerifiedKeySet {
                params: params.clone(),
                params_digest: [0; 32],
                key_set_digest: [0; 32],
                genesis: [0; 32],
                eks,
            };
            let vid = random32(&mut rng);
            let votes: Vec<u64> = (0..nf).map(|_| rng.random_range(0..=1000)).collect();
            let (bytes, wit) = build_package_with_witness(&keyset, &vid, &votes, &mut rng).unwrap();
            let pkg = parse_package(&params, &bytes).unwrap();

            let keys: Vec<[u8; 32]> = wit.keys.iter().map(|k| *k.as_bytes()).collect();
            let shares: Vec<Vec<u64>> = (1..=nu)
                .map(|i| {
                    wit.coeffs
                        .iter()
                        .map(|c| eval_poly(c, Fp::from(i)).value())
                        .collect()
                })
                .collect();
            let rows = schedule(&pkg.election_id, &vid, &wit.nonce, &keys, &shares, None);
            let lanes = check_schedule(&pkg.election_id, &vid, &wit.nonce, &keys, &shares, None);
            let coms: Vec<&Scheduled> = rows
                .iter()
                .filter(|r| r.kind == HashKind::Com(ncom_blocks(nf.into()) as u8 - 1))
                .collect();
            for i in 0..usize::from(nu) {
                assert_eq!(digest_of(&coms[i].c), pkg.h[i].to_vec());
                for f in 0..usize::from(nf) {
                    let s = Fp::from_canonical(shares[i][f]).unwrap();
                    assert_eq!(pkg.e[i * usize::from(nf) + f], s + lanes[i][f]);
                }
                let opened = open_share(&params, (i + 1) as u8, &dks[i], &pkg).unwrap();
                assert_eq!(
                    opened.iter().map(|s| s.value()).collect::<Vec<_>>(),
                    shares[i]
                );
            }
        }
    }
}
