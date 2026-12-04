//! Native SHAKE256 schedule of the share masks and commitments (spec §Byte formats): one
//! Keccak-f permutation per hash, mask then commitment of each warden, in T_tmss row order. Each
//! input is a fresh state holding one padded rate block; lanes 17..24 (the capacity) are zero.
use wardens_crypto::{Fp, SHAKE_KIND_COMMIT, SHAKE_KIND_MASK, ballot_ctx, shake_header};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::keccak_ref::{RATE_SHAKE256, keccak_f1600};

/// Shares a commitment absorbs in one block: `68 + 8·8 = 132 < 136` bytes.
pub const MAX_SHAKE_LANES: usize = 8;
/// `H(kind, i) || K_i || ctx`.
pub const SHAKE_PREFIX_LEN: usize = 68;
/// Rate lanes of SHAKE256.
pub const RATE_LANES: usize = RATE_SHAKE256 / 8;
const SHAKE_PAD: u8 = 0x1F;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ShakeKind {
    Mask,
    Commit,
}

impl ShakeKind {
    /// The header kind byte (`wardens_crypto::SHAKE_KIND_*`).
    pub const fn byte(self) -> u8 {
        match self {
            ShakeKind::Mask => SHAKE_KIND_MASK,
            ShakeKind::Commit => SHAKE_KIND_COMMIT,
        }
    }
}

/// One permutation of the schedule; `warden` is the 1-based index `i`. The states hold `K_i`
/// and shares, so Debug shows only the public fields and drop zeroizes.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct ShakePerm {
    #[zeroize(skip)]
    pub warden: u8,
    #[zeroize(skip)]
    pub kind: ShakeKind,
    pub input: [u64; 25],
    pub output: [u64; 25],
}

impl core::fmt::Debug for ShakePerm {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ShakePerm")
            .field("warden", &self.warden)
            .field("kind", &self.kind)
            .finish_non_exhaustive()
    }
}

impl ShakePerm {
    /// The permutation of `block`, a padded rate block, from the zero state.
    pub fn of_block(warden: u8, kind: ShakeKind, block: &[u8; RATE_SHAKE256]) -> ShakePerm {
        let mut input = [0u64; 25];
        for (lane, bytes) in input.iter_mut().zip(block.as_chunks::<8>().0) {
            *lane = u64::from_le_bytes(*bytes);
        }
        let mut output = input;
        keccak_f1600(&mut output);
        ShakePerm {
            warden,
            kind,
            input,
            output,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ShakeError {
    #[error("keys and shares do not pair up per warden or lane counts differ")]
    Shape,
    #[error("more lanes than one absorb block holds")]
    Lanes,
}

/// Padded rate block (136 B) of one permutation: `H(kind, index) || key || ctx`, then the
/// shares (u64 LE, hashed as given) for a commitment, `0x1F`, zeros and `0x80` in byte 135. A
/// mask takes no shares.
pub fn rate_block(
    kind: ShakeKind,
    index: u8,
    key: &[u8; 32],
    ctx: &[u8; 32],
    shares: &[u64],
) -> Result<Zeroizing<[u8; RATE_SHAKE256]>, ShakeError> {
    if shares.len() > MAX_SHAKE_LANES {
        return Err(ShakeError::Lanes);
    }
    if kind == ShakeKind::Mask && !shares.is_empty() {
        return Err(ShakeError::Shape);
    }
    let mut block = Zeroizing::new([0u8; RATE_SHAKE256]);
    let header = shake_header(kind.byte(), index);
    let parts = header.iter().chain(key).chain(ctx);
    for (dst, &src) in block.iter_mut().zip(parts) {
        *dst = src;
    }
    let mut at = SHAKE_PREFIX_LEN;
    for s in shares {
        for (dst, src) in block.iter_mut().skip(at).zip(s.to_le_bytes()) {
            *dst = src;
        }
        at += 8;
    }
    // `at <= 132`, so the two padding bytes never meet.
    if let Some(b) = block.get_mut(at) {
        *b ^= SHAKE_PAD;
    }
    if let Some(b) = block.last_mut() {
        *b ^= 0x80;
    }
    Ok(block)
}

/// Mask then commitment of wardens 1..=ν (`keys[i-1]`, `shares[i-1]`), in T_tmss row order; ctx
/// is computed here from the package's public fields (F10).
pub fn shake_schedule(
    eid: &[u8; 32],
    voter_id: &[u8; 32],
    nonce: &[u8; 32],
    keys: &[[u8; 32]],
    shares: &[Vec<u64>],
) -> Result<Vec<ShakePerm>, ShakeError> {
    let lanes = shares.first().map_or(0, Vec::len);
    if keys.len() != shares.len()
        || keys.len() > usize::from(u8::MAX)
        || shares.iter().any(|s| s.len() != lanes)
    {
        return Err(ShakeError::Shape);
    }
    if lanes > MAX_SHAKE_LANES {
        return Err(ShakeError::Lanes);
    }
    let ctx = ballot_ctx(eid, voter_id, nonce);
    let mut out = Vec::with_capacity(2 * keys.len());
    for ((index, key), s) in (1..=u8::MAX).zip(keys).zip(shares) {
        for (kind, tail) in [(ShakeKind::Mask, &[][..]), (ShakeKind::Commit, &s[..])] {
            let block = rate_block(kind, index, key, &ctx, tail)?;
            out.push(ShakePerm::of_block(index, kind, &block));
        }
    }
    Ok(out)
}

/// Mask field `l` (`l < 8`): `from_u128_reduced` of output lanes `2l` (low) and `2l + 1`, canonical.
pub fn mask_lane(output: &[u64; 25], l: usize) -> u64 {
    let lane = |j: usize| u128::from(output.get(j).copied().unwrap_or(0));
    Fp::from_u128_reduced(lane(2 * l) | (lane(2 * l + 1) << 64)).value()
}

/// `h_i`: output lanes 0..3, little-endian.
pub fn commitment(output: &[u64; 25]) -> [u8; 32] {
    let mut h = [0u8; 32];
    for (dst, lane) in h.as_chunks_mut::<8>().0.iter_mut().zip(output) {
        *dst = lane.to_le_bytes();
    }
    h
}

#[cfg(test)]
mod tests {
    use rand::rngs::StdRng;
    use rand::{Rng, RngExt, SeedableRng};
    use shake::{ExtendableOutput, Shake256, Update, XofReader};
    use wardens_crypto::{
        EncapsKey, KemDecapsKey, KemSeed, P, SEED_LEN, SharedKey, eval_poly, mask_stream,
    };
    use wardens_protocol::ceremony::VerifiedKeySet;
    use wardens_protocol::package::{
        build_package_with_witness, open_share, parse_package, share_commit,
    };
    use wardens_protocol::params::ElectionParams;

    use super::*;

    fn random32(rng: &mut StdRng) -> [u8; 32] {
        let mut b = [0u8; 32];
        rng.fill_bytes(&mut b);
        b
    }

    fn unhex<const N: usize>(s: &str) -> [u8; N] {
        hex::decode(s).unwrap().try_into().unwrap()
    }

    /// The unpadded message of a permutation.
    fn message(kind: ShakeKind, index: u8, key: &[u8; 32], ctx: &[u8; 32], s: &[u64]) -> Vec<u8> {
        let mut m = shake_header(kind.byte(), index).to_vec();
        m.extend_from_slice(key);
        m.extend_from_slice(ctx);
        for x in s {
            m.extend_from_slice(&x.to_le_bytes());
        }
        m
    }

    /// The permutation's block and output against an independent SHAKE256 of its message.
    fn check_perm(perm: &ShakePerm, msg: &[u8]) {
        let block = rate_block(
            perm.kind,
            perm.warden,
            msg[4..36].try_into().unwrap(),
            msg[36..68].try_into().unwrap(),
            &msg[68..]
                .as_chunks::<8>()
                .0
                .iter()
                .map(|c| u64::from_le_bytes(*c))
                .collect::<Vec<_>>(),
        )
        .unwrap();
        let mut want = msg.to_vec();
        want.push(0x1F);
        want.resize(RATE_SHAKE256, 0);
        want[RATE_SHAKE256 - 1] |= 0x80;
        assert_eq!(block[..], want[..]);
        let input: Vec<u8> = perm.input.iter().flat_map(|l| l.to_le_bytes()).collect();
        assert_eq!(input[..RATE_SHAKE256], want[..]);
        assert!(perm.input[RATE_LANES..].iter().all(|&l| l == 0));
        let mut squeeze = [0u8; RATE_SHAKE256];
        let mut x = Shake256::default();
        x.update(msg);
        x.finalize_xof().read(&mut squeeze);
        let out: Vec<u8> = perm.output.iter().flat_map(|l| l.to_le_bytes()).collect();
        assert_eq!(out[..RATE_SHAKE256], squeeze[..]);
    }

    fn keyset(rng: &mut StdRng, nu: u8, theta: u8, nf: u8) -> (VerifiedKeySet, Vec<KemDecapsKey>) {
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
            election_id: random32(rng),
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
        let keys = VerifiedKeySet {
            params,
            params_digest: [0; 32],
            key_set_digest: [0; 32],
            genesis: [0; 32],
            eks,
        };
        (keys, dks)
    }

    /// AC3: the schedule reproduces wardens' masks, commitments and the package, byte for byte.
    #[test]
    fn schedule_reproduces_built_packages() {
        let mut rng = StdRng::seed_from_u64(0x5ae);
        for nu in [1u8, 5, 16] {
            for nf in [1u8, 4, 8] {
                let theta = nu.div_ceil(2);
                let (keyset, dks) = keyset(&mut rng, nu, theta, nf);
                let vid = random32(&mut rng);
                let votes: Vec<u64> = (0..nf).map(|_| rng.random_range(0..=1000)).collect();
                let (bytes, wit) =
                    build_package_with_witness(&keyset, &vid, &votes, &mut rng).unwrap();
                let pkg = parse_package(&keyset.params, &bytes).unwrap();
                let eid = pkg.election_id;
                let ctx = ballot_ctx(&eid, &vid, &pkg.nonce);
                let keys: Vec<[u8; 32]> = wit.keys.iter().map(|k| *k.as_bytes()).collect();
                let shares: Vec<Vec<u64>> = (1..=nu)
                    .map(|i| {
                        (wit.coeffs.iter())
                            .map(|c| eval_poly(c, Fp::from(i)).value())
                            .collect()
                    })
                    .collect();
                let sched = shake_schedule(&eid, &vid, &pkg.nonce, &keys, &shares).unwrap();
                assert_eq!(sched.len(), 2 * usize::from(nu));
                for (i, pair) in sched.chunks(2).enumerate() {
                    let index = (i + 1) as u8;
                    let (mask, com) = (&pair[0], &pair[1]);
                    assert_eq!((mask.warden, mask.kind), (index, ShakeKind::Mask));
                    assert_eq!((com.warden, com.kind), (index, ShakeKind::Commit));
                    check_perm(mask, &message(ShakeKind::Mask, index, &keys[i], &ctx, &[]));
                    check_perm(
                        com,
                        &message(ShakeKind::Commit, index, &keys[i], &ctx, &shares[i]),
                    );
                    let want = mask_stream(&SharedKey::from_bytes(keys[i]), &ctx, index, nf.into());
                    let fp: Vec<Fp> = shares[i]
                        .iter()
                        .map(|&s| Fp::from_canonical(s).unwrap())
                        .collect();
                    for f in 0..usize::from(nf) {
                        let m = mask_lane(&mask.output, f);
                        assert_eq!(m, want[f].value());
                        assert_eq!(
                            pkg.e[i * usize::from(nf) + f],
                            fp[f] + Fp::from_u64_reduced(m)
                        );
                    }
                    let h = commitment(&com.output);
                    assert_eq!(h, pkg.h[i]);
                    let key = SharedKey::from_bytes(keys[i]);
                    assert_eq!(h, share_commit(&ctx, index, &fp, &key));
                    let opened = open_share(&keyset.params, index, &dks[i], &pkg).unwrap();
                    assert_eq!(
                        opened.iter().map(|s| s.value()).collect::<Vec<_>>(),
                        shares[i]
                    );
                }
            }
        }
    }

    /// Plan §Shared design known-answer rows with `nf <= 8`.
    #[test]
    fn known_answer_vectors() {
        let (eid, vid, nonce, key) = ([0x11; 32], [0x22; 32], [0x33; 32], [0x44u8; 32]);
        let ctx = ballot_ctx(&eid, &vid, &nonce);
        assert_eq!(
            hex::encode(ctx),
            "22570d8aba51b9577bae3e17a409ef441cdcaf9a00062e0a8df68b43e6f453b8"
        );
        let s = shake_schedule(&eid, &vid, &nonce, &[key], &[vec![1, 2]]).unwrap();
        assert_eq!(
            [mask_lane(&s[0].output, 0), mask_lane(&s[0].output, 1)],
            [0xa240dc8923f08d4f, 0xb36aa1a6badbb5e9]
        );
        assert_eq!(
            commitment(&s[1].output),
            unhex::<32>("2bfddfed31eb94364b41a248f167a6578da0c20aea78382fb9b7ab6bd834089c")
        );
        let s = shake_schedule(&eid, &vid, &nonce, &[key; 16], &vec![vec![P - 1; 8]; 16]).unwrap();
        let (mask, com) = (&s[30], &s[31]);
        assert_eq!((mask.warden, com.warden), (16, 16));
        assert_eq!(mask_lane(&mask.output, 0), 0x865d7d0ec6a06e06);
        assert_eq!(mask_lane(&mask.output, 7), 0xa75aa149ab69d62f);
        assert_eq!(
            commitment(&com.output),
            unhex::<32>("7e95071e12b4fe20e4e4b58a9f3d2070cdfa6739f99a8f91f1f6338d28948324")
        );
    }

    #[test]
    fn schedule_refuses_other_shapes() {
        let (k, n) = ([7u8; 32], [0u8; 32]);
        assert_eq!(
            shake_schedule(&n, &n, &n, &[k], &[vec![1; 9]]).err(),
            Some(ShakeError::Lanes)
        );
        assert_eq!(
            shake_schedule(&n, &n, &n, &[k, k], &[vec![1; 2]]).err(),
            Some(ShakeError::Shape)
        );
        assert_eq!(
            shake_schedule(&n, &n, &n, &[k, k], &[vec![1; 2], vec![1; 3]]).err(),
            Some(ShakeError::Shape)
        );
        assert_eq!(
            rate_block(ShakeKind::Mask, 1, &k, &n, &[1]).err(),
            Some(ShakeError::Shape)
        );
        assert_eq!(
            rate_block(ShakeKind::Commit, 1, &k, &n, &[1; 9]).err(),
            Some(ShakeError::Lanes)
        );
        assert_eq!(shake_schedule(&n, &n, &n, &[], &[]).unwrap().len(), 0);
    }

    /// Shares are hashed as given: `s + p` gives another commitment than `s` (COM-CANON's reason).
    #[test]
    fn non_canonical_share_changes_the_commitment() {
        let (k, n) = ([7u8; 32], [1u8; 32]);
        let a = shake_schedule(&n, &n, &n, &[k], &[vec![5]]).unwrap();
        let b = shake_schedule(&n, &n, &n, &[k], &[vec![5 + P]]).unwrap();
        assert_eq!(a[0].output, b[0].output);
        assert_ne!(commitment(&a[1].output), commitment(&b[1].output));
    }
}
