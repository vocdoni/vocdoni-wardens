//! Native SHAKE256 schedule of the per-warden streams (package v3, spec §Byte formats): one
//! Keccak-f permutation per warden, in T_tmss row order. Each input is a fresh state holding one
//! padded rate block; lanes 17..24 (the capacity) are zero.
use wardens_crypto::{Fp, ballot_ctx, shake_header};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::keccak_ref::{RATE_SHAKE256, keccak_f1600};

/// Mask fields in the first squeeze block after `h_i` (bytes `[32 + 16f, 48 + 16f)`); more need
/// a second block, which the STARK does not prove.
pub const MAX_SHAKE_LANES: usize = 6;
/// `H(i) || K_i || ctx`.
pub const SHAKE_PREFIX_LEN: usize = 68;
/// Rate lanes of SHAKE256.
pub const RATE_LANES: usize = RATE_SHAKE256 / 8;
const SHAKE_PAD: u8 = 0x1F;
/// Output lane of mask field 0: lanes 0..3 hold `h_i`.
const MASK_LANE0: usize = 4;

/// The permutation of warden `warden` (1-based index `i`; 0 for the voter_id and handle
/// permutations of `handle`). The states hold secrets, so Debug shows only the index and drop
/// zeroizes.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct ShakePerm {
    #[zeroize(skip)]
    pub warden: u8,
    pub input: [u64; 25],
    pub output: [u64; 25],
}

impl core::fmt::Debug for ShakePerm {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ShakePerm")
            .field("warden", &self.warden)
            .finish_non_exhaustive()
    }
}

impl ShakePerm {
    /// The permutation of `block`, a padded rate block, from the zero state.
    pub fn of_block(warden: u8, block: &[u8; RATE_SHAKE256]) -> ShakePerm {
        let mut input = [0u64; 25];
        for (lane, bytes) in input.iter_mut().zip(block.as_chunks::<8>().0) {
            *lane = u64::from_le_bytes(*bytes);
        }
        let mut output = input;
        keccak_f1600(&mut output);
        ShakePerm {
            warden,
            input,
            output,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ShakeError {
    #[error("more wardens than one-byte indices")]
    Shape,
}

/// Padded rate block (136 B) of warden `index`: `H(index) || key || ctx`, `0x1F` in byte 68,
/// zeros and `0x80` in byte 135.
pub fn rate_block(index: u8, key: &[u8; 32], ctx: &[u8; 32]) -> Zeroizing<[u8; RATE_SHAKE256]> {
    let mut block = Zeroizing::new([0u8; RATE_SHAKE256]);
    let header = shake_header(index);
    let parts = header.iter().chain(key).chain(ctx);
    for (dst, &src) in block.iter_mut().zip(parts) {
        *dst = src;
    }
    if let Some(b) = block.get_mut(SHAKE_PREFIX_LEN) {
        *b ^= SHAKE_PAD;
    }
    if let Some(b) = block.last_mut() {
        *b ^= 0x80;
    }
    block
}

/// The stream permutation of wardens 1..=ν (`keys[i-1]`), in T_tmss row order; ctx is computed
/// here from the package's public fields (F10).
pub fn shake_schedule(
    eid: &[u8; 32],
    voter_id: &[u8; 32],
    nonce: &[u8; 32],
    keys: &[[u8; 32]],
) -> Result<Vec<ShakePerm>, ShakeError> {
    if keys.len() > usize::from(u8::MAX) {
        return Err(ShakeError::Shape);
    }
    let ctx = ballot_ctx(eid, voter_id, nonce);
    Ok((1..=u8::MAX)
        .zip(keys)
        .map(|(index, key)| ShakePerm::of_block(index, &rate_block(index, key, &ctx)))
        .collect())
}

/// Mask field `l`: `from_u128_reduced` of output lanes `4 + 2l` (low) and `5 + 2l`, canonical;
/// `None` for `l >= MAX_SHAKE_LANES`, which lies outside the first squeeze block's fields.
pub fn mask_lane(output: &[u64; 25], l: usize) -> Option<u64> {
    if l >= MAX_SHAKE_LANES {
        return None;
    }
    let lo = u128::from(*output.get(MASK_LANE0 + 2 * l)?);
    let hi = u128::from(*output.get(MASK_LANE0 + 2 * l + 1)?);
    Some(Fp::from_u128_reduced(lo | (hi << 64)).value())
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
        EncapsKey, KemDecapsKey, KemSeed, SEED_LEN, SharedKey, eval_poly, warden_stream,
    };
    use wardens_protocol::ceremony::VerifiedKeySet;
    use wardens_protocol::package::{build_package_with_witness, open_share, parse_package};
    use wardens_protocol::params::ElectionParams;

    use super::*;

    fn random32(rng: &mut StdRng) -> [u8; 32] {
        let mut b = [0u8; 32];
        rng.fill_bytes(&mut b);
        b
    }

    /// The unpadded message of warden `index`, header spelled out (`76 02 04 i`).
    fn message(index: u8, key: &[u8; 32], ctx: &[u8; 32]) -> Vec<u8> {
        let mut m = vec![0x76, 0x02, 0x04, index];
        m.extend_from_slice(key);
        m.extend_from_slice(ctx);
        m
    }

    /// The permutation's block and output against an independent SHAKE256 of its message.
    fn check_perm(perm: &ShakePerm, msg: &[u8]) {
        let block = rate_block(
            perm.warden,
            msg[4..36].try_into().unwrap(),
            msg[36..68].try_into().unwrap(),
        );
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
            revotes: Default::default(),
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

    /// AC3: the schedule reproduces wardens' `warden_stream`, the built package and
    /// `open_share`, byte for byte.
    #[test]
    fn schedule_reproduces_built_packages() {
        let mut rng = StdRng::seed_from_u64(0x5ae);
        for nu in [1u8, 5, 16] {
            for nf in [1u8, 4, 6] {
                let theta = nu.div_ceil(2);
                let (keyset, dks) = keyset(&mut rng, nu, theta, nf);
                let vid = random32(&mut rng);
                let votes: Vec<u64> = (0..nf).map(|_| rng.random_range(0..=1000)).collect();
                let (bytes, wit) =
                    build_package_with_witness(&keyset, &vid, &votes, &mut rng).unwrap();
                let pkg = parse_package(&keyset.params, &bytes).unwrap();
                let ctx = ballot_ctx(&pkg.election_id, &vid, &pkg.nonce);
                let keys: Vec<[u8; 32]> = wit.keys.iter().map(|k| *k.as_bytes()).collect();
                let sched = shake_schedule(&pkg.election_id, &vid, &pkg.nonce, &keys).unwrap();
                assert_eq!(sched.len(), usize::from(nu));
                for (i, perm) in sched.iter().enumerate() {
                    let index = (i + 1) as u8;
                    assert_eq!(perm.warden, index);
                    check_perm(perm, &message(index, &keys[i], &ctx));
                    let key = SharedKey::from_bytes(keys[i]);
                    let (h, mask) = warden_stream(&key, &ctx, index, nf.into());
                    assert_eq!(commitment(&perm.output), h);
                    assert_eq!(h, pkg.h[i]);
                    let shares: Vec<Fp> = (wit.coeffs.iter())
                        .map(|c| eval_poly(c, Fp::from(index)))
                        .collect();
                    for f in 0..usize::from(nf) {
                        let m = mask_lane(&perm.output, f).unwrap();
                        assert_eq!(m, mask[f].value());
                        let e = shares[f] + Fp::from_u64_reduced(m);
                        assert_eq!(pkg.e[i * usize::from(nf) + f], e);
                    }
                    let opened = open_share(&keyset.params, index, &dks[i], &pkg).unwrap();
                    assert_eq!(opened[..], shares[..]);
                }
            }
        }
    }

    /// Values from Python `hashlib.shake_256`, not from this code: wardens 1 and 3 are the audit's
    /// (§4.11) and wardens `tests/shake_kat.rs`'s, warden 16 comes from the same script.
    #[test]
    fn known_answer_vectors() {
        let (eid, vid, nonce, key) = ([0x11; 32], [0x22; 32], [0x33; 32], [0x44u8; 32]);
        let ctx = ballot_ctx(&eid, &vid, &nonce);
        assert_eq!(
            hex::encode(ctx),
            "22570d8aba51b9577bae3e17a409ef441cdcaf9a00062e0a8df68b43e6f453b8"
        );
        let s = shake_schedule(&eid, &vid, &nonce, &[key; 16]).unwrap();
        let h = |w: usize| hex::encode(commitment(&s[w - 1].output));
        let mask = |w: usize, f: usize| mask_lane(&s[w - 1].output, f).unwrap();
        assert_eq!(
            h(1),
            "ffb666da540be97260b8072d0666635c6ef93f4260994242b2d2ea708c9ac6c2"
        );
        assert_eq!(
            (0..6).map(|f| mask(1, f)).collect::<Vec<_>>(),
            [
                0x00d5eaec5163a4b1,
                0x5ef4c7b7dde555c2,
                0xf4045625dd3775c2,
                0x88d7fa0e0a7ebf52,
                0x4722b73f367e669c,
                0x92f940de82e636b5,
            ]
        );
        assert_eq!(
            h(3),
            "d14552f1805bfb791308e24f907e3f93c5b6c8fea31dc3895a25610476f07d53"
        );
        assert_eq!(
            [mask(3, 0), mask(3, 5)],
            [0x393384c94b1f728a, 0xc1d7d25a6ca439c3]
        );
        assert_eq!(
            h(16),
            "f73fc513f12fbe873f09cbd6023bad3138275cd07cd33b42488d0bac1d678522"
        );
        assert_eq!(
            [mask(16, 0), mask(16, 5)],
            [0xd437f5ea28982baa, 0xf14fde40f6690543]
        );
    }

    /// Field 6 is the first field of squeeze block 1, which one permutation does not give.
    #[test]
    fn mask_lane_stops_at_the_first_block() {
        let s = shake_schedule(&[1; 32], &[2; 32], &[3; 32], &[[4; 32]]).unwrap();
        assert!(mask_lane(&s[0].output, MAX_SHAKE_LANES - 1).is_some());
        for l in [MAX_SHAKE_LANES, 7, 8] {
            assert_eq!(mask_lane(&s[0].output, l), None);
        }
    }

    #[test]
    fn schedule_refuses_other_shapes() {
        let n = [0u8; 32];
        assert_eq!(
            shake_schedule(&n, &n, &n, &[[7u8; 32]; 256]).err(),
            Some(ShakeError::Shape)
        );
        assert_eq!(
            shake_schedule(&n, &n, &n, &[[7u8; 32]; 255]).unwrap().len(),
            255
        );
        assert_eq!(shake_schedule(&n, &n, &n, &[]).unwrap().len(), 0);
    }
}
