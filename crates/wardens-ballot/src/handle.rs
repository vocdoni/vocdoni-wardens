//! Voter identity of ballot proof v4 (hidden revotes): `voter_id` from the voter's enrolment
//! secret `sk_v`, and the handle `t` the package carries in its identity field. Each is one
//! Keccak-f permutation of one padded SHAKE256 rate block, proved in T_tmss (§R-HANDLE).
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::keccak_ref::RATE_SHAKE256;
use crate::shake_ref::{ShakePerm, commitment};

/// SHAKE header kind of the handle `t`.
pub const SHAKE_KIND_HANDLE: u8 = 0x07;
/// SHAKE header kind of `voter_id = SHAKE256(76 02 08 00 || sk_v)`.
pub const SHAKE_KIND_VOTER_ID: u8 = 0x08;
/// `76 02 08 00 || sk_v`.
pub const VOTER_ID_INPUT_LEN: usize = 36;
/// `76 02 07 00 || eid || voter_id || rho`.
pub const HANDLE_INPUT_LEN: usize = 100;

const _: () = assert!(HANDLE_INPUT_LEN < RATE_SHAKE256 && VOTER_ID_INPUT_LEN < RATE_SHAKE256);

/// `76 02 kind 00`: "v", format 2, `kind`, a zero byte.
pub const fn header(kind: u8) -> [u8; 4] {
    [0x76, 0x02, kind, 0x00]
}

/// The voter's private inputs of the handle: the enrolment secret, kept by the voter, and this
/// submission's `rho`, drawn fresh for every package.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct HandleSecret {
    pub sk_v: [u8; 32],
    pub rho: [u8; 32],
}

impl core::fmt::Debug for HandleSecret {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("HandleSecret(<redacted>)")
    }
}

impl HandleSecret {
    pub fn voter_id(&self) -> [u8; 32] {
        voter_id_from_secret(&self.sk_v)
    }

    /// The handle of this voter and `rho` in election `eid`.
    pub fn handle(&self, eid: &[u8; 32]) -> [u8; 32] {
        handle(eid, &self.voter_id(), &self.rho)
    }
}

/// `msg` with SHAKE256 padding: `0x1F` after it, `0x80` in the last byte.
fn padded<const N: usize>(msg: &[u8; N]) -> Zeroizing<[u8; RATE_SHAKE256]> {
    const { assert!(N < RATE_SHAKE256) };
    let mut block = Zeroizing::new([0u8; RATE_SHAKE256]);
    block[..N].copy_from_slice(msg);
    block[N] ^= 0x1F;
    block[RATE_SHAKE256 - 1] ^= 0x80;
    block
}

/// The permutation of `76 02 08 00 || sk_v`; output lanes 0..3 are `voter_id`.
pub fn voter_id_perm(sk_v: &[u8; 32]) -> ShakePerm {
    let mut msg = Zeroizing::new([0u8; VOTER_ID_INPUT_LEN]);
    msg[..4].copy_from_slice(&header(SHAKE_KIND_VOTER_ID));
    msg[4..].copy_from_slice(sk_v);
    ShakePerm::of_block(0, &padded(&msg))
}

/// The permutation of `76 02 07 00 || eid || voter_id || rho`; output lanes 0..3 are `t`.
pub fn handle_perm(eid: &[u8; 32], voter_id: &[u8; 32], rho: &[u8; 32]) -> ShakePerm {
    let mut msg = Zeroizing::new([0u8; HANDLE_INPUT_LEN]);
    msg[..4].copy_from_slice(&header(SHAKE_KIND_HANDLE));
    msg[4..36].copy_from_slice(eid);
    msg[36..68].copy_from_slice(voter_id);
    msg[68..].copy_from_slice(rho);
    ShakePerm::of_block(0, &padded(&msg))
}

/// `SHAKE256(76 02 08 00 || sk_v)[0..32]`.
pub fn voter_id_from_secret(sk_v: &[u8; 32]) -> [u8; 32] {
    commitment(&voter_id_perm(sk_v).output)
}

/// `t = SHAKE256(76 02 07 00 || eid || voter_id || rho)[0..32]`.
pub fn handle(eid: &[u8; 32], voter_id: &[u8; 32], rho: &[u8; 32]) -> [u8; 32] {
    commitment(&handle_perm(eid, voter_id, rho).output)
}

#[cfg(test)]
mod tests {
    use rand::rngs::StdRng;
    use rand::{Rng, SeedableRng};
    use shake::{ExtendableOutput, Shake256, Update, XofReader};

    use super::*;
    use crate::shake_ref::RATE_LANES;

    fn shake32(parts: &[&[u8]]) -> [u8; 32] {
        let mut x = Shake256::default();
        for p in parts {
            x.update(p);
        }
        let mut out = [0u8; 32];
        x.finalize_xof().read(&mut out);
        out
    }

    /// Values from Python `hashlib.shake_256`, not from this code.
    #[test]
    fn known_answer_vectors() {
        let sk: [u8; 32] = core::array::from_fn(|i| i as u8);
        let (eid, rho) = ([0x11; 32], [0x66; 32]);
        let vid = voter_id_from_secret(&sk);
        assert_eq!(
            hex::encode(vid),
            "76c7b3eea327998c1744dd7aa2a46925a872d4e211e9712c197c0a4bc254b4e9"
        );
        assert_eq!(
            hex::encode(handle(&eid, &vid, &rho)),
            "565ee17e6fc9fa17c9a3b01e6e65db2df91c973832a8219657966e2951f0b873"
        );
        let s = HandleSecret {
            sk_v: [0xff; 32],
            rho: [0; 32],
        };
        assert_eq!(
            hex::encode(s.voter_id()),
            "59df123a46fac30e5fb1a0bd147a5aa3d30e2cd50b867c5980eb67223dcd357c"
        );
        assert_eq!(
            hex::encode(s.handle(&eid)),
            "931ce6daa217e701bc7215ab652062197ef2fbee91fb1a53ca7e6ac48debddb4"
        );
    }

    /// Both permutations against an independent SHAKE256, with the block spelled out.
    #[test]
    fn permutations_match_shake256() {
        let mut rng = StdRng::seed_from_u64(0x7a7);
        for _ in 0..8 {
            let mut b = [[0u8; 32]; 3];
            b.iter_mut().for_each(|x| rng.fill_bytes(x));
            let [sk, eid, rho] = b;
            let vid = voter_id_from_secret(&sk);
            assert_eq!(vid, shake32(&[&[0x76, 0x02, 0x08, 0x00], &sk]));
            let t = handle(&eid, &vid, &rho);
            assert_eq!(t, shake32(&[&[0x76, 0x02, 0x07, 0x00], &eid, &vid, &rho]));
            for (perm, len) in [
                (voter_id_perm(&sk), 36),
                (handle_perm(&eid, &vid, &rho), 100),
            ] {
                let input: Vec<u8> = perm.input.iter().flat_map(|l| l.to_le_bytes()).collect();
                assert_eq!(input[len], 0x1F);
                assert_eq!(input[RATE_SHAKE256 - 1], 0x80);
                assert!(input[len + 1..RATE_SHAKE256 - 1].iter().all(|&x| x == 0));
                assert!(perm.input[RATE_LANES..].iter().all(|&l| l == 0));
                assert_eq!(perm.warden, 0);
            }
        }
    }
}
