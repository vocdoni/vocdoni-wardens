//! Native Keccak-f[1600] (lane index `x + 5y`, bytes LE in a lane), the permutation T_keccak
//! proves, and SHAKE256 over it.
use zeroize::{Zeroize, ZeroizeOnDrop};

/// SHAKE256 rate in bytes.
pub const RATE_SHAKE256: usize = 136;
/// SHAKE domain-separation and first padding bit (FIPS 202 `1111` then pad10*1).
const SHAKE_PAD: u8 = 0x1F;

const ROUND_CONSTANTS: [u64; 24] = [
    0x0000_0000_0000_0001,
    0x0000_0000_0000_8082,
    0x8000_0000_0000_808A,
    0x8000_0000_8000_8000,
    0x0000_0000_0000_808B,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8009,
    0x0000_0000_0000_008A,
    0x0000_0000_0000_0088,
    0x0000_0000_8000_8009,
    0x0000_0000_8000_000A,
    0x0000_0000_8000_808B,
    0x8000_0000_0000_008B,
    0x8000_0000_0000_8089,
    0x8000_0000_0000_8003,
    0x8000_0000_0000_8002,
    0x8000_0000_0000_0080,
    0x0000_0000_0000_800A,
    0x8000_0000_8000_000A,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8080,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8008,
];

/// Rotation offsets `r[x + 5y]` of the rho step.
const RHO: [u32; 25] = [
    0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56, 14,
];

/// Keccak-f[1600] on a state indexed `x + 5y` (FIPS 202 Algorithm 7).
pub fn keccak_f1600(s: &mut [u64; 25]) {
    for rc in ROUND_CONSTANTS {
        // theta
        let mut c = [0u64; 5];
        for (x, cx) in c.iter_mut().enumerate() {
            *cx = s[x] ^ s[x + 5] ^ s[x + 10] ^ s[x + 15] ^ s[x + 20];
        }
        for x in 0..5 {
            let d = c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1);
            for y in 0..5 {
                s[x + 5 * y] ^= d;
            }
        }
        // rho and pi: B[y][2x + 3y] = rot(A[x][y], r[x][y])
        let mut b = [0u64; 25];
        for x in 0..5 {
            for y in 0..5 {
                b[y + 5 * ((2 * x + 3 * y) % 5)] = s[x + 5 * y].rotate_left(RHO[x + 5 * y]);
            }
        }
        // chi
        for y in 0..5 {
            for x in 0..5 {
                s[x + 5 * y] = b[x + 5 * y] ^ (!b[(x + 1) % 5 + 5 * y] & b[(x + 2) % 5 + 5 * y]);
            }
        }
        // iota
        s[0] ^= rc;
    }
}

/// A SHAKE256 sponge at the permutation level.
#[derive(Zeroize, ZeroizeOnDrop)]
struct Sponge {
    state: [u64; 25],
    pos: usize,
    squeezing: bool,
}

impl Sponge {
    fn new() -> Sponge {
        Sponge {
            state: [0; 25],
            pos: 0,
            squeezing: false,
        }
    }

    fn xor_byte(&mut self, i: usize, b: u8) {
        if let Some(lane) = self.state.get_mut(i / 8) {
            *lane ^= u64::from(b) << (8 * (i % 8));
        }
    }

    fn byte(&self, i: usize) -> u8 {
        self.state
            .get(i / 8)
            .map_or(0, |lane| (lane >> (8 * (i % 8))) as u8)
    }

    /// Absorbs `data`. Absorbing after the first squeeze is ignored (SHAKE has no duplex mode
    /// here), which callers never do.
    fn absorb(&mut self, data: &[u8]) {
        if self.squeezing {
            return;
        }
        for &b in data {
            self.xor_byte(self.pos, b);
            self.pos += 1;
            if self.pos == RATE_SHAKE256 {
                keccak_f1600(&mut self.state);
                self.pos = 0;
            }
        }
    }

    /// Squeezes `out.len()` bytes; the first call pads and permutes.
    fn squeeze(&mut self, out: &mut [u8]) {
        if !self.squeezing {
            self.xor_byte(self.pos, SHAKE_PAD);
            self.xor_byte(RATE_SHAKE256 - 1, 0x80);
            keccak_f1600(&mut self.state);
            self.pos = 0;
            self.squeezing = true;
        }
        for o in out.iter_mut() {
            if self.pos == RATE_SHAKE256 {
                keccak_f1600(&mut self.state);
                self.pos = 0;
            }
            *o = self.byte(self.pos);
            self.pos += 1;
        }
    }
}

/// SHAKE256 of `data`, filling `out`.
pub fn shake256(data: &[u8], out: &mut [u8]) {
    let mut s = Sponge::new();
    s.absorb(data);
    s.squeeze(out);
}

#[cfg(test)]
mod tests {
    use super::*;
    use shake::{ExtendableOutput, Shake256, Update, XofReader};

    fn data(len: usize) -> Vec<u8> {
        (0..len).map(|i| (i * 31 + 7) as u8).collect()
    }

    #[test]
    fn keccak_f1600_zero_state_known_answer() {
        // First lane of Keccak-f[1600] applied to the zero state (Keccak team test vectors).
        let mut s = [0u64; 25];
        keccak_f1600(&mut s);
        assert_eq!(s[0], 0xF125_8F79_40E1_DDE7);
        assert_eq!(s[1], 0x84D5_CCF9_33C0_478A);
    }

    #[test]
    fn shake256_equals_shake_crate() {
        for len in [0, 1, 47, 48, 132, 135, 136, 137, 271, 272, 832, 1952] {
            for out_len in [0, 1, 48, 64, 136, 137, 300] {
                let msg = data(len);
                let mut want = vec![0u8; out_len];
                let mut h = Shake256::default();
                h.update(&msg);
                h.finalize_xof().read(&mut want);
                let mut got = vec![0u8; out_len];
                shake256(&msg, &mut got);
                assert_eq!(got, want, "len {len} out {out_len}");
            }
        }
    }

    #[test]
    fn split_calls_equal_shake_crate() {
        let msg = data(400);
        let mut want = vec![0u8; 840];
        let mut h = Shake256::default();
        h.update(&msg);
        h.finalize_xof().read(&mut want);
        let mut s = Sponge::new();
        s.absorb(&msg[..33]);
        s.absorb(&msg[33..]);
        let mut got = vec![0u8; 840];
        let (a, b) = got.split_at_mut(3);
        s.squeeze(a);
        s.squeeze(b);
        assert_eq!(got, want);
    }
}
