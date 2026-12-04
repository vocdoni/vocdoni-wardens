//! Trace rows for the upstream `Blake3Air` with caller-chosen chaining value, counter, block
//! length and flags. The upstream generator is bench-only: it fixes `flags = 0`,
//! `counter = row index` and `block_len = number of rows`.

use core::array;
use core::borrow::BorrowMut;

use p3_air::utils::u32_to_bits_le;
use p3_blake3_air::{Blake3Cols, Blake3State, FullRound, NUM_BLAKE3_COLS};
use p3_field::PrimeField64;

pub const IV: [u32; 8] = [
    0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A, 0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
];
const MSG_PERMUTATION: [usize; 16] = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8];

pub const CHUNK_START: u32 = 1 << 0;
pub const CHUNK_END: u32 = 1 << 1;
pub const ROOT: u32 = 1 << 3;
pub const KEYED_HASH: u32 = 1 << 4;
pub const DERIVE_KEY_CONTEXT: u32 = 1 << 5;
pub const DERIVE_KEY_MATERIAL: u32 = 1 << 6;

/// Words on the `blake3` bus: cv 8, block 16, counter lo/hi, block_len, flags, output 16.
pub const BUS_WORDS: usize = 8 + 16 + 4 + 16;

/// One BLAKE3 compression: the inputs of a `Blake3Air` row.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Compression {
    pub cv: [u32; 8],
    pub block: [u32; 16],
    pub counter: u64,
    pub block_len: u32,
    pub flags: u32,
}

impl Compression {
    fn initial_state(&self) -> [u32; 16] {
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
        array::from_fn(|i| {
            if i < 8 {
                s[i] ^ s[i + 8]
            } else {
                s[i] ^ self.cv[i - 8]
            }
        })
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

/// Fills `row` (exactly `NUM_BLAKE3_COLS` cells) with the `Blake3Air` witness of `c`.
pub fn fill_row<F: PrimeField64>(row: &mut [F], c: &Compression) {
    let row: &mut Blake3Cols<F> = row[..NUM_BLAKE3_COLS].borrow_mut();
    row.inputs = c.block.map(u32_to_bits_le);
    row.chaining_values = array::from_fn(|i| array::from_fn(|j| u32_to_bits_le(c.cv[4 * i + j])));
    row.counter_low = u32_to_bits_le(c.counter as u32);
    row.counter_hi = u32_to_bits_le((c.counter >> 32) as u32);
    row.block_len = u32_to_bits_le(c.block_len);
    row.flags = u32_to_bits_le(c.flags);
    row.initial_row0 = array::from_fn(|i| limbs(c.cv[i]));
    row.initial_row2 = array::from_fn(|i| limbs(IV[i]));

    let s = c.initial_state();
    let mut state: [[u32; 4]; 4] = array::from_fn(|r| array::from_fn(|i| s[4 * r + i]));
    let mut m = c.block;
    for round in 0..7 {
        fill_round(&mut row.full_rounds[round], &mut state, &m);
        if round < 6 {
            m = array::from_fn(|i| m[MSG_PERMUTATION[i]]);
        }
    }
    row.final_round_helpers = state[2].map(u32_to_bits_le);
    row.outputs[0] = array::from_fn(|i| u32_to_bits_le(state[0][i] ^ state[2][i]));
    row.outputs[1] = array::from_fn(|i| u32_to_bits_le(state[1][i] ^ state[3][i]));
    row.outputs[2] = array::from_fn(|i| u32_to_bits_le(state[2][i] ^ c.cv[i]));
    row.outputs[3] = array::from_fn(|i| u32_to_bits_le(state[3][i] ^ c.cv[4 + i]));
}

fn limbs<F: PrimeField64>(x: u32) -> [F; 2] {
    [F::from_u16(x as u16), F::from_u16((x >> 16) as u16)]
}

/// Half of a quarter round; `second` selects the 8/7 rotations.
const fn half_g(a: u32, b: u32, c: u32, d: u32, m: u32, second: bool) -> [u32; 4] {
    let (r1, r2) = if second { (8, 7) } else { (16, 12) };
    let a = a.wrapping_add(b).wrapping_add(m);
    let d = (d ^ a).rotate_right(r1);
    let c = c.wrapping_add(d);
    let b = (b ^ c).rotate_right(r2);
    [a, b, c, d]
}

fn fill_round<F: PrimeField64>(out: &mut FullRound<F>, st: &mut [[u32; 4]; 4], m: &[u32; 16]) {
    // Columns use the same index in every row; diagonals shift row r by r.
    let step = |st: &mut [[u32; 4]; 4], diagonal: bool, second: bool| {
        for i in 0..4 {
            let col = |r: usize| if diagonal { (i + r) % 4 } else { i };
            let base = if diagonal { 8 } else { 0 };
            let msg = m[base + 2 * i + second as usize];
            let [a, b, c, d] = half_g(
                st[0][col(0)],
                st[1][col(1)],
                st[2][col(2)],
                st[3][col(3)],
                msg,
                second,
            );
            st[0][col(0)] = a;
            st[1][col(1)] = b;
            st[2][col(2)] = c;
            st[3][col(3)] = d;
        }
    };
    step(st, false, false);
    save(&mut out.state_prime, st);
    step(st, false, true);
    save(&mut out.state_middle, st);
    step(st, true, false);
    save(&mut out.state_middle_prime, st);
    step(st, true, true);
    save(&mut out.state_output, st);
}

fn save<F: PrimeField64>(t: &mut Blake3State<F>, st: &[[u32; 4]; 4]) {
    t.row0 = st[0].map(limbs);
    t.row1 = st[1].map(u32_to_bits_le);
    t.row2 = st[2].map(limbs);
    t.row3 = st[3].map(u32_to_bits_le);
}

#[cfg(test)]
mod tests {
    use core::borrow::Borrow;

    use p3_blake3_air::Blake3Cols;
    use p3_field::PrimeCharacteristicRing;

    use super::*;
    use crate::config::Val;

    fn words(bytes: &[u8]) -> Vec<u32> {
        bytes
            .chunks(4)
            .map(|c| u32::from_le_bytes(c.try_into().unwrap()))
            .collect()
    }

    fn bits_to_u32(bits: &[Val; 32]) -> u32 {
        bits.iter()
            .enumerate()
            .map(|(i, b)| (b.as_canonical_u64() as u32) << i)
            .sum()
    }

    /// Keyed hash of a 64-byte message: one compression with key as cv and chunk/root flags.
    fn keyed_single_block() -> (Compression, [u8; 32], [u8; 64]) {
        let key: [u8; 32] = array::from_fn(|i| i as u8 ^ 0x5a);
        let msg: [u8; 64] = array::from_fn(|i| (3 * i + 1) as u8);
        let c = Compression {
            cv: words(&key).try_into().unwrap(),
            block: words(&msg).try_into().unwrap(),
            counter: 0,
            block_len: 64,
            flags: CHUNK_START | CHUNK_END | ROOT | KEYED_HASH,
        };
        (c, key, msg)
    }

    #[test]
    fn native_compression_matches_blake3_keyed_xof() {
        let (c, key, msg) = keyed_single_block();
        let mut xof = [0u8; 64];
        blake3::Hasher::new_keyed(&key)
            .update(&msg)
            .finalize_xof()
            .fill(&mut xof);
        assert_eq!(c.compress().to_vec(), words(&xof));
    }

    #[test]
    fn native_compression_matches_blake3_second_output_block() {
        // XOF block 1 is the root compression rerun with counter = 1.
        let (mut c, key, msg) = keyed_single_block();
        c.counter = 1;
        let mut xof = [0u8; 128];
        blake3::Hasher::new_keyed(&key)
            .update(&msg)
            .finalize_xof()
            .fill(&mut xof);
        assert_eq!(c.compress().to_vec(), words(&xof[64..]));
    }

    #[test]
    fn air_row_outputs_equal_native_compression() {
        let (mut c, _, _) = keyed_single_block();
        c.counter = 0x1_0000_0007;
        c.block_len = 37;
        let mut row = Val::zero_vec(NUM_BLAKE3_COLS);
        fill_row(&mut row, &c);
        let cols: &Blake3Cols<Val> = row.as_slice().borrow();
        let out: Vec<u32> = cols
            .outputs
            .iter()
            .flat_map(|r| r.iter().map(bits_to_u32))
            .collect();
        assert_eq!(out, c.compress().to_vec());
        assert_eq!(bits_to_u32(&cols.flags), c.flags);
        assert_eq!(bits_to_u32(&cols.counter_hi), 1);
    }
}
