//! The target-shaped toy batch of config.rs's security test, until T12 bases that test on the
//! real L0 statement and deletes this module.

use p3_matrix::dense::RowMajorMatrix;

use crate::blake3_trace::{Compression, IV};
use crate::config::Val;
use crate::toy::{Batch, Table, WideAir, push_blake3, push_cube_pair, push_keccak};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BenchShape {
    pub keccak_perms: usize,
    pub blake3_rows: usize,
    pub blake3_used: usize,
    /// 0 drops the wide table.
    pub wide_cols: usize,
    pub wide_rows: usize,
    pub small_rows: usize,
}

impl BenchShape {
    /// Keccak 256 rows, Blake3 128 rows (42 compressions used), a 2048 x 256 table standing in
    /// for the ML-DSA polynomial table, and 128-row glue tables.
    pub const fn target() -> Self {
        Self {
            keccak_perms: 10,
            blake3_rows: 128,
            blake3_used: 42,
            wide_cols: 2048,
            wide_rows: 256,
            small_rows: 128,
        }
    }

    pub fn build(&self) -> Batch {
        let mut batch = Batch {
            airs: vec![],
            traces: vec![],
        };
        push_cube_pair(&mut batch, self.small_rows);
        let mut x = 0x0123_4567_89ab_cdefu64;
        let compressions: Vec<Compression> = (0..self.blake3_used)
            .map(|i| Compression {
                cv: IV,
                block: core::array::from_fn(|_| splitmix(&mut x) as u32),
                counter: i as u64,
                block_len: 64,
                flags: 0,
            })
            .collect();
        push_blake3(&mut batch, &compressions, self.blake3_rows);
        let perms: Vec<[u64; 25]> = (0..self.keccak_perms)
            .map(|_| core::array::from_fn(|_| splitmix(&mut x)))
            .collect();
        push_keccak(&mut batch, &perms);
        if self.wide_cols > 0 {
            batch.push(
                Table::Wide(WideAir {
                    width: self.wide_cols,
                    height: self.wide_rows,
                }),
                wide_trace(self.wide_cols, self.wide_rows, &mut x),
            );
        }
        batch
    }
}

fn splitmix(x: &mut u64) -> u64 {
    *x = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
    let mut z = *x;
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

fn wide_trace(width: usize, rows: usize, x: &mut u64) -> RowMajorMatrix<Val> {
    use p3_field::{PrimeCharacteristicRing, PrimeField64};
    let h = width / 2;
    let mut v = Val::zero_vec(width * rows);
    for row in v.chunks_exact_mut(width) {
        for cell in &mut row[..h] {
            *cell = Val::from_u64(splitmix(x) % Val::ORDER_U64);
        }
        for i in 0..h {
            row[h + i] = row[i].square() * row[(i + 1) % h];
        }
    }
    RowMajorMatrix::new(v, width)
}
