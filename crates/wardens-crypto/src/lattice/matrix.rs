//! The election's public matrix `A ∈ R^{5×18}` and row `b ∈ R^{1×18}`, in NTT form, expanded from
//! the election id (R7). Public data: expansion and the invertibility check run in variable time.
use core::fmt;
use core::mem;

use shake::XofReader;

use super::{
    D, DST_MATRIX, DST_MATRIX_SEED, LatticeError, PROFILE_ID, Poly, RANK, ROWS, shake_dst,
};
use crate::field::Fp;

/// Side of the normalization block: the rows of `A`, then `b`.
const BLOCK: usize = ROWS + 1;
/// Matrix element kinds of the expansion streams.
const KIND_A: u8 = 0;
const KIND_B: u8 = 1;

/// `SHAKE256([38] ‖ DST_MATRIX_SEED ‖ [PROFILE_ID] ‖ election_id ‖ [counter])[0..32]`.
pub fn matrix_seed(election_id: &[u8; 32], counter: u8) -> [u8; 32] {
    let mut out = [0u8; 32];
    shake_dst(DST_MATRIX_SEED, &[&[PROFILE_ID], election_id, &[counter]]).read(&mut out);
    out
}

/// Fills NTT slots in order with the reader's 8-byte LE words below `p`; other words are skipped.
fn fill_poly(reader: &mut impl XofReader, out: &mut Poly) {
    let mut word = [0u8; 8];
    for slot in out.iter_mut() {
        *slot = loop {
            reader.read(&mut word);
            if let Some(v) = Fp::from_canonical(u64::from_le_bytes(word)) {
                break v;
            }
        };
    }
}

/// Element `(kind, row, col)`: `SHAKE256([33] ‖ DST_MATRIX ‖ [PROFILE_ID] ‖ seed ‖ [kind, row, col])`.
fn element(seed: &[u8; 32], kind: u8, row: u8, col: u8, out: &mut Poly) {
    let mut reader = shake_dst(DST_MATRIX, &[&[PROFILE_ID], seed, &[kind, row, col]]);
    fill_poly(&mut reader, out);
}

/// `A` and `b` in NTT form, and the retry counter their seed used.
#[derive(Clone, PartialEq, Eq)]
pub struct Matrix {
    /// `A[row][col]` at `row·RANK + col`.
    a_hat: Vec<Poly>,
    b_hat: Vec<Poly>,
    counter: u8,
}

impl fmt::Debug for Matrix {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Matrix")
            .field("counter", &self.counter)
            .finish_non_exhaustive()
    }
}

impl Matrix {
    /// The matrix of the first counter in `0..=255` whose first 6×6 block of `[A; b]` is
    /// invertible.
    pub fn for_election(election_id: &[u8; 32]) -> Result<Matrix, LatticeError> {
        Matrix::for_election_with(election_id, first_block_invertible)
    }

    fn for_election_with(
        election_id: &[u8; 32],
        accept: impl Fn(&Matrix) -> bool,
    ) -> Result<Matrix, LatticeError> {
        for counter in 0..=u8::MAX {
            let m = Matrix::expand(&matrix_seed(election_id, counter), counter);
            if accept(&m) {
                return Ok(m);
            }
        }
        Err(LatticeError::MatrixRetries)
    }

    fn expand(seed: &[u8; 32], counter: u8) -> Matrix {
        let mut a_hat = vec![[Fp::ZERO; D]; ROWS * RANK];
        for (row, polys) in (0u8..).zip(a_hat.as_chunks_mut::<RANK>().0) {
            for (col, poly) in (0u8..).zip(polys.iter_mut()) {
                element(seed, KIND_A, row, col, poly);
            }
        }
        let mut b_hat = vec![[Fp::ZERO; D]; RANK];
        for (col, poly) in (0u8..).zip(b_hat.iter_mut()) {
            element(seed, KIND_B, 0, col, poly);
        }
        Matrix {
            a_hat,
            b_hat,
            counter,
        }
    }

    /// `A` in NTT form, `A[row][col]` at `row·RANK + col`.
    pub fn a_hat(&self) -> &[Poly] {
        &self.a_hat
    }

    /// `b` in NTT form.
    pub fn b_hat(&self) -> &[Poly] {
        &self.b_hat
    }

    /// The retry counter of the matrix seed.
    pub fn counter(&self) -> u8 {
        self.counter
    }
}

/// Columns `0..6` of `[A; b]` are invertible over the ring: a nonsingular 6×6 field matrix at
/// every NTT slot.
fn first_block_invertible(m: &Matrix) -> bool {
    (0..D).all(|e| slot_block(m, e).is_some_and(nonsingular))
}

/// The 6×6 block of NTT slot `e`.
fn slot_block(m: &Matrix, e: usize) -> Option<[[Fp; BLOCK]; BLOCK]> {
    let mut block = [[Fp::ZERO; BLOCK]; BLOCK];
    let a_rows = m.a_hat.as_chunks::<RANK>().0.iter().map(|r| r.as_slice());
    let rows = a_rows.chain([m.b_hat.as_slice()]);
    let mut filled = 0;
    for (out, polys) in block.iter_mut().zip(rows) {
        for (x, poly) in out.iter_mut().zip(polys) {
            *x = *poly.get(e)?;
        }
        filled += 1;
    }
    (filled == BLOCK).then_some(block)
}

/// Gaussian elimination with row pivoting; true when every column has a pivot. Division-free: a
/// row below pivot `p` becomes `p·row − row[col]·pivot`, which keeps the rank because `p ≠ 0`.
fn nonsingular(mut rows: [[Fp; BLOCK]; BLOCK]) -> bool {
    let mut rest: &mut [[Fp; BLOCK]] = &mut rows;
    for col in 0..BLOCK {
        let nonzero = |r: &[Fp; BLOCK]| r.get(col).is_some_and(|x| *x != Fp::ZERO);
        let Some(p) = rest.iter().position(nonzero) else {
            return false;
        };
        rest.swap(0, p);
        let Some((pivot, below)) = mem::take(&mut rest).split_first_mut() else {
            return false;
        };
        let Some(&pv) = pivot.get(col) else {
            return false;
        };
        for r in below.iter_mut() {
            let Some(&f) = r.get(col) else {
                return false;
            };
            // Columns before `col` are already zero in both rows.
            for (x, y) in r.iter_mut().zip(pivot.iter()).skip(col) {
                *x = *x * pv - f * *y;
            }
        }
        rest = below;
    }
    true
}

#[cfg(test)]
mod tests {
    use core::cell::RefCell;

    use super::*;

    /// Yields its words from the back, then zeros.
    struct Words(Vec<u64>);

    impl XofReader for Words {
        fn read(&mut self, buf: &mut [u8]) {
            let w = self.0.pop().unwrap_or(0);
            buf.copy_from_slice(&w.to_le_bytes());
        }
    }

    #[test]
    fn words_at_or_above_p_are_skipped() {
        let p = crate::field::P;
        let mut r = Words(vec![7, p - 1, p + 1, u64::MAX, 5, p]);
        let mut poly = [Fp::ONE; D];
        fill_poly(&mut r, &mut poly);
        assert_eq!(poly[0].value(), 5);
        assert_eq!(poly[1].value(), p - 1);
        assert_eq!(poly[2].value(), 7);
        assert!(poly[3..].iter().all(|x| *x == Fp::ZERO));
    }

    /// Every slot of the first block is the identity (another block when `rows` is given).
    fn fixture(rows: [[u64; BLOCK]; BLOCK]) -> Matrix {
        let mut m = Matrix {
            a_hat: vec![[Fp::ZERO; D]; ROWS * RANK],
            b_hat: vec![[Fp::ZERO; D]; RANK],
            counter: 0,
        };
        for (r, row) in rows.iter().enumerate() {
            for (c, v) in row.iter().enumerate() {
                let poly = if r < ROWS {
                    &mut m.a_hat[r * RANK + c]
                } else {
                    &mut m.b_hat[c]
                };
                *poly = [Fp::from_u64_reduced(*v); D];
            }
        }
        m
    }

    fn identity() -> [[u64; BLOCK]; BLOCK] {
        core::array::from_fn(|r| core::array::from_fn(|c| u64::from(r == c)))
    }

    #[test]
    fn singular_first_block_is_detected() {
        let id = fixture(identity());
        assert!(first_block_invertible(&id));

        // b copies all six entries of A's row 0.
        let mut m = id.clone();
        for c in 0..BLOCK {
            m.b_hat[c] = m.a_hat[c];
        }
        assert!(!first_block_invertible(&m));

        // Singular at exactly one slot, invertible at the other 255.
        for e in [0, 1, 137, D - 1] {
            let mut m = id.clone();
            for c in 0..BLOCK {
                m.b_hat[c][e] = m.a_hat[c][e];
            }
            assert!(
                (0..D)
                    .filter(|&s| s != e)
                    .all(|s| nonsingular(slot_block(&m, s).unwrap()))
            );
            assert!(!first_block_invertible(&m), "slot {e}");
        }

        // A row-reversed identity has a zero first pivot: it is invertible only with pivoting.
        let mut rev = identity();
        rev.reverse();
        assert!(first_block_invertible(&fixture(rev)));

        // Columns past the first six do not matter.
        let mut m = id.clone();
        m.a_hat[BLOCK] = [Fp::ZERO; D];
        m.b_hat[RANK - 1] = m.b_hat[0];
        assert!(first_block_invertible(&m));
    }

    /// The elimination that normalizes by the pivot's inverse, which [`nonsingular`] must match.
    fn nonsingular_by_inverse(mut rows: [[Fp; BLOCK]; BLOCK]) -> bool {
        for col in 0..BLOCK {
            let Some(p) = (col..BLOCK).find(|&r| rows[r][col] != Fp::ZERO) else {
                return false;
            };
            rows.swap(col, p);
            let pivot = rows[col];
            let inv = pivot[col].inverse().unwrap();
            for row in rows.iter_mut().skip(col + 1) {
                let f = row[col] * inv;
                for (x, y) in row.iter_mut().zip(pivot) {
                    *x -= f * y;
                }
            }
        }
        true
    }

    #[test]
    fn rank_test_matches_the_inverse_elimination() {
        use rand::rngs::ChaCha20Rng;
        use rand::{RngExt, SeedableRng};

        let mut rng = ChaCha20Rng::seed_from_u64(10);
        let fp = |rng: &mut ChaCha20Rng, small: bool| {
            let v: u64 = rng.random();
            Fp::from_u64_reduced(if small { v % 3 } else { v })
        };
        let (mut singular, mut regular) = (0, 0);
        for i in 0..3000 {
            // Entries in {0, 1, 2} make zero pivots and rank deficiency common.
            let small = i % 3 == 1;
            let mut rows: [[Fp; BLOCK]; BLOCK] =
                core::array::from_fn(|_| core::array::from_fn(|_| fp(&mut rng, small)));
            if i % 3 == 2 {
                // Forced singular: row `t` is a combination of rows `a` and `a + 1`.
                let a = i % BLOCK;
                let (b, t) = ((a + 1) % BLOCK, (a + 2 + i / BLOCK % 4) % BLOCK);
                let (ka, kb) = (fp(&mut rng, false), fp(&mut rng, false));
                rows[t] = core::array::from_fn(|c| ka * rows[a][c] + kb * rows[b][c]);
            }
            let got = nonsingular(rows);
            assert_eq!(got, nonsingular_by_inverse(rows), "case {i}");
            if i % 3 == 2 {
                assert!(!got, "case {i}");
            }
            if got { regular += 1 } else { singular += 1 }
        }
        assert!(singular >= 1000 && regular >= 1000, "{singular} {regular}");
    }

    #[test]
    fn retry_takes_the_next_counter() {
        let eid = [0x11; 32];
        let seen = RefCell::new(Vec::new());
        let m = Matrix::for_election_with(&eid, |m| {
            seen.borrow_mut().push(m.counter());
            m.counter() != 0
        })
        .unwrap();
        assert_eq!(*seen.borrow(), [0, 1]);
        assert_eq!(m.counter(), 1);
        assert_eq!(m, Matrix::expand(&matrix_seed(&eid, 1), 1));
        assert_ne!(m.a_hat, Matrix::expand(&matrix_seed(&eid, 0), 0).a_hat);
    }

    #[test]
    fn retry_exhaustion_is_an_error() {
        let seen = RefCell::new(Vec::new());
        let r = Matrix::for_election_with(&[0x22; 32], |m| {
            seen.borrow_mut().push(m.counter());
            false
        });
        assert_eq!(r, Err(LatticeError::MatrixRetries));
        assert!(seen.borrow().iter().copied().eq(0..=u8::MAX));
    }
}
