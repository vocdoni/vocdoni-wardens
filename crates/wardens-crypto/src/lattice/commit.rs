//! Share commitments `t0 = A·r`, `t1 = s + ⟨b, r⟩` and the aggregate opening check (spec
//! Construction, R8, R9, D10). Coefficients of one opening lie in `[−127, 127]`; sums are i64 in
//! memory and signed i32 on the wire.
use subtle::{Choice, ConstantTimeEq, ConstantTimeGreater};
use thiserror::Error;
use zeroize::Zeroizing;

use super::cdt::CDT;
use super::{
    BOUND, D, LatticeError, MAX_LANES, Matrix, PROFILE_ID, Poly, R_BYTES, R_LEN, RANK, ROWS, SIGMA,
    T0_LEN, expand_r, intt, ntt, pointwise_acc,
};
use crate::field::{Fp, P};
use crate::hash::h;

/// Most openings one [`OpeningSum`] adds: `MAX_COUNT·127` fits a signed i32 coefficient, while
/// the difference of two such sums needs i64.
pub const MAX_COUNT: u64 = 10_000_000;
/// Bytes of [`profile_bytes`].
pub const PROFILE_LEN: usize = 40;

/// One warden's commitment: `t0` in NTT form, row-major, and one `t1` element per lane.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Commitment {
    pub t0: Vec<Fp>,
    pub t1: Vec<Fp>,
}

impl Commitment {
    pub const fn byte_len(lanes: usize) -> usize {
        8 * (T0_LEN + lanes)
    }

    /// `t0` then `t1`, canonical u64 LE.
    pub fn write(&self, out: &mut Vec<u8>) {
        for x in self.t0.iter().chain(&self.t1) {
            out.extend_from_slice(&x.to_le_bytes());
        }
    }

    /// Strict decode: exact length, every word canonical.
    pub fn read(bytes: &[u8], lanes: usize) -> Result<Commitment, LatticeError> {
        if !(1..=MAX_LANES).contains(&lanes) {
            return Err(LatticeError::Lanes);
        }
        if bytes.len() != Commitment::byte_len(lanes) {
            return Err(LatticeError::Length);
        }
        let mut t0 = bytes
            .as_chunks::<8>()
            .0
            .iter()
            .map(|w| Fp::from_canonical(u64::from_le_bytes(*w)).ok_or(LatticeError::NonCanonical))
            .collect::<Result<Vec<_>, _>>()?;
        let t1 = t0.split_off(T0_LEN);
        Ok(Commitment { t0, t1 })
    }
}

/// The message and randomness a commitment opens to.
pub struct Opening {
    pub s: Zeroizing<Vec<Fp>>,
    pub r: Zeroizing<Vec<i8>>,
}

/// Set when some coefficient is `−128`, after scanning all of them.
fn has_min(r: &[i8]) -> Choice {
    r.iter()
        .fold(Choice::from(0), |bad, x| bad | x.ct_eq(&i8::MIN))
}

/// `ntt` of each polynomial of `r`, lifted to `F_p`.
fn lift<T: Copy + Into<i64>>(r: &[T]) -> Zeroizing<Vec<Poly>> {
    let mut r_hat = Zeroizing::new(vec![[Fp::ZERO; D]; RANK]);
    for (poly, coeffs) in r_hat.iter_mut().zip(r.as_chunks::<D>().0) {
        for (x, c) in poly.iter_mut().zip(coeffs) {
            *x = Fp::from_signed((*c).into());
        }
        ntt(poly);
    }
    r_hat
}

/// `(A·r̂, intt(⟨b̂, r̂⟩))`.
fn apply(m: &Matrix, r_hat: &[Poly]) -> (Zeroizing<Vec<Fp>>, Zeroizing<Poly>) {
    let mut t0 = Zeroizing::new(vec![Fp::ZERO; T0_LEN]);
    let rows = m.a_hat().as_chunks::<RANK>().0;
    for (acc, row) in t0.as_chunks_mut::<D>().0.iter_mut().zip(rows) {
        for (a, x) in row.iter().zip(r_hat) {
            pointwise_acc(acc, a, x);
        }
    }
    let mut u = Zeroizing::new([Fp::ZERO; D]);
    for (b, x) in m.b_hat().iter().zip(r_hat) {
        pointwise_acc(&mut u, b, x);
    }
    intt(&mut u);
    (t0, u)
}

/// Equality of two equal-length slices, every element compared.
fn ct_eq_all(a: &[Fp], b: &[Fp]) -> Choice {
    a.iter()
        .zip(b)
        .fold(Choice::from(1), |eq, (x, y)| eq & x.ct_eq(y))
}

/// Commits to `s` (`1..=MAX_LANES` lanes) with `r` (`R_LEN` coefficients in `[−127, 127]`).
pub fn commit(m: &Matrix, s: &[Fp], r: &[i8]) -> Result<Commitment, LatticeError> {
    if !(1..=MAX_LANES).contains(&s.len()) {
        return Err(LatticeError::Lanes);
    }
    if r.len() != R_LEN {
        return Err(LatticeError::Length);
    }
    if bool::from(has_min(r)) {
        return Err(LatticeError::Bound);
    }
    let r_hat = lift(r);
    let (t0, u) = apply(m, &r_hat);
    let t1 = s.iter().zip(u.iter()).map(|(s, u)| *s + *u).collect();
    Ok(Commitment {
        t0: t0.to_vec(),
        t1,
    })
}

/// The opening of `c` under `seed`, or `None` when `A·ExpandR(seed) ≠ t0`. The comparison covers
/// every element; on a mismatch every secret is zeroized.
pub fn check(m: &Matrix, seed: &[u8; 32], c: &Commitment) -> Option<Opening> {
    if !(1..=MAX_LANES).contains(&c.t1.len()) || c.t0.len() != T0_LEN {
        return None;
    }
    let r = expand_r(seed);
    let r_hat = lift(&r);
    let (t0, u) = apply(m, &r_hat);
    let opens = ct_eq_all(&t0, &c.t0);
    let s = Zeroizing::new(c.t1.iter().zip(u.iter()).map(|(t, u)| *t - *u).collect());
    bool::from(opens).then_some(Opening { s, r })
}

/// `A·ExpandR(seed) = t0`, for a public seed (complaint verification).
pub fn opens(m: &Matrix, seed: &[u8; 32], t0: &[Fp]) -> bool {
    if t0.len() != T0_LEN {
        return false;
    }
    let r_hat = lift(&expand_r(seed));
    let (t0_seed, _) = apply(m, &r_hat);
    bool::from(ct_eq_all(&t0_seed, t0))
}

/// Element-wise sum of commitments.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommitmentSum {
    pub t0: Vec<Fp>,
    pub t1: Vec<Fp>,
}

impl CommitmentSum {
    pub fn new(lanes: usize) -> CommitmentSum {
        CommitmentSum {
            t0: vec![Fp::ZERO; T0_LEN],
            t1: vec![Fp::ZERO; lanes],
        }
    }

    pub fn add(&mut self, c: &Commitment) -> Result<(), LatticeError> {
        if c.t0.len() != self.t0.len() || c.t1.len() != self.t1.len() {
            return Err(LatticeError::Length);
        }
        for (a, b) in self.t0.iter_mut().zip(&c.t0) {
            *a += *b;
        }
        for (a, b) in self.t1.iter_mut().zip(&c.t1) {
            *a += *b;
        }
        Ok(())
    }

    /// Takes out a commitment added before, so a sum can drop what it no longer counts.
    pub fn sub(&mut self, c: &Commitment) -> Result<(), LatticeError> {
        if c.t0.len() != self.t0.len() || c.t1.len() != self.t1.len() {
            return Err(LatticeError::Length);
        }
        for (a, b) in self.t0.iter_mut().zip(&c.t0) {
            *a -= *b;
        }
        for (a, b) in self.t1.iter_mut().zip(&c.t1) {
            *a -= *b;
        }
        Ok(())
    }
}

/// Sum of openings before publication: `S` in `F_p`, `R` on the integers, and their count.
pub struct OpeningSum {
    s: Zeroizing<Vec<Fp>>,
    r: Zeroizing<Vec<i64>>,
    count: u64,
}

impl OpeningSum {
    pub fn new(lanes: usize) -> OpeningSum {
        OpeningSum {
            s: Zeroizing::new(vec![Fp::ZERO; lanes]),
            r: Zeroizing::new(vec![0; R_LEN]),
            count: 0,
        }
    }

    /// Adds `o` after checking its dimensions, its coefficients, the count ceiling and every sum
    /// for overflow; on an error the sum is unchanged.
    pub fn add(&mut self, o: &Opening) -> Result<(), LatticeError> {
        if o.s.len() != self.s.len() {
            return Err(LatticeError::Lanes);
        }
        if o.r.len() != R_LEN {
            return Err(LatticeError::Length);
        }
        if bool::from(has_min(&o.r)) {
            return Err(LatticeError::Bound);
        }
        let count = self
            .count
            .checked_add(1)
            .filter(|c| *c <= MAX_COUNT)
            .ok_or(LatticeError::Count)?;
        let overflow = self
            .r
            .iter()
            .zip(o.r.iter())
            .fold(Choice::from(0), |o, (a, b)| {
                o | Choice::from(u8::from(a.overflowing_add(i64::from(*b)).1))
            });
        if bool::from(overflow) {
            return Err(LatticeError::Overflow);
        }
        for (a, b) in self.r.iter_mut().zip(o.r.iter()) {
            *a += i64::from(*b);
        }
        for (a, b) in self.s.iter_mut().zip(o.s.iter()) {
            *a += *b;
        }
        self.count = count;
        Ok(())
    }

    /// Adds the sum `o` of other openings, so parts summed on separate threads combine to the
    /// serial sum; the same count ceiling and overflow checks as [`Self::add`], unchanged on error.
    pub fn merge(&mut self, o: &OpeningSum) -> Result<(), LatticeError> {
        if o.s.len() != self.s.len() {
            return Err(LatticeError::Lanes);
        }
        let count = self
            .count
            .checked_add(o.count)
            .filter(|c| *c <= MAX_COUNT)
            .ok_or(LatticeError::Count)?;
        let overflow = self
            .r
            .iter()
            .zip(o.r.iter())
            .fold(Choice::from(0), |o, (a, b)| {
                o | Choice::from(u8::from(a.overflowing_add(*b).1))
            });
        if bool::from(overflow) {
            return Err(LatticeError::Overflow);
        }
        for (a, b) in self.r.iter_mut().zip(o.r.iter()) {
            *a += *b;
        }
        for (a, b) in self.s.iter_mut().zip(o.s.iter()) {
            *a += *b;
        }
        self.count = count;
        Ok(())
    }

    pub fn s(&self) -> &[Fp] {
        &self.s
    }

    pub fn count(&self) -> u64 {
        self.count
    }

    /// `R` as signed i32 LE, after checking every `|R_t| ≤ count·127 ≤ i32::MAX`.
    pub fn encode_r(&self) -> Result<Vec<u8>, LatticeError> {
        let bound = u128::from(self.count) * u128::from(BOUND.unsigned_abs());
        let bound = u64::try_from(bound)
            .ok()
            .filter(|b| *b <= i32::MAX.unsigned_abs().into())
            .ok_or(LatticeError::Bound)?;
        let over = self
            .r
            .iter()
            .fold(Choice::from(0), |o, x| o | x.unsigned_abs().ct_gt(&bound));
        if bool::from(over) {
            return Err(LatticeError::Bound);
        }
        let mut out = Vec::with_capacity(R_BYTES);
        for x in self.r.iter() {
            // |x| ≤ bound ≤ i32::MAX: the cast is exact.
            out.extend_from_slice(&(*x as i32).to_le_bytes());
        }
        Ok(out)
    }
}

/// Strict decode of a published `R`: exactly `R_BYTES` of signed i32 LE.
pub fn decode_r(bytes: &[u8]) -> Result<Vec<i64>, LatticeError> {
    if bytes.len() != R_BYTES {
        return Err(LatticeError::Length);
    }
    Ok(bytes
        .as_chunks::<4>()
        .0
        .iter()
        .map(|w| i64::from(i32::from_le_bytes(*w)))
        .collect())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum AggregateError {
    #[error("aggregate has the wrong length")]
    Length,
    #[error("aggregate randomness exceeds count·127")]
    Bound,
    #[error("aggregate randomness does not open the commitment sum")]
    Commitment,
    #[error("aggregate message does not open the commitment sum")]
    Message,
}

/// Checks a published aggregate `(S, R)` of `count` openings against the commitment sum. The
/// norm bound is checked on the integers before any reduction mod p; it is what makes another
/// opening of the same sum an MSIS solution. Public data, variable time.
pub fn check_aggregate(
    m: &Matrix,
    s: &[Fp],
    r: &[i64],
    sum: &CommitmentSum,
    count: u64,
) -> Result<(), AggregateError> {
    let lanes = s.len();
    if !(1..=MAX_LANES).contains(&lanes)
        || sum.t1.len() != lanes
        || sum.t0.len() != T0_LEN
        || r.len() != R_LEN
    {
        return Err(AggregateError::Length);
    }
    let bound = u128::from(count) * u128::from(BOUND.unsigned_abs());
    if bound > u128::from((P - 1) / 2) || r.iter().any(|x| u128::from(x.unsigned_abs()) > bound) {
        return Err(AggregateError::Bound);
    }
    let r_hat = lift(r);
    let (t0, u) = apply(m, &r_hat);
    if *t0 != sum.t0 {
        return Err(AggregateError::Commitment);
    }
    let opens = s
        .iter()
        .zip(&sum.t1)
        .zip(u.iter())
        .all(|((s, t1), u)| *s == *t1 - *u);
    opens.then_some(()).ok_or(AggregateError::Message)
}

/// `PROFILE_ID ‖ D (u16 LE) ‖ ROWS ‖ RANK ‖ BOUND (u16 LE) ‖ SIGMA ‖ h("lattice-cdt", CDT)`, the CDT
/// as its 254 thresholds of three u64 LE limbs, least significant first.
pub fn profile_bytes() -> [u8; PROFILE_LEN] {
    let cdt: Vec<u8> = CDT.iter().flatten().flat_map(|l| l.to_le_bytes()).collect();
    let digest = h(crate::hash::LATTICE_CDT_TAG, &[&cdt]);
    let mut out = [0u8; PROFILE_LEN];
    let fields = [PROFILE_ID]
        .into_iter()
        .chain((D as u16).to_le_bytes())
        .chain([ROWS as u8, RANK as u8])
        .chain((BOUND as u16).to_le_bytes())
        .chain([SIGMA as u8])
        .chain(digest);
    for (o, b) in out.iter_mut().zip(fields) {
        *o = b;
    }
    out
}

const _: () = assert!(PROFILE_LEN == 1 + 2 + 1 + 1 + 2 + 1 + 32);
const _: () = assert!(MAX_COUNT as u128 * BOUND as u128 <= i32::MAX as u128);

#[cfg(test)]
mod tests {
    use super::*;

    fn sum_with(count: u64, r0: i64, r1: i64) -> OpeningSum {
        let mut s = OpeningSum::new(1);
        s.count = count;
        s.r[0] = r0;
        s.r[1] = r1;
        s
    }

    #[test]
    fn encode_r_boundary_at_the_count_ceiling() {
        let top = 1_270_000_000;
        let bytes = sum_with(MAX_COUNT, top, -top).encode_r().unwrap();
        assert_eq!(decode_r(&bytes).unwrap()[..2], [top, -top]);
        for x in [top + 1, -top - 1, i64::MIN, i64::MAX] {
            assert_eq!(
                sum_with(MAX_COUNT, x, 0).encode_r(),
                Err(LatticeError::Bound)
            );
        }
        assert_eq!(sum_with(2, 254, -254).encode_r().map(|_| ()), Ok(()));
        assert_eq!(sum_with(2, 255, 0).encode_r(), Err(LatticeError::Bound));
        // A count whose bound does not fit an i32 coefficient is refused outright.
        assert_eq!(
            sum_with(u64::MAX, 0, 0).encode_r(),
            Err(LatticeError::Bound)
        );
    }

    #[test]
    fn opening_sum_count_is_capped() {
        let o = Opening {
            s: Zeroizing::new(vec![Fp::ONE]),
            r: Zeroizing::new(vec![1; R_LEN]),
        };
        for count in [MAX_COUNT, u64::MAX] {
            let mut sum = sum_with(count, 5, 6);
            assert_eq!(sum.add(&o), Err(LatticeError::Count));
            assert_eq!(
                (sum.count, sum.r[0], sum.r[1], sum.s[0]),
                (count, 5, 6, Fp::ZERO)
            );
        }
        let mut sum = sum_with(MAX_COUNT - 1, 5, 6);
        assert_eq!(sum.add(&o), Ok(()));
        assert_eq!((sum.count, sum.r[0], sum.s[0]), (MAX_COUNT, 6, Fp::ONE));
    }

    #[test]
    fn opening_sum_overflow_leaves_the_sum_unchanged() {
        let o = Opening {
            s: Zeroizing::new(vec![Fp::ONE]),
            r: Zeroizing::new(vec![-1; R_LEN]),
        };
        let mut sum = sum_with(3, 7, i64::MIN);
        assert_eq!(sum.add(&o), Err(LatticeError::Overflow));
        assert_eq!(
            (sum.count, sum.r[0], sum.r[1], sum.s[0]),
            (3, 7, i64::MIN, Fp::ZERO)
        );
    }

    /// Openings split over parts in any way merge to the serial sum, count included.
    #[test]
    fn merged_parts_equal_the_serial_sum() {
        let opening = |i: i64| Opening {
            s: Zeroizing::new(vec![
                Fp::from_u64_reduced(i as u64 * 7 + 1),
                Fp::from_u64_reduced(i as u64),
            ]),
            r: Zeroizing::new(
                (0..R_LEN as i64)
                    .map(|t| ((i * 31 + t) % 255 - 127) as i8)
                    .collect(),
            ),
        };
        let all: Vec<Opening> = (0..10).map(opening).collect();
        let mut serial = OpeningSum::new(2);
        for o in &all {
            serial.add(o).unwrap();
        }
        let want = (
            serial.s().to_vec(),
            serial.encode_r().unwrap(),
            serial.count(),
        );
        for split in [1, 3, 4, 10] {
            let mut merged = OpeningSum::new(2);
            for part in all.chunks(split) {
                let mut sum = OpeningSum::new(2);
                for o in part {
                    sum.add(o).unwrap();
                }
                merged.merge(&sum).unwrap();
            }
            merged.merge(&OpeningSum::new(2)).unwrap();
            let got = (
                merged.s().to_vec(),
                merged.encode_r().unwrap(),
                merged.count(),
            );
            assert_eq!(got, want, "parts of {split}");
        }
    }

    #[test]
    fn merge_refuses_and_leaves_the_sum_unchanged() {
        let unchanged = |s: &OpeningSum, count, r0, r1| {
            assert_eq!((s.count, s.r[0], s.r[1], s.s[0]), (count, r0, r1, Fp::ZERO));
        };
        let mut sum = sum_with(3, 7, i64::MIN);
        assert_eq!(sum.merge(&OpeningSum::new(2)), Err(LatticeError::Lanes));
        assert_eq!(sum.merge(&sum_with(1, 0, -1)), Err(LatticeError::Overflow));
        unchanged(&sum, 3, 7, i64::MIN);
        let mut sum = sum_with(MAX_COUNT - 2, 5, 6);
        assert_eq!(sum.merge(&sum_with(3, 1, 1)), Err(LatticeError::Count));
        assert_eq!(
            sum.merge(&sum_with(u64::MAX, 1, 1)),
            Err(LatticeError::Count)
        );
        unchanged(&sum, MAX_COUNT - 2, 5, 6);
        assert_eq!(sum.merge(&sum_with(2, 1, 1)), Ok(()));
        unchanged(&sum, MAX_COUNT, 6, 7);
    }

    #[test]
    fn aggregate_differences_need_i64() {
        let top = i64::try_from(MAX_COUNT).unwrap() * i64::from(BOUND);
        assert_eq!(top, 1_270_000_000);
        let diff = top - (-top);
        assert_eq!(diff, 2_540_000_000);
        assert!(diff > i64::from(i32::MAX));
    }
}
