//! p3's `TwoAdicFriPcs` behind the [`Pcs`] trait. Each round is one `RowMajorMatrix<F>` of
//! natural-domain evaluations of the Möbius polynomial `P_v(Y) = ṽ(Y, Y², …)`; `open` and
//! `verify` call p3 with the single point `ζ` for every matrix.
//!
//! Not `HidingFriPcs`: its randomized openings do not satisfy the U-LIN identity
//! (STATEMENT.md "Why not HidingFriPcs"). Hiding comes from the `R` mask in the FRI batch
//! and from the salted Merkle leaves.

use p3_blake3::Blake3;
use p3_commit::ExtensionMmcs;
use p3_commit::{CommitmentOpening, MatrixOpening, OpeningRequest, Pcs as P3Pcs, PointOpening};
use p3_dft::{Radix2DitParallel, TwoAdicSubgroupDft};
use p3_field::PrimeCharacteristicRing;
use p3_field::coset::TwoAdicMultiplicativeCoset;
use p3_fri::{FriParameters, TwoAdicFriPcs};
use p3_matrix::dense::RowMajorMatrix;
use p3_merkle_tree::MerkleTreeHidingMmcs;
use p3_symmetric::{CompressionFunctionFromHasher, SerializingHasher};
use rand::SeedableRng;
use rand::rngs::StdRng;

use super::{Pcs, PcsError, Point, column_shape};
use crate::config::{
    Backend, Challenge, ChallengeMmcs, Challenger, Commitment, Mmcs, Profile, SALT_ELEMS, Val,
};
use crate::field::{F, K};
use crate::mle::mobius;

/// FRI parameters of `profile`. Matches the STARK's `fri_parameters_of` for `B16`.
pub fn fri_parameters(profile: Profile, mmcs: ChallengeMmcs) -> FriParameters<ChallengeMmcs> {
    FriParameters {
        log_blowup: profile.log_blowup,
        log_final_poly_len: profile.log_final_poly_len,
        max_log_arity: profile.max_log_arity,
        num_queries: profile.num_queries,
        batch_proof_of_work_bits: profile.query_pow_bits,
        commit_proof_of_work_bits: 0,
        query_proof_of_work_bits: profile.query_pow_bits,
        mmcs,
    }
}

/// Build a `TwoAdicFriPcs` from one Merkle-MMCS seed.
pub fn new_pcs(profile: Profile, mmcs_seed: [u8; 32]) -> P3Fri {
    let field_hash = SerializingHasher::new(Blake3);
    let compress = CompressionFunctionFromHasher::new(Blake3);
    let mmcs = MerkleTreeHidingMmcs::new(field_hash, compress, 0, StdRng::from_seed(mmcs_seed));
    let challenge_mmcs = ExtensionMmcs::new(mmcs.clone());
    let fri = fri_parameters(profile, challenge_mmcs);
    TwoAdicFriPcs::new(Radix2DitParallel::default(), mmcs, fri)
}

/// Natural-domain evaluations of `P_v(Y) = ṽ(Y, Y², …)` from a base-field vector of length
/// `N` (power of two). The Möbius transform turns `v` into the monomial coefficients `c` of
/// `P_v`; a radix-2 DFT then evaluates them on `H_N` in O(N log N). The prior O(N²) Horner
/// loop was the prover's dominant cost (STATEMENT.md "Linear claims").
pub fn commit_evals(v: &[F]) -> Vec<F> {
    let c = mobius(v);
    if c.is_empty() {
        return vec![];
    }
    let dft: Radix2DitParallel<F> = Radix2DitParallel::default();
    dft.dft(c)
}

/// Fresh FS challenger, same shape as the STARK.
pub fn new_challenger() -> Challenger {
    Challenger::from_hasher(vec![], Blake3)
}

/// Keep `SALT_ELEMS` reachable.
pub const _SALT_ELEMS_SANITY: usize = SALT_ELEMS;

/// Prover data of one committed round.
pub type ProverData = <Mmcs as p3_commit::Mmcs<Val>>::ProverData<RowMajorMatrix<Val>>;

/// Per-round commit output: the Merkle root and the prover data.
pub type RoundCommit = (Commitment, ProverData);

pub type P3Fri = TwoAdicFriPcs<Val, Radix2DitParallel<Val>, Mmcs, ChallengeMmcs>;

/// p3's opening proof for the whole batch.
pub type FriProof = <P3Fri as P3Pcs<Challenge, Challenger>>::Proof;

/// Output of [`open_rounds`]: opened values per round plus the FRI proof.
pub type OpenResult = (p3_commit::OpenedValues<Challenge>, FriProof);

/// Commit one round: input natural-domain evaluation columns (each `N` long). Returns root
/// and prover data.
pub fn commit_round(pcs: &P3Fri, columns: &[&[F]]) -> Result<RoundCommit, PcsError> {
    let (n, log_n) = column_shape(columns)?;
    let width = columns.len();
    // Row-major evaluations on the natural domain H_n.
    let mut flat = Vec::with_capacity(n * width);
    for row in 0..n {
        for col in columns.iter() {
            flat.push(col.get(row).copied().unwrap_or(F::ZERO));
        }
    }
    let mat = RowMajorMatrix::new(flat, width);
    let domain = TwoAdicMultiplicativeCoset::new(Val::ONE, log_n).ok_or(PcsError::Shape)?;
    <P3Fri as P3Pcs<Challenge, Challenger>>::commit(pcs, core::iter::once((domain, mat)))
        .map_err(|_| PcsError::Commit)
}

/// Open each `rounds` prover data at the single point `ζ`. Draws no challenges before
/// calling p3's `open` — the caller must have observed every public output and committed to
/// `ζ` into `challenger` first.
pub fn open_rounds<'a>(
    pcs: &P3Fri,
    rounds: &'a [&'a ProverData],
    zeta: Challenge,
    challenger: &mut Challenger,
) -> Result<OpenResult, PcsError> {
    let requests: Vec<OpeningRequest<'_, _, Challenge>> = rounds
        .iter()
        .map(|pd| OpeningRequest {
            prover_data: *pd,
            points: vec![vec![zeta]],
        })
        .collect();
    pcs.open(requests, challenger).map_err(|_| PcsError::Open)
}

/// Verify opened values against the commitments.
pub fn verify_rounds(
    pcs: &P3Fri,
    commits_matrices_opened: Vec<(Commitment, usize, Vec<Challenge>)>,
    zeta: Challenge,
    proof: &FriProof,
    challenger: &mut Challenger,
) -> Result<(), PcsError> {
    let mut openings: Vec<CommitmentOpening<Challenge, _, _>> =
        Vec::with_capacity(commits_matrices_opened.len());
    for (commit, log_n, values) in commits_matrices_opened {
        let domain = TwoAdicMultiplicativeCoset::new(Val::ONE, log_n).ok_or(PcsError::Shape)?;
        openings.push(CommitmentOpening {
            commitment: commit,
            matrices: vec![MatrixOpening {
                domain,
                points: vec![PointOpening {
                    point: zeta,
                    values,
                }],
            }],
        });
    }
    pcs.verify(openings, proof, challenger)
        .map_err(|_| PcsError::Verify("fri"))
}

/// The FRI backend: p3's `TwoAdicFriPcs` over the Möbius polynomials of the committed
/// columns.
pub struct FriPcs {
    inner: P3Fri,
}

impl Pcs for FriPcs {
    const BACKEND: Backend = Backend::Fri;
    const MULTILINEAR: bool = false;
    type ProverData = ProverData;
    type Proof = FriProof;

    fn new(profile: Profile, seed: [u8; 32]) -> Self {
        Self {
            inner: new_pcs(profile, seed),
        }
    }

    fn commit(&self, columns: &[&[F]]) -> Result<(Commitment, Self::ProverData), PcsError> {
        let evals: Vec<Vec<F>> = columns.iter().map(|c| commit_evals(c)).collect();
        let refs: Vec<&[F]> = evals.iter().map(Vec::as_slice).collect();
        commit_round(&self.inner, &refs)
    }

    fn open(
        &self,
        rounds: &[&Self::ProverData],
        point: &Point,
        ch: &mut Challenger,
    ) -> Result<(Vec<Vec<K>>, Self::Proof), PcsError> {
        let zeta = point.mobius().ok_or(PcsError::Unsupported)?;
        let (opened, proof) = open_rounds(&self.inner, rounds, zeta, ch)?;
        // One matrix and one point per round: flatten to the column values.
        let values = opened
            .into_iter()
            .map(|mats| {
                mats.into_iter()
                    .next()
                    .and_then(|pts| pts.into_iter().next())
                    .unwrap_or_default()
            })
            .collect();
        Ok((values, proof))
    }

    fn verify(
        &self,
        rounds: &[(Commitment, Vec<K>)],
        log_n: usize,
        point: &Point,
        proof: &Self::Proof,
        ch: &mut Challenger,
    ) -> Result<(), PcsError> {
        let zeta = point.mobius().ok_or(PcsError::Unsupported)?;
        let rounds = rounds
            .iter()
            .map(|(c, v)| (c.clone(), log_n, v.clone()))
            .collect();
        verify_rounds(&self.inner, rounds, zeta, proof, ch)
    }
}

#[cfg(test)]
mod tests {
    use p3_challenger::{CanObserve, FieldChallenger};
    use p3_field::{PrimeCharacteristicRing, TwoAdicField};
    use rand::SeedableRng;
    use rand::rngs::StdRng;

    use super::*;
    use crate::config::{B4, B16};
    use crate::field::{F, K};

    fn rand_col(n: usize, seed: u64) -> Vec<F> {
        use rand::RngExt;
        let mut rng = StdRng::seed_from_u64(seed);
        (0..n)
            .map(|_| F::from_u64(rng.random::<u64>() % 0xFFFF_FFFF_0000_0001))
            .collect()
    }

    #[test]
    fn commit_evals_is_horner_of_mobius_coeffs() {
        use crate::mle::{horner, mobius};
        let n: usize = 8;
        let v: Vec<F> = (0..n).map(|i| F::from_u64(i as u64 + 3)).collect();
        let c = mobius(&v);
        let evals = commit_evals(&v);
        let log_n = n.trailing_zeros() as usize;
        let g = F::two_adic_generator(log_n);
        for (i, ev) in evals.iter().enumerate().take(n) {
            let y = g.exp_u64(i as u64);
            let mut acc = F::ZERO;
            for &ci in c.iter().rev() {
                acc = acc * y + ci;
            }
            assert_eq!(*ev, acc, "i={i}");
            let k_acc = horner(&c, K::from(y));
            assert_eq!(K::from(acc), k_acc);
        }
    }

    #[test]
    fn roundtrip_three_rounds_at_n_1024_both_profiles() {
        for (profile, seed) in [(B16, 1u8), (B4, 2)] {
            let pcs = new_pcs(profile, [seed; 32]);
            // Two base columns in each of three rounds, N = 2^10.
            let n: usize = 1 << 10;
            let log_n = 10;
            // Build columns as natural-domain evaluations of mobius-coefficient vectors.
            let r0_a = commit_evals(&rand_col(n, 100 + u64::from(seed)));
            let r0_b = commit_evals(&rand_col(n, 101 + u64::from(seed)));
            let r1_a = commit_evals(&rand_col(n, 102 + u64::from(seed)));
            let r1_b = commit_evals(&rand_col(n, 103 + u64::from(seed)));
            let r2_a = commit_evals(&rand_col(n, 104 + u64::from(seed)));
            let r2_b = commit_evals(&rand_col(n, 105 + u64::from(seed)));

            let (c0, pd0) = commit_round(&pcs, &[&r0_a, &r0_b]).unwrap();
            let (c1, pd1) = commit_round(&pcs, &[&r1_a, &r1_b]).unwrap();
            let (c2, pd2) = commit_round(&pcs, &[&r2_a, &r2_b]).unwrap();

            // Prover transcript: observe commits, draw ζ.
            let mut tp = new_challenger();
            tp.observe(F::from_u64(u64::from(profile.version)));
            tp.observe(c0.clone());
            tp.observe(c1.clone());
            tp.observe(c2.clone());
            let zeta: K = tp.sample_algebra_element();
            let (opened, proof) = open_rounds(&pcs, &[&pd0, &pd1, &pd2], zeta, &mut tp).unwrap();

            // Flatten opened values: rounds × 1 matrix × 1 point × widths.
            let flat_vals: Vec<Vec<K>> = opened
                .into_iter()
                .map(|r| {
                    r.into_iter()
                        .next()
                        .unwrap_or_default()
                        .into_iter()
                        .next()
                        .unwrap_or_default()
                })
                .collect();

            // Verifier transcript: same observe order, same ζ.
            let mut tv = new_challenger();
            tv.observe(F::from_u64(u64::from(profile.version)));
            tv.observe(c0.clone());
            tv.observe(c1.clone());
            tv.observe(c2.clone());
            let zeta_v: K = tv.sample_algebra_element();
            assert_eq!(zeta, zeta_v);
            verify_rounds(
                &pcs,
                vec![
                    (c0.clone(), log_n, flat_vals[0].clone()),
                    (c1.clone(), log_n, flat_vals[1].clone()),
                    (c2.clone(), log_n, flat_vals[2].clone()),
                ],
                zeta_v,
                &proof,
                &mut tv,
            )
            .unwrap();
        }
    }

    #[test]
    fn tampered_opened_value_rejected() {
        let pcs = new_pcs(B16, [7; 32]);
        let n: usize = 1 << 10;
        let log_n = 10;
        let r0 = commit_evals(&rand_col(n, 1));
        let (c0, pd0) = commit_round(&pcs, &[&r0]).unwrap();
        let mut tp = new_challenger();
        tp.observe(c0.clone());
        let zeta: K = tp.sample_algebra_element();
        let (opened, proof) = open_rounds(&pcs, &[&pd0], zeta, &mut tp).unwrap();
        let mut flat = opened
            .into_iter()
            .next()
            .unwrap()
            .into_iter()
            .next()
            .unwrap()
            .into_iter()
            .next()
            .unwrap();
        // Tamper
        flat[0] += K::ONE;
        let mut tv = new_challenger();
        tv.observe(c0.clone());
        let zeta_v: K = tv.sample_algebra_element();
        assert!(
            verify_rounds(
                &pcs,
                vec![(c0.clone(), log_n, flat)],
                zeta_v,
                &proof,
                &mut tv
            )
            .is_err()
        );
    }
}
