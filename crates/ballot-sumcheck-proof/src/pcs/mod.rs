//! Polynomial commitment interface used by the sumcheck proof (STATEMENT.md "PCS backends").
//!
//! A backend commits base-field vectors `v ∈ F^N` and later opens every committed column of
//! every round at one [`Point`]: either the Möbius value `P_v(ζ) = ṽ(ζ, ζ², …, ζ^{2^{n−1}})`
//! of a univariate point `ζ ∈ K` (STATEMENT.md "Conventions"), or the multilinear value
//! `ṽ(r)` of a point `r ∈ K^n`. The univariate FRI backend serves the first form only; the
//! multilinear backend (WHIR) serves both, since the Möbius value is the multilinear value at
//! `(ζ^{2^j})_j`. The prover, verifier and wire format never name a backend; they pick the
//! binding path from `Pcs::MULTILINEAR`.
//!
//! Every backend hashes with the shared `MerkleTreeHidingMmcs` (salted leaves) and draws its
//! challenges from the caller's `Challenger`, after the caller has absorbed every commitment
//! and sampled the point.

use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::config::{Backend, Challenger, Commitment, Profile};
use crate::field::{F, K};

pub mod fri;
pub mod merkle;
pub mod whir;

/// Where the committed columns are opened (module doc).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Point {
    /// `P_v(ζ) = ṽ(ζ, ζ², …)`.
    Mobius(K),
    /// `ṽ(r)` with `r ∈ K^n`.
    Multilinear(Vec<K>),
}

impl Point {
    /// The univariate point, if this is one.
    pub fn mobius(&self) -> Option<K> {
        match self {
            Point::Mobius(z) => Some(*z),
            Point::Multilinear(_) => None,
        }
    }

    /// The multilinear point in `n` variables: `(ζ^{2^j})_j` for a Möbius point, `r` itself
    /// when it has `n` coordinates.
    pub fn coords(&self, n: usize) -> Option<Vec<K>> {
        match self {
            Point::Mobius(z) => Some(pow_point(*z, n)),
            Point::Multilinear(r) => (r.len() == n).then(|| r.clone()),
        }
    }
}

/// One PCS backend. `commit` takes hypercube vectors (one per column, each `N = 2^n` long,
/// all of one length within a round); `open` and `verify` handle every round at once so a
/// single batched opening covers all columns.
pub trait Pcs: Sized {
    /// The backend a profile must name (`Profile::backend`) to be used with this type.
    const BACKEND: Backend;
    /// Whether `open` accepts `Point::Multilinear`; selects the prover's binding path.
    const MULTILINEAR: bool;
    /// Prover-side state of one committed round.
    type ProverData;
    /// The opening carried on the wire inside `wire::Proof`.
    type Proof: Clone + Serialize + DeserializeOwned;

    /// Builds the backend for `profile`; `seed` feeds the Merkle salts.
    fn new(profile: Profile, seed: [u8; 32]) -> Self;

    /// Commits one round of columns.
    fn commit(&self, columns: &[&[F]]) -> Result<(Commitment, Self::ProverData), PcsError>;

    /// Opens every column of every round at `point`. Returns the opened values per round (in
    /// column order) and the proof. Draws challenges from `ch` only after the caller has
    /// absorbed the point's preimage.
    fn open(
        &self,
        rounds: &[&Self::ProverData],
        point: &Point,
        ch: &mut Challenger,
    ) -> Result<(Vec<Vec<K>>, Self::Proof), PcsError>;

    /// Verifies `proof` against `rounds = [(commitment, claimed values)]`, all of height
    /// `2^log_n`, at `point`; replays the same challenge draws as `open`.
    fn verify(
        &self,
        rounds: &[(Commitment, Vec<K>)],
        log_n: usize,
        point: &Point,
        proof: &Self::Proof,
        ch: &mut Challenger,
    ) -> Result<(), PcsError>;
}

/// Why a PCS call failed. `Verify` carries the stage that refused, for tests and logs only:
/// the verifier maps every variant to one rejection.
#[derive(Debug, thiserror::Error)]
pub enum PcsError {
    #[error("empty round")]
    EmptyRound,
    #[error("input column shape mismatch")]
    Shape,
    #[error("profile names {expected:?}, backend is {got:?}")]
    Backend { expected: Backend, got: Backend },
    #[error("the backend opens univariate points only")]
    Unsupported,
    #[error("PCS commit failed")]
    Commit,
    #[error("PCS open failed")]
    Open,
    #[error("PCS verify failed: {0}")]
    Verify(&'static str),
}

/// The shared column shape check: non-empty, all of one power-of-two length.
pub(crate) fn column_shape(columns: &[&[F]]) -> Result<(usize, usize), PcsError> {
    if columns.is_empty() {
        return Err(PcsError::EmptyRound);
    }
    let n = columns.first().map(|c| c.len()).unwrap_or(0);
    let log_n = n.trailing_zeros() as usize;
    if n == 0 || n != (1usize << log_n) || columns.iter().any(|c| c.len() != n) {
        return Err(PcsError::Shape);
    }
    Ok((n, log_n))
}

/// `(ζ, ζ², ζ⁴, …)` with `n` entries: the multilinear point at which `ṽ` equals `P_v(ζ)`.
pub fn pow_point(zeta: K, n: usize) -> Vec<K> {
    let mut out = Vec::with_capacity(n);
    let mut z = zeta;
    for _ in 0..n {
        out.push(z);
        z = z * z;
    }
    out
}

/// Stand-in backend for the wire unit tests: its proof is an opaque byte vector and every
/// call fails, so the tests exercise only the envelope.
#[cfg(test)]
pub mod testing {
    use p3_challenger::{CanObserve, FieldChallenger};
    use p3_field::PrimeCharacteristicRing;
    use rand::SeedableRng;
    use rand::rngs::StdRng;

    use super::*;
    use crate::mle::evaluate_f_at_k;
    use crate::pcs::fri::new_challenger;

    pub struct BytesPcs;

    impl Pcs for BytesPcs {
        const BACKEND: Backend = Backend::Fri;
        const MULTILINEAR: bool = false;
        type ProverData = ();
        type Proof = Vec<u8>;

        fn new(_profile: Profile, _seed: [u8; 32]) -> Self {
            Self
        }

        fn commit(&self, _columns: &[&[F]]) -> Result<(Commitment, ()), PcsError> {
            Err(PcsError::Commit)
        }

        fn open(
            &self,
            _rounds: &[&()],
            _point: &Point,
            _ch: &mut Challenger,
        ) -> Result<(Vec<Vec<K>>, Vec<u8>), PcsError> {
            Err(PcsError::Open)
        }

        fn verify(
            &self,
            _rounds: &[(Commitment, Vec<K>)],
            _log_n: usize,
            _point: &Point,
            _proof: &Vec<u8>,
            _ch: &mut Challenger,
        ) -> Result<(), PcsError> {
            Err(PcsError::Verify("stand-in"))
        }
    }

    /// Random base-field column of length `n` seeded by `seed`.
    pub(crate) fn rand_col(n: usize, seed: u64) -> Vec<F> {
        use rand::RngExt;
        let mut rng = StdRng::seed_from_u64(seed);
        (0..n)
            .map(|_| F::from_u64(rng.random::<u64>() % 0xFFFF_FFFF_0000_0001))
            .collect()
    }

    /// Rounds, point and proof of one [`roundtrip`].
    pub(crate) type Roundtrip<P> = (Vec<(Commitment, Vec<K>)>, Point, <P as Pcs>::Proof);

    /// Three rounds of (3, 2, 6) columns at `N = 2^log_n`, opened and verified with fresh
    /// transcripts; returns the proof and the claimed values for tamper tests.
    pub(crate) fn roundtrip<P: Pcs>(profile: Profile, log_n: usize, seed: u64) -> Roundtrip<P> {
        roundtrip_at::<P>(profile, log_n, seed, false)
    }

    /// A Möbius point, or a uniformly random multilinear point when `multilinear` (the
    /// collapse path of `Prover<P>`), drawn from the transcript.
    pub(crate) fn sample_point(ch: &mut Challenger, log_n: usize, multilinear: bool) -> Point {
        if multilinear {
            Point::Multilinear((0..log_n).map(|_| ch.sample_algebra_element()).collect())
        } else {
            Point::Mobius(ch.sample_algebra_element())
        }
    }

    /// [`roundtrip`] at either kind of point; the verifier must accept and the claimed
    /// values are checked against the Möbius / multilinear values.
    pub(crate) fn roundtrip_at<P: Pcs>(
        profile: Profile,
        log_n: usize,
        seed: u64,
        multilinear: bool,
    ) -> Roundtrip<P> {
        let (rt, res) = attempt::<P>(profile, log_n, seed, multilinear);
        res.unwrap();
        let (rounds, point, _) = &rt;
        let n = 1usize << log_n;
        for (ri, (_, vals)) in rounds.iter().enumerate() {
            for (c, v) in vals.iter().enumerate() {
                let col = rand_col(n, seed * 100 + (ri * 10 + c) as u64);
                let z = point.coords(log_n).unwrap();
                assert_eq!(*v, evaluate_f_at_k(&col, &z));
            }
        }
        rt
    }

    /// Commits three rounds of (3, 2, 6) columns, opens and verifies with fresh
    /// transcripts; returns the proof and the verifier's result (for the tamper tests).
    pub(crate) fn attempt<P: Pcs>(
        profile: Profile,
        log_n: usize,
        seed: u64,
        multilinear: bool,
    ) -> (Roundtrip<P>, Result<(), PcsError>) {
        let n = 1usize << log_n;
        let pcs = P::new(profile, [seed as u8; 32]);
        let widths = [3usize, 2, 6];
        let mut tp = new_challenger();
        tp.observe(F::from_u64(u64::from(profile.version)));
        let mut data = Vec::new();
        let mut roots = Vec::new();
        for (ri, w) in widths.iter().enumerate() {
            let cols: Vec<Vec<F>> = (0..*w)
                .map(|c| rand_col(n, seed * 100 + (ri * 10 + c) as u64))
                .collect();
            let refs: Vec<&[F]> = cols.iter().map(Vec::as_slice).collect();
            let (root, pd) = pcs.commit(&refs).unwrap();
            tp.observe(root.clone());
            roots.push(root);
            data.push(pd);
        }
        let point = sample_point(&mut tp, log_n, multilinear);
        let refs: Vec<&P::ProverData> = data.iter().collect();
        let (opened, proof) = pcs.open(&refs, &point, &mut tp).unwrap();

        let mut tv = new_challenger();
        tv.observe(F::from_u64(u64::from(profile.version)));
        for r in &roots {
            tv.observe(r.clone());
        }
        let point_v = sample_point(&mut tv, log_n, multilinear);
        assert_eq!(point, point_v);
        let rounds: Vec<(Commitment, Vec<K>)> = roots.into_iter().zip(opened).collect();
        let res = pcs.verify(&rounds, log_n, &point_v, &proof, &mut tv);
        ((rounds, point, proof), res)
    }

    /// Verifies `proof` against `rounds` with a fresh transcript.
    pub(crate) fn verify_with<P: Pcs>(
        profile: Profile,
        log_n: usize,
        rounds: &[(Commitment, Vec<K>)],
        point: &Point,
        proof: &P::Proof,
    ) -> Result<(), PcsError> {
        let pcs = P::new(profile, [9; 32]);
        let mut tv = new_challenger();
        tv.observe(F::from_u64(u64::from(profile.version)));
        for (r, _) in rounds {
            tv.observe(r.clone());
        }
        let _ = sample_point(&mut tv, log_n, matches!(point, Point::Multilinear(_)));
        pcs.verify(rounds, log_n, point, proof, &mut tv)
    }
}
