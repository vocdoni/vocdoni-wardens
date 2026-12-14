//! Polynomial commitment interface used by the sumcheck proof (STATEMENT.md "PCS backends").
//!
//! A backend commits base-field vectors `v ∈ F^N` and later opens every committed column of
//! every round at one [`Point`]: either the Möbius value `P_v(ζ) = ṽ(ζ, ζ², …, ζ^{2^{n−1}})`
//! of a univariate point `ζ ∈ K` (STATEMENT.md "Conventions"), or the multilinear value
//! `ṽ(r)` of a point `r ∈ K^n`. The univariate FRI backend serves the first form only; the
//! multilinear backends (Basefold, Ligero, WHIR) serve both, since the Möbius value is the
//! multilinear value at `(ζ^{2^j})_j`. The prover, verifier and wire format never name a
//! backend; they pick the binding path from `Pcs::MULTILINEAR`.
//!
//! Every backend hashes with the shared `MerkleTreeHidingMmcs` (salted leaves) and draws its
//! challenges from the caller's `Challenger`, after the caller has absorbed every commitment
//! and sampled the point.

use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::config::{Backend, Challenger, Commitment, Profile};
use crate::field::{F, K};

pub mod basefold;
pub mod fri;
pub mod ligero;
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
    use super::*;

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
}
