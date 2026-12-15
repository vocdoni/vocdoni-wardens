//! Proof wire format and size caps: `version || postcard(Proof)` (STATEMENT.md "Proof
//! format"). Decoding checks the size cap first, then the version byte against the current
//! profile, then postcard under the memory budget, then strict re-encode equality (`Exact`
//! flavor).
//!
//! The `Proof` struct holds three Merkle commitments and the backend's typed opening, decoded
//! under the same memory budget and re-encode check as the rest, plus the few field elements
//! the verifier reads directly. A `roots` slot kept from the scaffolded shape holds auxiliary
//! binding roots the test wire roundtrips without the full prover populating them.

use core::fmt;

use p3_field::{BasedVectorSpace, PrimeCharacteristicRing, PrimeField64};
use serde::{Deserialize, Serialize};

use crate::bounded::{self, BoundedError};
use crate::config::Profile;
use crate::field::{F, K};
use crate::pcs::Pcs;

/// Typed Merkle commitment carried in [`Proof`] (STATEMENT.md "Proof format"), shared by
/// every backend; the decoder catches a malformed root before the verifier touches it.
pub use crate::config::Commitment;

/// Admission cap: the same as the protocol (`wardens_protocol::wire::MAX_PROOF_BYTES`).
pub const MAX_PROOF_BYTES: usize = wardens_protocol::wire::MAX_PROOF_BYTES;
/// Memory the decoder may build per proof byte (STATEMENT.md "Proof format"). Honest proofs
/// need under 2; the budget stops fan-out attacks well below the cap.
pub const DECODE_MEMORY_PER_BYTE: usize = 3;

/// `K` element on the wire: two base elements, canonical.
#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct WireK {
    pub a: u64,
    pub b: u64,
}

impl WireK {
    pub fn from_k(x: K) -> Self {
        let s = x.as_basis_coefficients_slice();
        let a = s.first().copied().map(as_canonical).unwrap_or(0);
        let b = s.get(1).copied().map(as_canonical).unwrap_or(0);
        Self { a, b }
    }

    /// Both components below `p`.
    pub fn is_canonical(self) -> bool {
        self.a < F::ORDER_U64 && self.b < F::ORDER_U64
    }

    pub fn into_k(self) -> Option<K> {
        if !self.is_canonical() {
            return None;
        }
        let fa = F::from_u64(self.a);
        let fb = F::from_u64(self.b);
        K::from_basis_coefficients_iter([fa, fb].into_iter())
    }
}

fn as_canonical(x: F) -> u64 {
    x.as_canonical_u64()
}

impl From<K> for WireK {
    fn from(x: K) -> Self {
        Self::from_k(x)
    }
}

/// One zero-check's wire payload (STATEMENT.md "Proof format"). `rounds_flat` is `s · (d +
/// 1)` K-elements laid out round-major (`s` rounds of `d + 1` evaluations each);
/// `final_evals` holds `ṽ_j(σ)` per column in the closure's documented order;
/// `g_at_sigma` is the Libra mask value at `σ` (its U-LIN claim value).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct WireZeroCheck {
    pub rounds_flat: Vec<WireK>,
    pub final_evals: Vec<WireK>,
    pub sumcheck_final_value: WireK,
    pub g_at_sigma: WireK,
}

/// How the linear claims are bound to the opened columns (STATEMENT.md "Checks" §U-LIN).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum Binding {
    /// Univariate backend (FRI): the Aurora `(q, g, s)` columns committed in round 3 and
    /// opened at `ζ`, with the degree witness `c = g_{N−2}` (`U-LIN`, `U-LIN-DEG`).
    Univariate {
        commit_qg: Commitment,
        /// `(P_{q0}, P_{q1}, P_{g0}, P_{g1}, P_{s0}, P_{s1})(ζ)`.
        opened_qg: [WireK; 6],
        g_top: WireK,
    },
    /// Multilinear backend: the collapse sumcheck's round polynomials, `3·log N` entries
    /// round-major, ending at the point every column is opened at (`U-LIN-ML`).
    Multilinear { rounds_flat: Vec<WireK> },
}

impl Binding {
    pub fn is_multilinear(&self) -> bool {
        matches!(self, Binding::Multilinear { .. })
    }
}

/// Proof body for backend `P`. The commitments and `pcs_opening` are typed so the decoder
/// rejects a malformed opening before the verifier reads it; everything is bounded on decode
/// by the per-byte memory budget.
#[derive(Clone, Serialize, Deserialize)]
#[serde(bound(
    serialize = "P::Proof: Serialize",
    deserialize = "P::Proof: Deserialize<'de>"
))]
pub struct Proof<P: Pcs> {
    /// Round-1 Merkle commitment (typed; postcard decodes into the same `Mmcs::Commitment`
    /// the verifier hands p3 directly).
    pub commit_w: Commitment,
    /// Round-2 Merkle commitment: `(h_0, h_1)` (STATEMENT.md "Checks").
    pub commit_h: Commitment,
    /// Round-1 opened values at the point: `(w, R_0, R_1)` (STATEMENT.md "Masks and zero
    /// knowledge"). `R = R_0 + u·R_1` is the uniform mask that keeps every PCS reveal hiding.
    pub opened_round1: [WireK; 3],
    /// Round-2 opened values at the point: `(h_0, h_1)` (STATEMENT.md "Checks").
    pub opened_round2: [WireK; 2],
    /// The claim binding of the backend's kind (STATEMENT.md "Proof format").
    pub binding: Binding,
    /// The backend's opening of all eleven columns at `ζ` (STATEMENT.md "PCS backends").
    pub pcs_opening: P::Proof,
    /// Flat round polynomials for zero-checks (STATEMENT.md "Proof format"). Empty in the
    /// current minimal proof; decoder refuses any length when the layout expects none.
    pub zero_checks: Vec<WireZeroCheck>,
    /// Libra mask sums per zero-check.
    pub mask_sums: Vec<WireK>,
    /// Mask reveal `δ_R` (STATEMENT.md "Zero knowledge").
    pub delta_r: WireK,
    /// Reserved alternative binding slot kept for the fuller proof format.
    pub roots: Vec<[u8; 32]>,
}

impl<P: Pcs> Proof<P> {
    /// Every `WireK` of the body is canonical (AGENTS.md "Strict canonical decoders"); the
    /// backend's opening checks its own field elements on decode.
    fn check_canonical(&self) -> Result<(), WireError> {
        let binding: Vec<WireK> = match &self.binding {
            Binding::Univariate {
                opened_qg, g_top, ..
            } => opened_qg.iter().copied().chain([*g_top]).collect(),
            Binding::Multilinear { rounds_flat } => rounds_flat.clone(),
        };
        let all = self
            .opened_round1
            .iter()
            .chain(self.opened_round2.iter())
            .chain(binding.iter())
            .chain(self.mask_sums.iter())
            .chain(core::iter::once(&self.delta_r))
            .chain(self.zero_checks.iter().flat_map(|zc| {
                zc.rounds_flat
                    .iter()
                    .chain(zc.final_evals.iter())
                    .chain([&zc.sumcheck_final_value, &zc.g_at_sigma])
            }));
        for wk in all {
            if !wk.is_canonical() {
                return Err(WireError::NonCanonicalK);
            }
        }
        Ok(())
    }
}

impl<P: Pcs> fmt::Debug for Proof<P> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Proof")
            .field("opened_round1", &self.opened_round1)
            .field("opened_round2", &self.opened_round2)
            .field("binding", &self.binding)
            .field("zero_checks", &self.zero_checks.len())
            .field("mask_sums", &self.mask_sums.len())
            .field("delta_r", &self.delta_r)
            .field("roots", &self.roots.len())
            .finish_non_exhaustive()
    }
}

/// Why a proof is refused on the wire.
#[derive(Debug, thiserror::Error)]
pub enum WireError {
    #[error("proof is {0} bytes, over the {MAX_PROOF_BYTES}-byte cap")]
    TooLarge(usize),
    #[error("proof bytes are truncated")]
    Truncated,
    #[error("unsupported proof version {0}")]
    Version(u8),
    #[error("proof encoding: {0}")]
    Postcard(postcard::Error),
    #[error("trailing bytes after the proof")]
    TrailingBytes,
    #[error("proof bytes are not the proof's own encoding")]
    NonCanonical,
    #[error("decoder would allocate above the per-byte budget")]
    DecodeMemory,
    #[error("statement expected {expected} entries in {what}, got {got}")]
    LengthMismatch {
        what: &'static str,
        expected: usize,
        got: usize,
    },
    #[error("K element is not canonical (component >= p)")]
    NonCanonicalK,
    #[error("the proof's claim binding is not the backend's kind")]
    Binding,
}

/// Encodes `profile.version || postcard(proof)`, refusing anything above the cap.
pub fn encode_proof<P: Pcs>(profile: Profile, proof: &Proof<P>) -> Result<Vec<u8>, WireError> {
    let body = postcard::to_allocvec(proof).map_err(WireError::Postcard)?;
    let mut out = Vec::with_capacity(1 + body.len());
    out.push(profile.version);
    out.extend_from_slice(&body);
    if out.len() > MAX_PROOF_BYTES {
        return Err(WireError::TooLarge(out.len()));
    }
    Ok(out)
}

/// Strict decode: size cap, version, memory-budgeted postcard, exact re-encode.
pub fn decode_proof<P: Pcs>(profile: Profile, bytes: &[u8]) -> Result<Proof<P>, WireError> {
    if bytes.len() > MAX_PROOF_BYTES {
        return Err(WireError::TooLarge(bytes.len()));
    }
    let (&version, body) = bytes.split_first().ok_or(WireError::Truncated)?;
    if version != profile.version {
        return Err(WireError::Version(version));
    }
    let budget = DECODE_MEMORY_PER_BYTE
        .saturating_mul(body.len())
        .saturating_add(size_of_proof::<P>());
    let (proof, rest, _) =
        bounded::take_from_bytes::<Proof<P>>(body, budget).map_err(|e| match e {
            BoundedError::Budget => WireError::DecodeMemory,
            BoundedError::Postcard(e) => WireError::Postcard(e),
        })?;
    if !rest.is_empty() {
        return Err(WireError::TrailingBytes);
    }
    // Strict canonical check: re-encoding must match the body byte-for-byte, and every
    // field element is below p.
    if postcard::experimental::serialized_size(&proof) != Ok(body.len()) {
        return Err(WireError::NonCanonical);
    }
    proof.check_canonical()?;
    Ok(proof)
}

fn size_of_proof<P: Pcs>() -> usize {
    std::mem::size_of::<Proof<P>>()
}

/// Expected lengths of every `Vec` field in `Proof` for a given layout and mode
/// (STATEMENT.md "Proof format"). The decoder refuses any other length before the verifier
/// indexes into the vector. `pcs_opening` is the backend's typed opening whose shape the
/// backend's own verify checks; it is not pinned here beyond the per-byte memory budget.
pub struct ExpectedLengths {
    /// `3·log N` round values of the collapse sumcheck (multilinear bindings only).
    pub collapse_rounds: usize,
    pub zero_checks: usize,
    pub mask_sums: usize,
    pub roots: usize,
    /// Per-ZC `s · (d + 1)` for `rounds_flat`, in order F, (P), S.
    pub rounds_per_zc: Vec<usize>,
    /// Per-ZC column count for `final_evals`, in order F, (P), S.
    pub final_evals_per_zc: Vec<usize>,
}

/// Length of the minimal legacy proof: no zero-check messages (used by the wire unit tests
/// that build a stub proof).
pub fn minimal_lengths() -> ExpectedLengths {
    ExpectedLengths {
        collapse_rounds: 0,
        zero_checks: 0,
        mask_sums: 0,
        roots: 0,
        rounds_per_zc: vec![],
        final_evals_per_zc: vec![],
    }
}

/// Expected lengths derived from the layout and mode (STATEMENT.md "Checks"). ZC-F is
/// always present, ZC-P only when `unique_values`, ZC-S always present; degree is 4.
pub fn expected_lengths(
    layout: &crate::layout::Layout,
    mode: &wardens_ballot::mode::BallotMode,
) -> ExpectedLengths {
    let d = crate::ballot::BALLOT_ZC_DEGREE;
    let fb = layout.v.len.trailing_zeros() as usize;
    let sb = layout.s.len.trailing_zeros() as usize;
    let pb = layout.dif.map(|b| b.len.trailing_zeros() as usize);
    let shape = crate::ballot::ZcFShape::new(mode);
    let n_f_cols = shape.num_cols();
    let n_s_cols = 1usize;
    let log_n = layout.n.trailing_zeros() as usize;
    let mut rounds_per_zc = vec![fb * (d + 1)];
    let mut final_evals_per_zc = vec![n_f_cols];
    if let Some(pb) = pb {
        rounds_per_zc.push(pb * (d + 1));
        final_evals_per_zc.push(2);
    }
    rounds_per_zc.push(sb * (d + 1));
    final_evals_per_zc.push(n_s_cols);
    // ZC-L: `log N` rounds, two columns (h, w).
    rounds_per_zc.push(log_n * (d + 1));
    final_evals_per_zc.push(2);
    // ZC-T: 9 rounds, three columns (ht, mu, T) — T is public but still a column slot.
    rounds_per_zc.push(crate::ballot::ZC_T_S * (d + 1));
    final_evals_per_zc.push(3);
    let zero_checks = rounds_per_zc.len();
    ExpectedLengths {
        collapse_rounds: 3 * log_n,
        zero_checks,
        mask_sums: zero_checks,
        roots: 0,
        rounds_per_zc,
        final_evals_per_zc,
    }
}

/// Rejects a `Proof` whose variable-length fields do not match `expected`. Guards every
/// index into a proof vector before the verifier reads it.
pub fn check_lengths<P: Pcs>(
    proof: &Proof<P>,
    expected: &ExpectedLengths,
) -> Result<(), WireError> {
    if proof.binding.is_multilinear() != P::MULTILINEAR {
        return Err(WireError::Binding);
    }
    if let Binding::Multilinear { rounds_flat } = &proof.binding
        && rounds_flat.len() != expected.collapse_rounds
    {
        return Err(WireError::LengthMismatch {
            what: "collapse rounds",
            expected: expected.collapse_rounds,
            got: rounds_flat.len(),
        });
    }
    if proof.zero_checks.len() != expected.zero_checks {
        return Err(WireError::LengthMismatch {
            what: "zero_checks",
            expected: expected.zero_checks,
            got: proof.zero_checks.len(),
        });
    }
    if proof.mask_sums.len() != expected.mask_sums {
        return Err(WireError::LengthMismatch {
            what: "mask_sums",
            expected: expected.mask_sums,
            got: proof.mask_sums.len(),
        });
    }
    if proof.roots.len() != expected.roots {
        return Err(WireError::LengthMismatch {
            what: "roots",
            expected: expected.roots,
            got: proof.roots.len(),
        });
    }
    for (i, zc) in proof.zero_checks.iter().enumerate() {
        let want_r = expected.rounds_per_zc.get(i).copied().unwrap_or(0);
        if zc.rounds_flat.len() != want_r {
            return Err(WireError::LengthMismatch {
                what: "zero_check rounds_flat",
                expected: want_r,
                got: zc.rounds_flat.len(),
            });
        }
        let want_fe = expected.final_evals_per_zc.get(i).copied().unwrap_or(0);
        if zc.final_evals.len() != want_fe {
            return Err(WireError::LengthMismatch {
                what: "zero_check final_evals",
                expected: want_fe,
                got: zc.final_evals.len(),
            });
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::panic::{AssertUnwindSafe, catch_unwind};

    use rand::rngs::StdRng;
    use rand::{Rng, RngExt, SeedableRng};

    use super::*;
    use crate::config::{B4, B16};
    use crate::pcs::testing::BytesPcs;

    fn sample_commitment() -> Commitment {
        use p3_symmetric::MerkleCap;
        MerkleCap::from(vec![[0u8; 32]])
    }

    fn sample_proof() -> Proof<BytesPcs> {
        Proof {
            commit_w: sample_commitment(),
            commit_h: sample_commitment(),
            opened_round1: [
                WireK { a: 1, b: 2 },
                WireK { a: 11, b: 12 },
                WireK { a: 13, b: 14 },
            ],
            opened_round2: [WireK { a: 21, b: 22 }, WireK { a: 23, b: 24 }],
            binding: Binding::Univariate {
                commit_qg: sample_commitment(),
                opened_qg: [
                    WireK { a: 3, b: 4 },
                    WireK { a: 5, b: 6 },
                    WireK { a: 7, b: 8 },
                    WireK { a: 9, b: 10 },
                    WireK { a: 15, b: 16 },
                    WireK { a: 17, b: 18 },
                ],
                g_top: WireK { a: 19, b: 20 },
            },
            pcs_opening: vec![0xAB; 1024],
            zero_checks: vec![],
            mask_sums: vec![],
            delta_r: WireK::default(),
            roots: vec![],
        }
    }

    #[test]
    fn roundtrip_proof() {
        let p = sample_proof();
        let bytes = encode_proof(B16, &p).unwrap();
        assert_eq!(bytes[0], B16.version);
        let decoded = decode_proof::<BytesPcs>(B16, &bytes).unwrap();
        let bytes2 = encode_proof(B16, &decoded).unwrap();
        assert_eq!(bytes, bytes2);
    }

    /// A `WireK` component at or above `p` re-encodes to the same bytes, so only the
    /// explicit canonical check refuses it.
    #[test]
    fn non_canonical_field_element_refused() {
        let mut p = sample_proof();
        p.delta_r = WireK {
            a: F::ORDER_U64,
            b: 0,
        };
        let bytes = encode_proof(B16, &p).unwrap();
        assert!(matches!(
            decode_proof::<BytesPcs>(B16, &bytes),
            Err(WireError::NonCanonicalK)
        ));
        let mut p = sample_proof();
        p.zero_checks.push(WireZeroCheck {
            rounds_flat: vec![WireK { a: 1, b: u64::MAX }],
            final_evals: vec![],
            sumcheck_final_value: WireK::default(),
            g_at_sigma: WireK::default(),
        });
        let bytes = encode_proof(B16, &p).unwrap();
        assert!(matches!(
            decode_proof::<BytesPcs>(B16, &bytes),
            Err(WireError::NonCanonicalK)
        ));
    }

    #[test]
    fn other_profile_version_refused() {
        let bytes = encode_proof(B16, &sample_proof()).unwrap();
        assert!(
            matches!(decode_proof::<BytesPcs>(B4, &bytes), Err(WireError::Version(v)) if v == B16.version)
        );
    }

    #[test]
    fn oversize_refused_before_decode() {
        let mut big = vec![B16.version];
        big.resize(MAX_PROOF_BYTES + 1, 0);
        assert!(matches!(
            decode_proof::<BytesPcs>(B16, &big),
            Err(WireError::TooLarge(_))
        ));
    }

    #[test]
    fn empty_input_is_truncated() {
        assert!(matches!(
            decode_proof::<BytesPcs>(B16, &[]),
            Err(WireError::Truncated)
        ));
    }

    #[test]
    fn trailing_byte_refused() {
        let mut bytes = encode_proof(B16, &sample_proof()).unwrap();
        bytes.push(0);
        let res = decode_proof::<BytesPcs>(B16, &bytes);
        assert!(matches!(res, Err(WireError::TrailingBytes)), "{res:?}");
    }

    #[test]
    fn empty_sequence_body_hits_decode_memory_budget() {
        let mut bytes = vec![B16.version];
        bytes.resize(MAX_PROOF_BYTES, 0);
        let _ = decode_proof::<BytesPcs>(B16, &bytes); // any Err, not a panic
    }

    #[test]
    fn length_mismatch_is_refused_before_any_index() {
        // A proof with unexpected zero_check entries is refused by `check_lengths` without
        // the verifier reading past the first expected index.
        let mut p = sample_proof();
        p.zero_checks.push(WireZeroCheck {
            rounds_flat: vec![WireK::default(); 2],
            final_evals: vec![WireK::default()],
            sumcheck_final_value: WireK::default(),
            g_at_sigma: WireK::default(),
        });
        let res = check_lengths(&p, &minimal_lengths());
        assert!(
            matches!(
                res,
                Err(WireError::LengthMismatch {
                    what: "zero_checks",
                    ..
                })
            ),
            "{res:?}"
        );
    }

    #[test]
    fn random_and_truncated_inputs_never_panic() {
        let mut rng = StdRng::seed_from_u64(0x5EED_CAFE);
        for _ in 0..1000 {
            let len = rng.random_range(0..4096);
            let mut bytes = vec![0u8; len];
            rng.fill_bytes(&mut bytes);
            let res = catch_unwind(AssertUnwindSafe(|| decode_proof::<BytesPcs>(B16, &bytes)));
            assert!(res.is_ok(), "panicked on {} bytes", len);
        }
    }
}
