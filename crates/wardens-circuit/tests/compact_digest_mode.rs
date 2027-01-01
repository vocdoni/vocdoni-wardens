//! The vendored `from_airs_and_degrees_with_digest`: the prover keeps the preprocessed LDE, the
//! verifier skips `commit_preprocessing`, and the transcript absorbs a caller-supplied digest in
//! place of the PCS preprocessed commitment. Compact openings always evaluate the public traces
//! on the verifier's side, so the digest is the only thing that binds them.
//!
//! `toy` is `pub(crate) mod toy` behind `cfg(test)` in the crate, so the integration test
//! defines its own minimal preprocessed AIR here.

use blake3::Hasher;
use p3_air::{Air, BaseAir, WindowAccess};
use p3_field::{Field, PrimeCharacteristicRing, PrimeField64};
use p3_lookup::InteractionBuilder;
use p3_matrix::dense::RowMajorMatrix;
use wardens_circuit::config::{MIN_TABLE_HEIGHT, ProverConfig, PublicConfig, Val};
use wardens_circuit::stark::{self, StarkError};

/// Two preprocessed columns at height `MIN_TABLE_HEIGHT` and one main column asserted equal to
/// the first preprocessed column. Column 1 is read by no constraint, so altering it cannot break
/// the algebra; only the digest binds it.
#[derive(Clone, Debug)]
struct Preproc2 {
    preprocessed: RowMajorMatrix<Val>,
}

impl Preproc2 {
    fn new(col1_value: u64) -> Self {
        let mut values = Vec::with_capacity(MIN_TABLE_HEIGHT * 2);
        for r in 0..MIN_TABLE_HEIGHT {
            values.push(Val::from_u64(r as u64));
            values.push(Val::from_u64(col1_value));
        }
        Self {
            preprocessed: RowMajorMatrix::new(values, 2),
        }
    }

    fn main_trace(&self) -> RowMajorMatrix<Val> {
        let col: Vec<Val> = (0..MIN_TABLE_HEIGHT as u64).map(Val::from_u64).collect();
        RowMajorMatrix::new_col(col)
    }

    /// The preimage of F2 item 3 at one instance: `0 LE || width LE || height LE || cells LE`
    /// over the preprocessed trace, row-major; 32-byte Blake3 output under the crate-local
    /// domain.
    fn digest(&self) -> [u8; 32] {
        let m = &self.preprocessed;
        let mut h = Hasher::new_derive_key("vocdoni-wardens aggregate v1 preprocessed");
        h.update(&0u64.to_le_bytes());
        h.update(&(m.width as u64).to_le_bytes());
        h.update(&((m.values.len() / m.width) as u64).to_le_bytes());
        for v in &m.values {
            h.update(&v.as_canonical_u64().to_le_bytes());
        }
        *h.finalize().as_bytes()
    }
}

impl<F: Field> BaseAir<F> for Preproc2 {
    fn width(&self) -> usize {
        1
    }

    fn preprocessed_trace(&self) -> Option<RowMajorMatrix<F>> {
        Some(RowMajorMatrix::new(
            self.preprocessed
                .values
                .iter()
                .map(|v| F::from_u64(v.as_canonical_u64()))
                .collect(),
            2,
        ))
    }

    fn preprocessed_width(&self) -> usize {
        2
    }
}

impl<AB: InteractionBuilder> Air<AB> for Preproc2
where
    AB::F: Field,
{
    fn eval(&self, builder: &mut AB) {
        // Read preprocessed column 0 and main column 0 only; column 1 is dead.
        let main = builder.main().current_slice()[0];
        let pre = builder.preprocessed().current_slice()[0];
        builder.assert_eq(main, pre);
    }
}

fn prove_once(air: &Preproc2, digest: [u8; 32]) -> Vec<u8> {
    let heights = [MIN_TABLE_HEIGHT];
    let airs = [air.clone()];
    let pd = stark::setup_with_digest(&PublicConfig::new(), &airs, &heights, &[0], digest, true)
        .expect("prover setup");
    let cfg = ProverConfig::from_os().expect("prover config");
    let traces = [air.main_trace()];
    let proof = stark::prove(&cfg, &pd, &airs, &traces, &[vec![]]).expect("prove");
    postcard::to_allocvec(&proof).expect("encode")
}

fn verify_with(air: &Preproc2, digest: [u8; 32], proof_bytes: &[u8]) -> Result<(), StarkError> {
    let heights = [MIN_TABLE_HEIGHT];
    let airs = [air.clone()];
    let vd = stark::setup_with_digest(&PublicConfig::new(), &airs, &heights, &[0], digest, false)?;
    let proof = postcard::from_bytes(proof_bytes).map_err(|e| StarkError::Verify(e.to_string()))?;
    stark::verify(
        &PublicConfig::new(),
        &vd.common,
        &airs,
        &heights,
        &proof,
        &[vec![]],
    )
}

#[test]
fn accepts_same_preprocessed() {
    let air = Preproc2::new(0);
    let digest = air.digest();
    let proof = prove_once(&air, digest);
    verify_with(&air, digest, &proof).expect("verifier on the same trace accepts");
}

#[test]
fn refuses_different_preprocessed() {
    // The verifier holds a preprocessed trace whose constrained column 0 is off in one row; its
    // own digest differs, so the transcript diverges on the first challenge.
    let prover_air = Preproc2::new(0);
    let prover_digest = prover_air.digest();
    let proof = prove_once(&prover_air, prover_digest);

    let mut verifier_air = prover_air.clone();
    verifier_air.preprocessed.values[0] += Val::ONE;
    let verifier_digest = verifier_air.digest();
    assert_ne!(prover_digest, verifier_digest);
    let res = verify_with(&verifier_air, verifier_digest, &proof);
    assert!(matches!(res, Err(StarkError::Verify(_))), "{res:?}");
}

#[test]
fn refuses_same_trace_other_digest() {
    // Same preprocessed trace on both sides, but the verifier's digest is flipped by one bit:
    // the digest alone binds the statement to the transcript.
    let air = Preproc2::new(0);
    let prover_digest = air.digest();
    let proof = prove_once(&air, prover_digest);
    let mut bad_digest = prover_digest;
    bad_digest[0] ^= 1;
    let res = verify_with(&air, bad_digest, &proof);
    assert!(matches!(res, Err(StarkError::Verify(_))), "{res:?}");
}

#[test]
fn kill_digest_binding() {
    // Prover holds column 1 = 0. Verifier holds column 1 = 1 (no constraint reads it). Verifier
    // uses the prover's digest rather than its own: transcript and algebra match, so the proof
    // verifies. This shows `refuses_different_preprocessed` fails because of the digest, not
    // because of a coincidental algebraic divergence.
    let prover_air = Preproc2::new(0);
    let prover_digest = prover_air.digest();
    let proof = prove_once(&prover_air, prover_digest);

    let verifier_air = Preproc2::new(1);
    assert_ne!(prover_digest, verifier_air.digest());
    verify_with(&verifier_air, prover_digest, &proof)
        .expect("verifier evaluates a dead column and accepts");
}

#[test]
fn b7_setup_is_unchanged() {
    // Non-digest `setup` stays on its own code path: compact is on (ballot config), no digest
    // mode is attached, and the preprocessed commitment is a non-empty Merkle cap absorbed in
    // the transcript. `tests/validator.rs::legacy::the_b7c7_fixture_verifies_under_its_own_suite_only`
    // pins the byte-identical behaviour on the deployed ballot batch through its committed proof.
    assert!(PublicConfig::new().compact());
    let air = Preproc2::new(0);
    let airs = [air.clone()];
    let heights = [MIN_TABLE_HEIGHT];
    let pd = stark::setup(&PublicConfig::new(), &airs, &heights).expect("legacy setup");
    let preprocessed = pd
        .common
        .preprocessed
        .as_ref()
        .expect("preprocessed present");
    assert!(!preprocessed.commitment.roots().is_empty());
    // Under the ballot config the setup enables compact openings without a digest; digest mode
    // is only reached through `setup_with_digest`.
    assert!(pd.common.compact.is_some());
    // A proof under the legacy path still proves and verifies against the same setup.
    let cfg = ProverConfig::from_os().unwrap();
    let traces = [air.main_trace()];
    let proof = stark::prove(&cfg, &pd, &airs, &traces, &[vec![]]).unwrap();
    let vd = stark::setup(&PublicConfig::new(), &airs, &heights).unwrap();
    stark::verify(
        &PublicConfig::new(),
        &vd.common,
        &airs,
        &heights,
        &proof,
        &[vec![]],
    )
    .unwrap();
}
