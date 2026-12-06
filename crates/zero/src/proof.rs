//! The zero-sharing protocol: `prove_zero` (the dealer) and `verify_zero` (anyone). The verifier
//! builds every table and public value from the package bytes and the election side alone.

use std::panic::{AssertUnwindSafe, catch_unwind};

use circuit::blind::{RING_MAIN, RingValues, ring_hides};
use circuit::config::{Config, ConfigError, LOG_BLOWUP, ProverConfig, PublicConfig};
use circuit::stark::{self, StarkError};
use circuit::tables::keccak::{KeccakTable, fill_keccak};
use p3_batch_stark::{BatchProof, CommonData, ProverData};
use p3_field::PrimeCharacteristicRing;
use p3_matrix::dense::RowMajorMatrix;
use zeroize::Zeroizing;

use crate::Val;
use crate::air::{ZeroAir, fill_zero, public_values};
use crate::native::{NativeError, ZeroParams, ZeroPublic, ZeroWitness, check_zero, schedule};
use crate::table::{ZeroTable, fill_ring};

/// `0x73` for P8, `0x74` for P16: never a ballot, tally or complaint version.
pub const ZERO_PROOF_VERSION: u8 = 0x70 | LOG_BLOWUP as u8;
/// A zero proof is about 0.7 MB at P16 and 1.0 MB at P8 (README §Measurements).
pub const MAX_ZERO_PROOF_BYTES: usize = 2 << 20;
/// Proofs drawn before giving up on a base-field LogUp `beta` (circuit STATEMENT.md §BLIND).
const PROVE_ATTEMPTS: usize = 3;

#[derive(Debug, thiserror::Error)]
pub enum ZeroError {
    #[error(transparent)]
    Native(#[from] NativeError),
    #[error(transparent)]
    Stark(#[from] StarkError),
    #[error(transparent)]
    Config(#[from] ConfigError),
    #[error("proof encoding: {0}")]
    Postcard(postcard::Error),
    #[error("proof bytes: {0}")]
    Wire(&'static str),
    #[error("lookup challenge in the base field: the blind ring would not hide the terminals")]
    BaseFieldChallenge,
    #[error("the verifier panicked")]
    Panic,
}

/// The ballot circuit's profile: a zero proof is smaller than a ballot proof.
pub fn public_config() -> PublicConfig {
    PublicConfig::new()
}

/// The tables, heights and public values of a zero proof, from its public side alone.
pub struct Statement {
    pub tables: Vec<ZeroTable>,
    pub heights: Vec<usize>,
    pub pvs: Vec<Vec<Val>>,
}

impl Statement {
    pub fn new(params: &ZeroParams, p: &ZeroPublic) -> Result<Self, ZeroError> {
        let air = ZeroAir::new(params)?;
        let (nu, lanes) = (usize::from(params.nu), usize::from(params.lanes));
        if p.e.len() != nu * lanes || p.h.len() != nu {
            return Err(NativeError::Shape.into());
        }
        let keccak = KeccakTable::with_perms(air.perms()).map_err(|_| NativeError::Params)?;
        let tables = vec![ZeroTable::Zero(air), ZeroTable::Keccak(keccak)];
        let heights = tables.iter().map(ZeroTable::height).collect();
        Ok(Self {
            tables,
            heights,
            pvs: vec![public_values(p), vec![]],
        })
    }

    pub fn zero(&self) -> &ZeroAir {
        match &self.tables[0] {
            ZeroTable::Zero(a) => a,
            ZeroTable::Keccak(_) => unreachable!("instance 0 is T_zero"),
        }
    }

    /// Full-width traces of both tables (ring columns zero); `coeffs[l]` includes `a[l][0]`.
    pub fn traces(
        &self,
        sched: &[ballot::shake_ref::ShakePerm],
        coeffs: &[Vec<u64>],
    ) -> Vec<RowMajorMatrix<Val>> {
        let inputs: Zeroizing<Vec<[u64; 25]>> =
            Zeroizing::new(sched.iter().map(|s| s.input).collect());
        vec![
            fill_zero(self.zero(), sched, coeffs, RING_MAIN),
            fill_keccak(&inputs, self.heights[1]),
        ]
    }

    pub fn setup(&self) -> Result<ProverData<Config>, ZeroError> {
        Ok(stark::setup(&public_config(), &self.tables, &self.heights)?)
    }

    /// Proves `traces` with fresh ring pairs and salts; no native check. A proof whose LogUp
    /// `beta` lies in `F_p` is discarded (§BLIND).
    pub fn prove(
        &self,
        pd: &ProverData<Config>,
        traces: &mut [RowMajorMatrix<Val>],
    ) -> Result<BatchProof<Config>, ZeroError> {
        for _ in 0..PROVE_ATTEMPTS {
            fill_ring(
                &self.tables,
                traces,
                &RingValues::from_os(self.tables.len())?,
            );
            let proof = stark::prove(
                &ProverConfig::from_os()?,
                pd,
                &self.tables,
                traces,
                &self.pvs,
            )?;
            if ring_hides(&self.tables, &self.pvs, &proof, &pd.common) {
                return Ok(proof);
            }
        }
        Err(ZeroError::BaseFieldChallenge)
    }

    pub fn verify(
        &self,
        common: &CommonData<Config>,
        proof: &BatchProof<Config>,
    ) -> Result<(), ZeroError> {
        stark::verify(
            &public_config(),
            common,
            &self.tables,
            &self.heights,
            proof,
            &self.pvs,
        )?;
        if !ring_hides(&self.tables, &self.pvs, proof, common) {
            return Err(ZeroError::BaseFieldChallenge);
        }
        Ok(())
    }

    /// Conjectured and proven bits under the ballot profile.
    pub fn bits(&self) -> crate::security::Bits {
        crate::security::bits(self)
    }
}

/// Dealer `dealer`'s proof for its zero `package`: checks the relation natively, proves, and
/// verifies the proof before returning it.
pub fn prove_zero(
    params: &ZeroParams,
    dealer: u8,
    package: &[u8],
    w: &ZeroWitness,
) -> Result<Vec<u8>, ZeroError> {
    let p = ZeroPublic::from_package(params, dealer, package)?;
    check_zero(params, &p, w)?;
    let st = Statement::new(params, &p)?;
    let pd = st.setup()?;
    let sched = schedule(&p.ctx, &w.keys);
    let coeffs: Zeroizing<Vec<Vec<u64>>> = Zeroizing::new(
        (w.coeffs.iter())
            .map(|c| core::iter::once(0).chain(c.iter().copied()).collect())
            .collect(),
    );
    let mut traces = st.traces(&sched, &coeffs);
    drop(coeffs);
    let proof = st.prove(&pd, &mut traces);
    for t in &mut traces {
        t.values.fill(Val::ZERO);
    }
    let bytes = encode_proof(&proof?)?;
    st.verify(&pd.common, &decode_proof(&bytes)?)?;
    Ok(bytes)
}

/// Verifies untrusted `proof` bytes for dealer `dealer`'s zero `package`; never panics.
pub fn verify_zero(
    params: &ZeroParams,
    dealer: u8,
    package: &[u8],
    proof: &[u8],
) -> Result<(), ZeroError> {
    catch_unwind(AssertUnwindSafe(|| {
        let p = ZeroPublic::from_package(params, dealer, package)?;
        verify_public(params, &p, proof)
    }))
    .unwrap_or(Err(ZeroError::Panic))
}

pub(crate) fn verify_public(
    params: &ZeroParams,
    p: &ZeroPublic,
    proof: &[u8],
) -> Result<(), ZeroError> {
    let proof = decode_proof(proof)?;
    let st = Statement::new(params, p)?;
    let vd = st.setup()?;
    st.verify(&vd.common, &proof)
}

/// `ZERO_PROOF_VERSION || postcard(proof)`.
pub fn encode_proof(p: &BatchProof<Config>) -> Result<Vec<u8>, ZeroError> {
    let mut out = vec![ZERO_PROOF_VERSION];
    out.extend_from_slice(&postcard::to_allocvec(p).map_err(ZeroError::Postcard)?);
    if out.len() > MAX_ZERO_PROOF_BYTES {
        return Err(ZeroError::Wire("over the size cap"));
    }
    Ok(out)
}

/// Strict decoding: size cap first, then the version, no trailing bytes, the proof's own
/// encoding.
pub fn decode_proof(bytes: &[u8]) -> Result<BatchProof<Config>, ZeroError> {
    if bytes.len() > MAX_ZERO_PROOF_BYTES {
        return Err(ZeroError::Wire("over the size cap"));
    }
    match bytes.split_first() {
        Some((&ZERO_PROOF_VERSION, body)) => {
            let (proof, rest) = postcard::take_from_bytes(body).map_err(ZeroError::Postcard)?;
            if !rest.is_empty() {
                return Err(ZeroError::Wire("trailing bytes"));
            }
            let proof: BatchProof<Config> = proof;
            if postcard::serialize_with_flavor(&proof, circuit::wire::Exact::new(body)) != Ok(true)
            {
                return Err(ZeroError::Wire("non-canonical encoding"));
            }
            Ok(proof)
        }
        Some(_) => Err(ZeroError::Wire("unsupported version")),
        None => Err(ZeroError::Wire("empty")),
    }
}
