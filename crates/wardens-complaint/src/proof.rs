//! The complaint protocol: `prove_complaint` (the warden) and `verify_complaint` (anyone). The
//! verifier builds every table, constant and preprocessed column from the public side alone
//! (`ek`, `ct`, `i`, ctx, `h`), never from the proof.

use std::panic::{AssertUnwindSafe, catch_unwind};

use circuit::blind::{RING_MAIN, RingValues, ring_hides};
use circuit::config::{Config, ConfigError, LOG_BLOWUP, ProverConfig, PublicConfig};
use circuit::stark::{self, StarkError};
use circuit::tables::keccak::{KeccakTable, fill_keccak};
use p3_batch_stark::{BatchProof, CommonData, ProverData};
use p3_field::PrimeCharacteristicRing;
use p3_matrix::dense::RowMajorMatrix;
use subtle::{Choice, ConstantTimeEq};
use wardens_crypto::KemSeed;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::Val;
use crate::cpoly::{CpolyAir, CpolyValues, fill_cpoly};
use crate::hash::{Absorbed, HashAir, HashValues, PERMS, fill_hash, perm_inputs};
use crate::native::{
    Ciphertext, KEY_PRFS, NativeError, PRF_CALLS, PRF_LEN, PublicKey, SLOTS, SecretKey, decaps,
    decrypt, g, g_keygen, prf, stream_h,
};
use crate::table::{CplTable, fill_ring};

/// Batch PoW of the complaint profile: one bit above the fewest that keep 100 conjectured bits,
/// as margin on the batch-combination term that binds at P16 (`complaint_keeps_100_bits`).
pub const COMPLAINT_BATCH_POW_BITS: usize = 1;
/// `0x63` for P8, `0x64` for P16: never a ballot (`0x04`, `0x14`) or tally (`0x5x`) version.
pub const COMPLAINT_PROOF_VERSION: u8 = 0x60 | LOG_BLOWUP as u8;
// The ballot rules digest names this version; P8 builds are not covered by it.
#[cfg(not(feature = "fri-p8"))]
const _: () = assert!(COMPLAINT_PROOF_VERSION == ballot::params::PROOF_SUITE[2]);
/// A complaint proof is about 1.25 MB at P16 and 1.8 MB at P8 (README §Measurements).
pub const MAX_COMPLAINT_PROOF_BYTES: usize = 4 << 20;
/// Proofs drawn before giving up on a base-field LogUp `beta` (circuit STATEMENT.md §BLIND).
const PROVE_ATTEMPTS: usize = 3;

#[derive(Debug, thiserror::Error)]
pub enum ComplaintError {
    #[error(transparent)]
    Native(#[from] NativeError),
    #[error("warden index 0")]
    Index,
    #[error("the warden can open this package: there is no complaint to prove")]
    Opens,
    #[error("the witness does not fit the statement's ranges")]
    Witness,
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

pub fn public_config() -> PublicConfig {
    PublicConfig::with_batch_pow::<COMPLAINT_BATCH_POW_BITS>()
}

/// The public side of one complaint, as the verifier rebuilds it from the trusted key set and
/// the logged package.
#[derive(Clone, Debug)]
pub struct Public {
    pub pk: PublicKey,
    pub ct: Ciphertext,
    pub index: u8,
    pub ctx: [u8; 32],
    pub h: [u8; 32],
}

impl Public {
    /// Refuses an `ek` failing the FIPS 203 checks, a ciphertext of the wrong length or index 0.
    pub fn new(
        ek: &[u8],
        ct: &[u8],
        index: u8,
        ctx: &[u8; 32],
        h: &[u8; 32],
    ) -> Result<Self, ComplaintError> {
        if index == 0 {
            return Err(ComplaintError::Index);
        }
        Ok(Self {
            pk: PublicKey::from_bytes(ek)?,
            ct: Ciphertext::from_bytes(ct)?,
            index,
            ctx: *ctx,
            h: *h,
        })
    }

    /// BLAKE3 of every public input under the `complaint-statement` tag.
    pub fn digest(&self) -> [u8; 32] {
        wardens_crypto::h(
            "complaint-statement",
            &[
                &[COMPLAINT_PROOF_VERSION],
                &self.pk.ek,
                &self.ct.bytes,
                &[self.index],
                &self.ctx,
                &self.h,
            ],
        )
    }

    pub(crate) fn hash_air(&self) -> HashAir {
        HashAir {
            rho: self.pk.rho,
            h_ek: self.pk.h_ek,
            index: self.index,
            ctx: self.ctx,
            h: self.h,
        }
    }
}

/// Every private value of a complaint: KeyGen's `d`, `σ`, then `m'`, `K'`, `r'` and the PRF
/// outputs of all CBD slots, computed unconditionally whatever the ciphertext.
#[derive(Zeroize, ZeroizeOnDrop)]
pub(crate) struct Witness {
    pub sk: SecretKey,
    pub sigma: [u8; 32],
    pub m: [u8; 32],
    pub kp: [u8; 32],
    pub rp: [u8; 32],
    pub prf: [[u8; PRF_LEN]; SLOTS],
}

impl Witness {
    /// Filled in place, so the secrets have one copy, wiped on drop.
    pub(crate) fn new(p: &Public, sk: SecretKey) -> Self {
        let mut w = Self {
            sk,
            sigma: [0; 32],
            m: [0; 32],
            kp: [0; 32],
            rp: [0; 32],
            prf: [[0; PRF_LEN]; SLOTS],
        };
        let kg = Zeroizing::new(g_keygen(&w.sk.d));
        w.sigma = kg.1;
        w.m = decrypt(&w.sk, &p.ct);
        let gm = Zeroizing::new(g(&w.m, &p.pk.h_ek));
        (w.kp, w.rp) = *gm;
        for (n, out) in w.prf.iter_mut().enumerate() {
            *out = if n < PRF_CALLS {
                prf(&w.rp, n as u8)
            } else {
                prf(&w.sigma, (n - PRF_CALLS) as u8)
            };
        }
        w
    }

    /// The values both private tables are filled from.
    pub(crate) fn values(&self, p: &Public) -> (Box<CpolyValues>, HashValues) {
        let air = p.hash_air();
        let abs = Absorbed {
            d: &self.sk.d,
            sigma: &self.sigma,
            m: &self.m,
            r: &self.rp,
            k: &self.kp,
        };
        let hv = HashValues::new(&air, perm_inputs(&air, &abs));
        let cv = CpolyValues::new(&p.pk, &p.ct, &self.prf, hv.eqh);
        (cv, hv)
    }
}

const _: () = assert!(SLOTS == PRF_CALLS + KEY_PRFS);

/// The tables, heights and public values of a complaint, from its public side alone.
pub struct Statement {
    pub tables: Vec<CplTable>,
    pub heights: Vec<usize>,
    pub pvs: Vec<Vec<Val>>,
}

impl Statement {
    pub fn new(p: &Public) -> Result<Self, ComplaintError> {
        let keccak = KeccakTable::with_perms(PERMS).map_err(|_| ComplaintError::Witness)?;
        let tables = vec![
            CplTable::Cpoly(CpolyAir::new(&p.pk, &p.ct)),
            CplTable::Hash(p.hash_air()),
            CplTable::Keccak(keccak),
        ];
        let heights = tables.iter().map(CplTable::height).collect();
        let words = p
            .digest()
            .as_chunks::<4>()
            .0
            .iter()
            .map(|w| Val::from_u32(u32::from_le_bytes(*w)))
            .collect();
        Ok(Self {
            tables,
            heights,
            pvs: vec![words, vec![], vec![]],
        })
    }

    pub fn cpoly(&self) -> &CpolyAir {
        match &self.tables[0] {
            CplTable::Cpoly(a) => a,
            _ => unreachable!("instance 0 is T_cpoly"),
        }
    }

    pub fn hash(&self) -> &HashAir {
        match &self.tables[1] {
            CplTable::Hash(a) => a,
            _ => unreachable!("instance 1 is T_hash"),
        }
    }

    /// Full-width traces of the three tables (ring columns zero).
    pub(crate) fn traces(&self, cv: &CpolyValues, hv: &HashValues) -> Vec<RowMajorMatrix<Val>> {
        vec![
            fill_cpoly(self.cpoly(), cv, RING_MAIN),
            fill_hash(self.hash(), hv, RING_MAIN),
            fill_keccak(&hv.inputs, self.heights[2]),
        ]
    }

    /// Preprocessed commitment, public config only.
    pub fn setup(&self) -> Result<ProverData<Config>, ComplaintError> {
        Ok(stark::setup(&public_config(), &self.tables, &self.heights)?)
    }

    /// Proves `traces` with ring pairs and salts hedged with `mix`; no native check, the STARK
    /// alone decides. A proof whose LogUp `beta` lies in `F_p` is discarded (§BLIND).
    pub(crate) fn prove(
        &self,
        pd: &ProverData<Config>,
        traces: &mut [RowMajorMatrix<Val>],
        mix: &[u8; 32],
    ) -> Result<BatchProof<Config>, ComplaintError> {
        for _ in 0..PROVE_ATTEMPTS {
            let rho = RingValues::hedged(self.tables.len(), mix)?;
            fill_ring(&self.tables, traces, &rho);
            let cfg = ProverConfig::hedged_with_batch_pow::<COMPLAINT_BATCH_POW_BITS>(mix)?;
            let proof = stark::prove(&cfg, pd, &self.tables, traces, &self.pvs)?;
            // The transcript up to the LogUp challenges does not depend on FRI parameters, so
            // `ring_hides` replays it correctly under the complaint profile.
            if ring_hides(&self.tables, &self.pvs, &proof, &pd.common) {
                return Ok(proof);
            }
        }
        Err(ComplaintError::BaseFieldChallenge)
    }

    pub fn verify(
        &self,
        common: &CommonData<Config>,
        proof: &BatchProof<Config>,
    ) -> Result<(), ComplaintError> {
        stark::verify(
            &public_config(),
            common,
            &self.tables,
            &self.heights,
            proof,
            &self.pvs,
        )?;
        if !ring_hides(&self.tables, &self.pvs, proof, common) {
            return Err(ComplaintError::BaseFieldChallenge);
        }
        Ok(())
    }
}

/// The hedge of the prover's randomness: the seed and the statement, never public data alone.
fn hedge_mix(seed: &KemSeed, p: &Public) -> Zeroizing<[u8; 32]> {
    Zeroizing::new(wardens_crypto::h_secret(
        "complaint-hedge",
        &[seed.as_bytes(), &p.digest()],
    ))
}

/// Warden `index`'s proof that its decapsulation of `ct` does not reproduce `h` under `ctx`.
/// Refuses (`Opens`) when it does: honest code never complains about a package it can open.
pub fn prove_complaint(
    seed: &KemSeed,
    ek: &[u8],
    ct: &[u8],
    index: u8,
    ctx: &[u8; 32],
    h: &[u8; 32],
) -> Result<Vec<u8>, ComplaintError> {
    let p = Public::new(ek, ct, index, ctx, h)?;
    let sk = SecretKey::from_seed(seed, &p.pk)?;
    // The warden's own Decaps (constant-time, cross-checked against ml-kem) decides; whether a
    // complaint exists is public, so only the final branch depends on it.
    let key = Zeroizing::new(decaps(&p.pk, &sk, &p.ct));
    let opens = stream_h(&key, ctx, index).ct_eq(h);
    let w = Witness::new(&p, sk);
    let (cv, hv) = w.values(&p);
    drop(w);
    let both = Choice::from(u8::from(cv.eqc)) & Choice::from(u8::from(hv.eqh));
    if bool::from(opens | both) {
        return Err(ComplaintError::Opens);
    }
    if !cv.in_range() {
        return Err(ComplaintError::Witness);
    }
    prove_checked(&p, &cv, &hv, &hedge_mix(seed, &p))
}

/// Proves the values and verifies the proof before returning it, so a witness or circuit bug
/// surfaces at the warden, not as a rejected complaint.
pub(crate) fn prove_checked(
    p: &Public,
    cv: &CpolyValues,
    hv: &HashValues,
    mix: &[u8; 32],
) -> Result<Vec<u8>, ComplaintError> {
    let st = Statement::new(p)?;
    let pd = st.setup()?;
    let mut traces = st.traces(cv, hv);
    let proof = st.prove(&pd, &mut traces, mix);
    for t in &mut traces {
        t.values.fill(Val::ZERO);
    }
    let bytes = encode_proof(&proof?)?;
    st.verify(&pd.common, &decode_proof(&bytes)?)?;
    Ok(bytes)
}

/// Verifies untrusted complaint `proof` bytes against the public side; never panics.
pub fn verify_complaint(
    ek: &[u8],
    ct: &[u8],
    index: u8,
    ctx: &[u8; 32],
    h: &[u8; 32],
    proof: &[u8],
) -> Result<(), ComplaintError> {
    catch_unwind(AssertUnwindSafe(|| {
        let p = Public::new(ek, ct, index, ctx, h)?;
        verify_public(&p, proof)
    }))
    .unwrap_or(Err(ComplaintError::Panic))
}

pub(crate) fn verify_public(p: &Public, proof: &[u8]) -> Result<(), ComplaintError> {
    let proof = decode_proof(proof)?;
    let st = Statement::new(p)?;
    let vd = st.setup()?;
    st.verify(&vd.common, &proof)
}

/// `COMPLAINT_PROOF_VERSION || postcard(proof)`.
pub fn encode_proof(p: &BatchProof<Config>) -> Result<Vec<u8>, ComplaintError> {
    let mut out = vec![COMPLAINT_PROOF_VERSION];
    out.extend_from_slice(&postcard::to_allocvec(p).map_err(ComplaintError::Postcard)?);
    if out.len() > MAX_COMPLAINT_PROOF_BYTES {
        return Err(ComplaintError::Wire("over the size cap"));
    }
    Ok(out)
}

/// Strict decoding: size cap first, then the version, no trailing bytes, the proof's own
/// encoding.
pub fn decode_proof(bytes: &[u8]) -> Result<BatchProof<Config>, ComplaintError> {
    if bytes.len() > MAX_COMPLAINT_PROOF_BYTES {
        return Err(ComplaintError::Wire("over the size cap"));
    }
    match bytes.split_first() {
        Some((&COMPLAINT_PROOF_VERSION, body)) => {
            let (proof, rest) =
                postcard::take_from_bytes(body).map_err(ComplaintError::Postcard)?;
            if !rest.is_empty() {
                return Err(ComplaintError::Wire("trailing bytes"));
            }
            let proof: BatchProof<Config> = proof;
            if postcard::serialize_with_flavor(&proof, circuit::wire::Exact::new(body)) != Ok(true)
            {
                return Err(ComplaintError::Wire("non-canonical encoding"));
            }
            Ok(proof)
        }
        Some(_) => Err(ComplaintError::Wire("unsupported version")),
        None => Err(ComplaintError::Wire("empty")),
    }
}
